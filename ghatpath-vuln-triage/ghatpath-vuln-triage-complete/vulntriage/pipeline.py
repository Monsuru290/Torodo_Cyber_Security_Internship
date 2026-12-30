"""The triage pipeline: VULN-POLICY.md sections 4 to 11.

Suggested order of work (each step can be unit-tested on its own):
    1. is_affected            - ranges and explicit versions (VERSION-RULES.md section 5)
    2. exploitation           - exploited.csv / exploit_maturity.csv, any ID of the group, date rule
    3. vex_decision           - which statement applies, valid or invalid
    4. priority               - the 8-row table plus the mission-critical raise
    5. ticket_decision        - NEW / EXISTING / REOPEN / EXCEPTION_* and the dates
    6. upgrade_target         - lowest safe, non-pre-release version above the installed one
    7. run                    - glue everything together and write the four files in out/
"""
from __future__ import annotations

import csv
import json
from datetime import date, timedelta
from pathlib import Path

from . import cvss, feeds, purl, sbom, versions

PLAN_DATE = date(2026, 12, 1)
SLA_DAYS = {1: 7, 2: 30, 3: 90, 4: 180}

ALLOWED_VEX_JUSTIFICATIONS = {
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
}

FINDINGS_COLUMNS = [
    "app", "component", "ecosystem", "installed_version", "advisory_id", "aliases", "cvss_score",
    "severity_band", "exploitation", "exposure", "criticality", "vex_status", "priority", "ticket_id",
    "ticket_action", "first_detected", "due_date", "overdue",
]
CLOSE_COLUMNS = ["ticket_id", "app", "component", "advisory_id", "reason"]
UPGRADE_COLUMNS = [
    "app", "component", "ecosystem", "installed_version", "target_version", "advisories_fixed",
    "highest_priority", "major_upgrade",
]


def is_affected(advisory: dict, ecosystem: str, package: str, version: str) -> bool:
    """Return True if (ecosystem, package, version) is affected by advisory."""
    if advisory["ecosystem"] != ecosystem:
        return False
    adv_pkg = versions.normalise_name(ecosystem, advisory["package"])
    pkg = versions.normalise_name(ecosystem, package)
    if adv_pkg != pkg:
        return False
    for exact in advisory.get("versions", []):
        if versions.compare(ecosystem, version, exact) == 0:
            return True
    for rg in advisory.get("ranges", []):
        intro = rg.get("introduced") or "0"
        if intro != "0" and versions.compare(ecosystem, version, intro) < 0:
            continue
        fixed = rg.get("fixed")
        last_aff = rg.get("last_affected")
        if fixed:
            if versions.compare(ecosystem, version, fixed) < 0:
                return True
        elif last_aff:
            if versions.compare(ecosystem, version, last_aff) <= 0:
                return True
        else:
            return True
    return False


def exploitation(
    group_ids: list[str],
    exploited_rows: list[dict],
    maturity_rows: list[dict],
    plan_date: date = PLAN_DATE,
) -> str:
    """Return "active", "poc" or "none"."""
    gset = set(group_ids)
    for row in exploited_rows:
        aid = (row.get("advisory_id") or "").strip()
        if aid in gset:
            d_str = (row.get("date_added") or "").strip()
            if not d_str or date.fromisoformat(d_str) <= plan_date:
                return "active"
    for row in maturity_rows:
        aid = (row.get("advisory_id") or "").strip()
        if aid in gset and (row.get("maturity") or "").strip().lower() == "poc":
            return "poc"
    return "none"


def vex_decision(
    app: str,
    ecosystem: str,
    package: str,
    version: str,
    group_ids: list[str],
    statements: list[dict],
) -> str:
    """Return "not_affected", "invalid", "affected", "under_investigation" or "none"."""
    gset = set(group_ids)
    pkg_norm = versions.normalise_name(ecosystem, package)
    matched_statuses: list[str] = []

    for st in statements:
        vuln_name = (st.get("vulnerability") or {}).get("name", "")
        if vuln_name not in gset:
            continue
        applies = False
        for prod in st.get("products", []):
            pid = prod.get("@id", "")
            if pid and pid != f"app:{app}" and pid != app:
                continue
            for sub in prod.get("subcomponents", []):
                sub_id = sub.get("@id", "")
                if not sub_id.startswith("pkg:"):
                    continue
                sp = purl.parse_purl(sub_id)
                if (
                    sp["ecosystem"] == ecosystem
                    and purl.package_name(sp) == pkg_norm
                    and sp["version"] is not None
                    and versions.compare(ecosystem, sp["version"], version) == 0
                ):
                    applies = True
                    break
            if applies:
                break
        if not applies:
            continue
        status = (st.get("status") or "").strip().lower()
        if status == "not_affected":
            just = (st.get("justification") or "").strip()
            if just in ALLOWED_VEX_JUSTIFICATIONS:
                return "not_affected"
            matched_statuses.append("invalid")
        elif status in ("affected", "under_investigation"):
            matched_statuses.append(status)

    if not matched_statuses:
        return "none"
    if "affected" in matched_statuses:
        return "affected"
    if "under_investigation" in matched_statuses:
        return "under_investigation"
    return "invalid"


def priority(exploitation_level: str, exposure: str, band: str, criticality: str) -> int:
    """Return 1, 2, 3 or 4."""
    if exploitation_level == "active" and exposure in ("internet", "partner"):
        p = 1
    elif exploitation_level == "active" and band == "critical":
        p = 1
    elif exploitation_level == "active":
        p = 2
    elif exploitation_level == "poc" and exposure == "internet" and band in ("critical", "high"):
        p = 2
    elif band == "critical" and exposure in ("internet", "partner"):
        p = 2
    elif band in ("critical", "high"):
        p = 3
    elif exploitation_level == "poc":
        p = 3
    else:
        p = 4

    if criticality == "mission-critical" and p in (3, 4):
        p -= 1
    return p


def ticket_decision(ticket: dict | None, plan_date: date = PLAN_DATE) -> tuple[str, date | None]:
    """Return (ticket_action, first_detected) for an actionable finding."""
    if ticket is None:
        return "NEW", plan_date
    status = (ticket.get("status") or "").strip().lower()
    if status == "open":
        return "EXISTING", date.fromisoformat(ticket["opened_on"])
    if status == "fixed":
        return "REOPEN", plan_date
    if status == "risk_accepted":
        exc_until = date.fromisoformat(ticket["exception_until"])
        if exc_until >= plan_date:
            return "EXCEPTION_ACTIVE", date.fromisoformat(ticket["opened_on"])
        return "EXCEPTION_EXPIRED", plan_date
    return "NEW", plan_date


def _major_part(ecosystem: str, v: str) -> tuple:
    if ecosystem == "jsreg":
        nums, _ = versions._semver_parts(v)
        return (nums[0],)
    if ecosystem == "pyreg":
        ep, rel, *_ = versions._pep440_key(v)
        return (ep, rel[0])
    if ecosystem == "osdeb":
        ep, up, _ = versions._deb_split(v)
        first_num = ""
        for ch in up:
            if ch.isdigit():
                first_num += ch
            elif first_num:
                break
        return (ep, int(first_num) if first_num else 0)
    raise ValueError(f"unknown ecosystem {ecosystem!r}")


def is_major_upgrade(ecosystem: str, installed: str, target: str) -> bool:
    return _major_part(ecosystem, installed) != _major_part(ecosystem, target)


def upgrade_target(
    ecosystem: str,
    package: str,
    installed: str,
    releases: list[str],
    advisories_for_package: list[dict],
) -> str | None:
    """Return the lowest safe, non-pre-release version strictly higher than installed."""
    candidates = []
    for rel in releases:
        if versions.compare(ecosystem, rel, installed) <= 0:
            continue
        if versions.is_prerelease(ecosystem, rel):
            continue
        if any(is_affected(adv, ecosystem, package, rel) for adv in advisories_for_package):
            continue
        candidates.append(rel)
    if not candidates:
        return None
    best = candidates[0]
    for c in candidates[1:]:
        if versions.compare(ecosystem, c, best) < 0:
            best = c
    return best


def _read_csv(path: Path) -> list[dict]:
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def _write_csv(path: Path, columns: list[str], rows: list[dict]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=columns)
        w.writeheader()
        w.writerows(rows)


def run(kit: Path, out: Path) -> dict:
    """Read the kit, write out/findings.csv, out/tickets_to_close.csv, out/upgrade_plan.csv
    and out/summary.json. Return the summary dict."""
    kit = Path(kit)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)

    assets_rows = _read_csv(kit / "assets.csv")
    assets = {r["app"]: r for r in assets_rows}

    # 1. Load & deduplicate components across all SBOMs
    components_by_app: dict[str, list[dict]] = {}
    unversioned: list[str] = []
    components_total = 0

    for app, arow in assets.items():
        _, raw_comps = sbom.load_components(kit / arow["sbom_file"])
        seen: list[tuple[str, str, str | None]] = []
        app_comps: list[dict] = []
        for rc in raw_comps:
            p = purl.parse_purl(rc["purl"])
            eco = p["ecosystem"]
            pkg = purl.package_name(p)
            ver = p["version"] if p["version"] is not None else rc["version"]

            dup = False
            for se, sp, sv in seen:
                if se == eco and sp == pkg:
                    if sv is None and ver is None:
                        dup = True
                        break
                    if sv is not None and ver is not None and versions.compare(eco, sv, ver) == 0:
                        dup = True
                        break
            if dup:
                continue
            seen.append((eco, pkg, ver))
            components_total += 1
            if ver is None:
                unversioned.append(f"{app}:{pkg}")
            else:
                app_comps.append({"app": app, "ecosystem": eco, "component": pkg, "version": ver})
        components_by_app[app] = app_comps

    # 2. Load advisories and build alias groups
    opa_advs = feeds.load_opa(kit / "advisories" / "opa-feed.json")
    sec_advs = feeds.load_sec(kit / "advisories" / "sec-bulletins.csv")
    all_advs = opa_advs + sec_advs
    adv_by_id: dict[str, dict] = {}
    for a in all_advs:
        if a["id"] not in adv_by_id:
            adv_by_id[a["id"]] = a

    groups = feeds.alias_groups(all_advs)
    id_to_primary: dict[str, str] = {}
    for primary, members in groups.items():
        for mid in members:
            id_to_primary[mid] = primary

    advisories_loaded = len(groups)
    withdrawn_primaries: set[str] = set()
    active_groups: list[tuple[str, list[str], dict]] = []
    active_advs_by_pkg: dict[tuple[str, str], list[dict]] = {}

    for primary, members in groups.items():
        rec = adv_by_id.get(primary)
        if rec is None or rec.get("withdrawn"):
            withdrawn_primaries.add(primary)
            continue
        active_groups.append((primary, members, rec))
        pkg_key = (rec["ecosystem"], versions.normalise_name(rec["ecosystem"], rec["package"]))
        active_advs_by_pkg.setdefault(pkg_key, []).append(rec)

    withdrawn_skipped = len(withdrawn_primaries)

    # 3. Load exploitation, VEX, tickets, releases
    exploited_rows = _read_csv(kit / "advisories" / "exploited.csv")
    maturity_rows = _read_csv(kit / "advisories" / "exploit_maturity.csv")

    vex_by_app: dict[str, list[dict]] = {}
    vex_dir = kit / "vex"
    if vex_dir.is_dir():
        for vp in sorted(vex_dir.glob("*.vex.json")):
            app_key = vp.name.replace(".vex.json", "")
            doc = json.loads(vp.read_text(encoding="utf-8"))
            vex_by_app[app_key] = doc.get("statements", [])

    tickets_rows = _read_csv(kit / "tickets" / "tickets_last_quarter.csv")
    ticket_lookup: dict[tuple[str, str, str], dict] = {}
    for t in tickets_rows:
        eco = None
        # Find primary ID for ticket's advisory_id
        primary = id_to_primary.get(t["advisory_id"], t["advisory_id"])
        rec = adv_by_id.get(primary)
        if rec:
            eco = rec["ecosystem"]
        comp_norm = versions.normalise_name(eco, t["component"]) if eco else t["component"].strip().lower()
        ticket_lookup[(t["app"].strip(), comp_norm, primary)] = t

    releases_by_pkg: dict[tuple[str, str], list[str]] = {}
    for r in _read_csv(kit / "registry" / "releases.csv"):
        eco = r["ecosystem"].strip()
        pkg = versions.normalise_name(eco, r["package"])
        releases_by_pkg.setdefault((eco, pkg), []).append(r["version"].strip())

    # 4. Match components against non-withdrawn advisory groups
    findings: list[dict] = []
    actionable_ticket_ids: set[str] = set()
    not_affected_ticket_ids: set[str] = set()

    for app, app_comps in components_by_app.items():
        exposure = assets[app]["exposure"]
        criticality = assets[app]["criticality"]
        stmts = vex_by_app.get(app, [])
        for comp in app_comps:
            eco = comp["ecosystem"]
            pkg = comp["component"]
            ver = comp["version"]
            for primary, members, rec in active_groups:
                if not is_affected(rec, eco, pkg, ver):
                    continue
                aliases = sorted(m for m in members if m != primary)
                score_val = cvss.base_score(rec["vector"]) if rec.get("vector") else None
                score_str = f"{score_val:.1f}" if score_val is not None else ""
                band = cvss.severity_band(score_val)
                exp_level = exploitation(members, exploited_rows, maturity_rows, PLAN_DATE)
                vstatus = vex_decision(app, eco, pkg, ver, members, stmts)
                t = ticket_lookup.get((app, pkg, primary))
                tid = t["ticket_id"] if t else ""

                if vstatus == "not_affected":
                    prio_str = "-"
                    taction = "NOT_AFFECTED"
                    fd_str = ""
                    dd_str = ""
                    overdue_str = "no"
                    if tid:
                        not_affected_ticket_ids.add(tid)
                else:
                    p_int = priority(exp_level, exposure, band, criticality)
                    prio_str = f"P{p_int}"
                    taction, fd = ticket_decision(t, PLAN_DATE)
                    fd_str = fd.isoformat() if fd else ""
                    if taction == "EXCEPTION_ACTIVE":
                        dd_str = ""
                        overdue_str = "no"
                    else:
                        dd = fd + timedelta(days=SLA_DAYS[p_int])
                        dd_str = dd.isoformat()
                        overdue_str = "yes" if dd < PLAN_DATE else "no"
                    if tid:
                        actionable_ticket_ids.add(tid)

                findings.append({
                    "app": app,
                    "component": pkg,
                    "ecosystem": eco,
                    "installed_version": ver,
                    "advisory_id": primary,
                    "aliases": ";".join(aliases),
                    "cvss_score": score_str,
                    "severity_band": band,
                    "exploitation": exp_level,
                    "exposure": exposure,
                    "criticality": criticality,
                    "vex_status": vstatus,
                    "priority": prio_str,
                    "ticket_id": tid,
                    "ticket_action": taction,
                    "first_detected": fd_str,
                    "due_date": dd_str,
                    "overdue": overdue_str,
                })

    findings.sort(key=lambda r: (r["app"], r["component"], r["installed_version"], r["advisory_id"]))

    # 5. Tickets to close
    tickets_to_close: list[dict] = []
    for t in tickets_rows:
        if t["status"] not in ("open", "risk_accepted"):
            continue
        tid = t["ticket_id"]
        if tid in actionable_ticket_ids:
            continue
        primary = id_to_primary.get(t["advisory_id"], t["advisory_id"])
        if primary in withdrawn_primaries:
            reason = "advisory_withdrawn"
        elif tid in not_affected_ticket_ids:
            reason = "vex_not_affected"
        else:
            reason = "no_longer_present"
        tickets_to_close.append({
            "ticket_id": tid,
            "app": t["app"],
            "component": t["component"],
            "advisory_id": t["advisory_id"],
            "reason": reason,
        })

    # 6. Upgrade plan
    grouped_actionable: dict[tuple[str, str, str, str], list[dict]] = {}
    for r in findings:
        if r["ticket_action"] == "NOT_AFFECTED":
            continue
        grouped_actionable.setdefault(
            (r["app"], r["component"], r["ecosystem"], r["installed_version"]), []
        ).append(r)

    upgrade_plan: list[dict] = []
    for (app, pkg, eco, ver), rows in sorted(
        grouped_actionable.items(), key=lambda kv: (kv[0][0], kv[0][1], kv[0][3])
    ):
        rels = releases_by_pkg.get((eco, pkg), [])
        advs = active_advs_by_pkg.get((eco, pkg), [])
        target = upgrade_target(eco, pkg, ver, rels, advs)
        highest_p = min(r["priority"] for r in rows)
        if target is None:
            target_str = "none"
            fixed_count = 0
            major_str = ""
        else:
            target_str = target
            fixed_count = len(rows)
            major_str = "yes" if is_major_upgrade(eco, ver, target) else "no"
        upgrade_plan.append({
            "app": app,
            "component": pkg,
            "ecosystem": eco,
            "installed_version": ver,
            "target_version": target_str,
            "advisories_fixed": fixed_count,
            "highest_priority": highest_p,
            "major_upgrade": major_str,
        })

    # 7. Write outputs
    _write_csv(out / "findings.csv", FINDINGS_COLUMNS, findings)
    _write_csv(out / "tickets_to_close.csv", CLOSE_COLUMNS, tickets_to_close)
    _write_csv(out / "upgrade_plan.csv", UPGRADE_COLUMNS, upgrade_plan)

    actionable = [r for r in findings if r["ticket_action"] != "NOT_AFFECTED"]
    summary = {
        "plan_date": PLAN_DATE.isoformat(),
        "apps": len(assets),
        "components_total": components_total,
        "unversioned_components": sorted(unversioned),
        "advisories_loaded": advisories_loaded,
        "withdrawn_skipped": withdrawn_skipped,
        "findings_total": len(findings),
        "by_priority": {p: sum(r["priority"] == p for r in actionable) for p in ("P1", "P2", "P3", "P4")},
        "not_affected_by_vex": len(findings) - len(actionable),
        "invalid_vex_statements": len({
            (r["app"], r["component"], r["installed_version"], r["advisory_id"])
            for r in findings if r["vex_status"] == "invalid"
        }),
        "overdue": sum(r["overdue"] == "yes" for r in actionable),
        "tickets_to_close": len(tickets_to_close),
        "by_app": {app: sum(r["app"] == app for r in actionable) for app in assets},
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary
