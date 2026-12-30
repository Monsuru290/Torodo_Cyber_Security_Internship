# Remediation plan — December 2026 cycle

Ghatpath Coach Lines Pvt Ltd (fictional) · Plan date 1 December 2026 · Prepared by: Security Engineering

## 1. What changed since last quarter

This cycle scanned **6 applications** and **315 unique components** against **189 advisories** (**13** withdrawn advisories skipped). We recorded **105 total findings**: **88 NEW**, **10 EXISTING**, **1 REOPEN**, **3 EXCEPTION_ACTIVE**, **1 EXCEPTION_EXPIRED**, and **2 NOT_AFFECTED** (by valid VEX). **7** findings are overdue, and **4** tickets from last quarter can be closed. Two components lacked version strings (`booking-web:pol-cache`, `ops-dashboard:mor-uuid`).

## 2. Do this week (P1)

| App | Component | Upgrade | Advisory | Why P1 | Owner | Due |
| --- | --- | --- | --- | --- | --- | --- |
| `payments-adapter` | `nargzip` | `2.4.2` → `2.5.0` | `OPA-2026-0574` | critical (9.9), exploitation=active, exposure=partner | Payments team | 2026-08-28 |
| `booking-web` | `kav-parse` | `2.4.0-rc.2` → `2.4.0` | `OPA-2026-0102` | critical (9.8), exploitation=active, exposure=internet | Web team | 2026-11-09 |
| `booking-web` | `bha-crypt` | `0.3.6` → `1.0.0` | `OPA-2026-0546` | high (7.8), exploitation=active, exposure=internet | Web team | 2026-12-08 |
| `booking-web` | `pex-auth` | `4.1.0` → `4.1.2` | `OPA-2026-0116` | high (8.8), exploitation=active, exposure=internet | Web team | 2026-12-08 |
| `kiosk-firmware` | `libpolsql` | `1.2.13-2+deb12u1` → `1.2.13-2+deb12u2` | `OPA-2026-0303` | critical (9.8), exploitation=active, exposure=internal | Depot systems team | 2026-12-08 |
| `payments-adapter` | `fen-pay` | `2.3.0` → `2.3.5` | `OPA-2026-0208` | critical (9.1), exploitation=active, exposure=partner | Payments team | 2026-12-08 |
| `payments-adapter` | `rav-mime` | `1.7.3` → `none` | `OPA-2026-0623` | medium (6.5), exploitation=active, exposure=partner | Payments team | 2026-12-08 |

## 3. Per owner team

### Web team

| App | Component | Installed → Target | Advisories Fixed | Highest Priority | Due | Major |
| --- | --- | --- | --- | --- | --- | --- |
| `booking-web` | `bha-crypt` | `0.3.6` → `1.0.0` | 1 | P1 | 2026-12-08 | yes |
| `booking-web` | `kav-parse` | `2.4.0-rc.2` → `2.4.0` | 1 | P1 | 2026-11-09 | no |
| `booking-web` | `pex-auth` | `4.1.0` → `4.1.2` | 1 | P1 | 2026-12-08 | no |
| `booking-web` | `bha-hub` | `6.1.0` → `6.1.2` | 1 | P2 | 2026-12-31 | no |
| `booking-web` | `bha-pdf` | `4.0.1` → `4.1.0` | 2 | P2 | 2026-12-31 | no |
| `booking-web` | `bha-time` | `0.6.3` → `0.7.0` | 2 | P2 | 2026-12-31 | no |
| `booking-web` | `cor-md` | `3.1.0` → `3.2.0` | 1 | P2 | 2026-12-31 | no |
| `booking-web` | `fen-xml` | `0.9.1` → `0.9.3` | 1 | P2 | 2026-12-31 | no |
| `booking-web` | `gol-queue` | `2.4.0` → `2.4.1` | 1 | P2 | 2026-09-01 | no |
| `booking-web` | `ira-crypt` | `3.2.6` → `4.0.0` | 1 | P2 | 2026-12-31 | yes |
| `booking-web` | `mun-form` | `4.1.0` → `4.1.1` | 1 | P2 | 2026-12-31 | no |
| `booking-web` | `nar-auth` | `0.6.0` → `1.2.2` | 1 | P2 | 2026-09-24 | yes |
| `booking-web` | `osh-cors` | `2.0.7` → `none` | 0 | P2 | 2026-12-31 | - |
| `booking-web` | `pol-upload` | `2.2.0` → `2.5.0` | 1 | P2 | nan | no |
| `booking-web` | `tal-fmt` | `3.1.0` → `none` | 0 | P2 | 2026-12-31 | - |
| `booking-web` | `tup-jwt` | `1.8.2` → `1.8.3` | 1 | P2 | 2026-12-31 | no |
| `booking-web` | `tup-jwt` | `2.2.0` → `2.2.1` | 1 | P2 | 2026-12-31 | no |
| `booking-web` | `yam-form` | `2.0.0` → `2.1.1` | 1 | P2 | 2026-12-31 | no |
| `booking-web` | `cor-tmpl` | `2.0.1` → `2.0.2` | 1 | P3 | 2027-03-01 | no |
| `booking-web` | `dap-json` | `3.5.3` → `none` | 0 | P3 | 2027-03-01 | - |
| `booking-web` | `jum-cors` | `1.2.1` → `1.2.3` | 1 | P3 | 2027-03-01 | no |
| `booking-web` | `kel-log` | `3.3.0` → `3.3.2` | 1 | P3 | 2027-03-01 | no |
| `booking-web` | `lum-sanitize` | `1.4.2` → `1.5.0` | 1 | P3 | 2027-03-01 | no |
| `booking-web` | `mel-fmt` | `v1.9.4` → `1.10.0` | 1 | P3 | 2027-03-01 | no |
| `booking-web` | `sab-socket` | `6.2.0` → `6.2.3` | 1 | P3 | 2027-03-01 | no |

### Platform team

| App | Component | Installed → Target | Advisories Fixed | Highest Priority | Due | Major |
| --- | --- | --- | --- | --- | --- | --- |
| `booking-api` | `bha-http` | `3.3.2` → `3.4` | 1 | P2 | 2026-12-31 | no |
| `booking-api` | `daplog` | `0.10` → `0.12.4` | 2 | P2 | 2026-12-31 | no |
| `booking-api` | `dapparse` | `0.2.5` → `0.2.6` | 1 | P2 | 2026-12-31 | no |
| `booking-api` | `dhohttp` | `1.5.1` → `1.5.4` | 1 | P2 | 2026-12-31 | no |
| `booking-api` | `halparse` | `4.6.1` → `none` | 0 | P2 | 2026-12-31 | - |
| `booking-api` | `kav-pdf` | `3.1rc1` → `3.1` | 1 | P2 | 2026-11-11 | no |
| `booking-api` | `nar-mail` | `1.6.1` → `1.6.2` | 1 | P2 | 2026-12-31 | no |
| `booking-api` | `simdiff` | `0.13.3` → `0.14` | 1 | P2 | 2026-12-31 | no |
| `booking-api` | `tal-sms` | `4.12.4` → `none` | 0 | P2 | 2026-12-31 | - |
| `booking-api` | `dap-md` | `0.2.1` → `0.7.0` | 1 | P3 | 2027-03-01 | no |
| `booking-api` | `dhoretry` | `0.12.post1` → `0.12.1` | 1 | P3 | 2027-03-01 | no |
| `booking-api` | `firdiff` | `2.3.0` → `2.4.2` | 1 | P3 | 2027-03-01 | no |
| `ops-dashboard` | `bha-pdf` | `4.0.1` → `4.1.0` | 2 | P3 | 2027-03-01 | no |
| `ops-dashboard` | `bha-time` | `0.6.4` → `0.7.0` | 1 | P3 | 2027-03-01 | no |
| `ops-dashboard` | `jum-gzip` | `2.6.1` → `2.7.2` | 1 | P3 | 2027-03-01 | no |
| `ops-dashboard` | `quil-orm` | `0.8.0` → `0.8.2` | 1 | P3 | 2027-03-01 | no |
| `ops-dashboard` | `zor-zip` | `1.0.4` → `1.0.5` | 1 | P3 | 2027-03-01 | no |
| `ops-dashboard` | `dap-json` | `3.5.4` → `none` | 0 | P4 | 2027-05-30 | - |
| `ops-dashboard` | `dex-template` | `4.0.2` → `4.0.3` | 1 | P4 | 2027-05-30 | no |
| `ops-dashboard` | `gar-http` | `3.2.0` → `3.2.4` | 1 | P4 | 2027-05-19 | no |
| `ops-dashboard` | `hob-mail` | `1.1.0` → `1.1.2` | 1 | P4 | 2027-05-30 | no |
| `ops-dashboard` | `tup-cache` | `2.1.0+build.77` → `2.1.1` | 1 | P4 | 2027-05-30 | no |

### Payments team

| App | Component | Installed → Target | Advisories Fixed | Highest Priority | Due | Major |
| --- | --- | --- | --- | --- | --- | --- |
| `payments-adapter` | `fen-pay` | `2.3.0` → `2.3.5` | 1 | P1 | 2026-12-08 | no |
| `payments-adapter` | `nargzip` | `2.4.2` → `2.5.0` | 1 | P1 | 2026-08-28 | no |
| `payments-adapter` | `rav-mime` | `1.7.3` → `none` | 0 | P1 | 2026-12-08 | - |
| `payments-adapter` | `dapparse` | `0.2.4` → `0.2.6` | 2 | P2 | 2026-12-31 | no |
| `payments-adapter` | `mel-xml` | `0.12.0` → `0.12.3` | 1 | P2 | 2026-12-31 | no |
| `payments-adapter` | `rin-socket-utils` | `1.4.post1` → `1.4.post2` | 1 | P2 | 2026-12-31 | no |
| `payments-adapter` | `tal-retry` | `2.9` → `2.10.1` | 1 | P2 | 2026-11-02 | no |
| `payments-adapter` | `abo-md` | `3.2.5` → `3.2.6` | 1 | P3 | 2027-01-19 | no |
| `payments-adapter` | `bha-http` | `3.3.2` → `3.4` | 1 | P3 | 2027-03-01 | no |
| `payments-adapter` | `dap-md` | `0.6.0` → `0.7.0` | 1 | P3 | 2026-11-18 | no |
| `payments-adapter` | `daplog` | `0.12.3` → `0.12.4` | 1 | P3 | nan | no |
| `payments-adapter` | `halparse` | `4.9.1` → `none` | 0 | P3 | 2027-03-01 | - |
| `payments-adapter` | `abo-mime` | `0.12.0` → `0.13.0` | 1 | P4 | 2027-05-30 | no |

### Depot systems team

| App | Component | Installed → Target | Advisories Fixed | Highest Priority | Due | Major |
| --- | --- | --- | --- | --- | --- | --- |
| `kiosk-firmware` | `libpolsql` | `1.2.13-2+deb12u1` → `1.2.13-2+deb12u2` | 1 | P1 | 2026-12-08 | no |
| `depot-sync` | `rav-mime` | `1.7.3` → `none` | 0 | P2 | 2026-12-31 | - |
| `depot-sync` | `bha-http` | `3.1.1` → `3.4` | 1 | P3 | 2027-03-01 | no |
| `depot-sync` | `cha-mail` | `7.23.1-3` → `7.23.2-1` | 1 | P3 | 2027-03-01 | no |
| `depot-sync` | `dap-md` | `0.4.0.post1` → `0.7.0` | 2 | P3 | 2027-03-01 | no |
| `depot-sync` | `eko-queue` | `6.17.0-1+deb12u1` → `6.18.0-1` | 1 | P3 | 2027-03-01 | no |
| `depot-sync` | `firdiff` | `2.2.1` → `2.4.2` | 2 | P3 | 2027-03-01 | no |
| `depot-sync` | `kor-event` | `0.0.7-2` → `0.0.8-1` | 1 | P3 | 2027-03-01 | no |
| `depot-sync` | `libbhamime` | `0.28.2-2` → `0.30.0-1` | 1 | P3 | 2027-03-01 | no |
| `depot-sync` | `libhali18n` | `1.21.2-2` → `1.21.2-3` | 1 | P3 | 2027-03-01 | no |
| `depot-sync` | `libsimevent` | `8.5.1-1` → `8.5.1-1+deb12u1` | 1 | P3 | 2027-03-01 | no |
| `depot-sync` | `lumssh-client` | `1:8.4p1-5` → `1:8.4p1-6` | 1 | P3 | 2027-03-01 | no |
| `depot-sync` | `tal-sms` | `4.13` → `none` | 0 | P3 | 2027-03-01 | - |
| `depot-sync` | `vash-crypt` | `1.9.8` → `2.0.0` | 1 | P3 | 2027-03-01 | yes |
| `kiosk-firmware` | `bel-auth` | `8.22.1-4` → `8.22.3-1` | 1 | P3 | 2027-03-01 | no |
| `kiosk-firmware` | `bel-json` | `2.8.6-1` → `none` | 0 | P3 | 2027-03-01 | - |
| `kiosk-firmware` | `fenlib-c` | `2.31-13+deb11u5` → `2.31-13+deb11u7` | 1 | P3 | 2027-03-01 | no |
| `kiosk-firmware` | `hal-event` | `7.17.12-2` → `none` | 0 | P3 | 2027-03-01 | - |
| `kiosk-firmware` | `jum-json` | `8.2.1-1` → `8.2.2-1` | 1 | P3 | 2027-01-02 | no |
| `kiosk-firmware` | `libbhamime` | `0.29.0-1` → `0.30.0-1` | 1 | P3 | 2027-03-01 | no |
| `kiosk-firmware` | `libchasocket` | `5.25.0-3+deb12u1` → `5.25.4-1` | 2 | P3 | 2027-03-01 | no |
| `kiosk-firmware` | `libhali18n` | `1.21.2-2` → `1.21.2-3` | 1 | P3 | 2027-03-01 | no |
| `kiosk-firmware` | `libmelz` | `2.6.0~rc1-1` → `2.6.0-1` | 1 | P3 | 2027-03-01 | no |
| `kiosk-firmware` | `mun-http` | `3.9.2-2` → `3.9.2-3+deb12u1` | 1 | P3 | 2027-03-01 | no |
| `kiosk-firmware` | `pal-uuid` | `5.26.0-1` → `5.27.0-1` | 1 | P3 | nan | no |
| `kiosk-firmware` | `zen-gzip` | `3.4.1-4+deb12u1` → `3.4.2-1` | 1 | P3 | 2027-03-01 | no |
| `depot-sync` | `libchasocket` | `5.25.3-1` → `5.25.4-1` | 1 | P4 | 2027-05-30 | no |
| `depot-sync` | `libnarsms` | `5.17.4-1` → `5.17.4-2` | 1 | P4 | 2027-05-30 | no |
| `kiosk-firmware` | `dho-sms` | `0.7.1-2` → `0.7.4-1` | 1 | P4 | 2027-05-30 | no |
| `kiosk-firmware` | `hal-mime` | `5.1.8-3` → `5.2.0-2` | 1 | P4 | 2027-05-30 | no |
| `kiosk-firmware` | `ira-tmpl` | `4.10.12-2` → `4.10.13-1` | 1 | P4 | 2027-05-30 | no |
| `kiosk-firmware` | `libnarsms` | `5.17.0-1` → `5.17.4-2` | 1 | P4 | 2027-05-30 | no |
| `kiosk-firmware` | `libvelretry` | `1.23.0-1` → `1.23.0-2` | 1 | P4 | 2027-05-30 | no |

## 4. Upgrades that need extra care

**Major upgrades (4):** Test in staging before production rollout.
- `booking-web` / `bha-crypt`: `0.3.6` → `1.0.0` (P1)
- `booking-web` / `ira-crypt`: `3.2.6` → `4.0.0` (P2)
- `booking-web` / `nar-auth`: `0.6.0` → `1.2.2` (P2)
- `depot-sync` / `vash-crypt`: `1.9.8` → `2.0.0` (P3)

**Components with no safe registry target (`none`, 12):** Mitigate via network controls, config hardening, or vendor patch request.
- `booking-api` / `halparse` (`4.6.1`, P2)
- `booking-api` / `tal-sms` (`4.12.4`, P2)
- `booking-web` / `dap-json` (`3.5.3`, P3)
- `booking-web` / `osh-cors` (`2.0.7`, P2)
- `booking-web` / `tal-fmt` (`3.1.0`, P2)
- `depot-sync` / `rav-mime` (`1.7.3`, P2)
- `depot-sync` / `tal-sms` (`4.13`, P3)
- `kiosk-firmware` / `bel-json` (`2.8.6-1`, P3)
- `kiosk-firmware` / `hal-event` (`7.17.12-2`, P3)
- `ops-dashboard` / `dap-json` (`3.5.4`, P4)
- `payments-adapter` / `halparse` (`4.9.1`, P3)
- `payments-adapter` / `rav-mime` (`1.7.3`, P1)

## 5. Tickets to close

| Ticket | App | Component | Advisory | Reason |
| --- | --- | --- | --- | --- |
| `VUL-1007` | `booking-web` | `jin-queue` | `OPA-2026-0112` | Advisory was withdrawn upstream. |
| `VUL-1008` | `booking-web` | `nim-img` | `OPA-2026-0114` | Valid VEX statement confirms the product is not affected. |
| `VUL-1009` | `booking-api` | `sab-json` | `OPA-2026-0209` | Component or vulnerable version is no longer in the SBOM. |
| `VUL-1010` | `ops-dashboard` | `pex-chart` | `OPA-2026-0120` | Component or vulnerable version is no longer in the SBOM. |

## 6. Exceptions and VEX

| App | Component | Advisory | Ticket | Action / VEX | Due |
| --- | --- | --- | --- | --- | --- |
| `booking-web` | `nim-img` | `OPA-2026-0114` | `VUL-1008` | NOT_AFFECTED / not_affected | - |
| `booking-web` | `pex-auth` | `OPA-2026-0116` | `-` | NEW / invalid | 2026-12-08 |
| `booking-web` | `pol-upload` | `OPA-2026-0107` | `VUL-1005` | EXCEPTION_ACTIVE / none | - |
| `booking-web` | `sab-socket` | `OPA-2026-0118` | `-` | NEW / under_investigation | 2027-03-01 |
| `depot-sync` | `vash-crypt` | `OPA-2026-0202` | `VUL-1006` | EXCEPTION_EXPIRED / none | 2027-03-01 |
| `kiosk-firmware` | `pal-uuid` | `OPA-2026-0719` | `VUL-1018` | EXCEPTION_ACTIVE / none | - |
| `ops-dashboard` | `orv-form` | `OPA-2026-0115` | `-` | NOT_AFFECTED / not_affected | - |
| `payments-adapter` | `daplog` | `OPA-2026-0622` | `VUL-1019` | EXCEPTION_ACTIVE / none | - |
