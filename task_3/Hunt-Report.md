Task 3: Threat Hunt in DNS Logs

Hunt Report
Executive Summary
All four threat-hunting hypotheses (H1–H4) were confirmed during 16–22 November 2026 (IST). Belagavi counter PC BGM-CTR-02 visited a typosquatted look-alike domain (ghatpaht-refunds.example) and began 5-minute C2 beaconing to cdn-mirror-sync.example, persisting across its Friday morning reboot (CHG-2026-121). Head-office laptop HQ-LT-ACC07 executed daily DGA bursts (19–21 Nov) across three DHCP leases, resolving three random C2 domains. Most critically, static server HQ-SRV-RPT01 (10.10.5.21) exfiltrated 72,677 bytes (bookings_nov2026.csv, 1,200 booking rows) via base32-encoded DNS TXT tunnelling to cloudsync-backup.example early on 21 November.
Findings by Hypothesis
Hypothesis	Verdict	Device / IP	Domain	Window (IST)	Key Metric
H1 (Beaconing)	Confirmed	BGM-CTR-02
(10.23.0.42 → 10.23.0.57)	cdn-mirror-sync.example	2026-11-17 14:25:07 –
2026-11-22 23:59:12	median_gap_s=297.1,
CV=0.085/0.087, 1,562 queries
H2 (DGA)	Confirmed	HQ-LT-ACC07
(10.10.1.37)	bzd4oepvbncride.example	2026-11-19 10:02:06 –
2026-11-19 18:01:50	nx_names_per_burst=23,
25 resolved queries
H2 (DGA)	Confirmed	HQ-LT-ACC07
(10.10.1.112)	vxecauqwrzert.example	2026-11-20 09:49:04 –
2026-11-20 18:28:19	nx_names_per_burst=31,
27 resolved queries
H2 (DGA)	Confirmed	HQ-LT-ACC07
(10.10.1.64)	ijskfrgluefp.example	2026-11-21 09:53:50 –
2026-11-21 13:55:35	nx_names_per_burst=17,
13 resolved queries
H3 (Tunnelling)	Confirmed	HQ-SRV-RPT01
(10.10.5.21)	cloudsync-backup.example	2026-11-21 01:11:41 –
2026-11-21 02:35:17	bytes_decoded=72,677,
1,062 TXT queries, max len 151
H4 (Look-alike)	Confirmed	BGM-CTR-02
(10.23.0.42)	ghatpaht-refunds.example	2026-11-17 14:18:52 –
2026-11-17 14:18:53	2 queries, 375s before
H1 beaconing began
Compromised Device Timelines (IST)
BGM-CTR-02 | 2026-11-17 14:18:52 – Queries typosquat ghatpaht-refunds.example and www.ghatpaht-refunds.example (NOERROR) from 10.23.0.42.
BGM-CTR-02 | 2026-11-17 14:25:07 – Starts ~5-minute beaconing to cdn-mirror-sync.example from 10.23.0.42 (770 queries, 24/24 hours including overnight).
BGM-CTR-02 | 2026-11-20 06:05:10 – Last beacon from 10.23.0.42 prior to Friday morning reboot (CHG-2026-121); resumes at 06:15:55 from new DHCP IP 10.23.0.57 through 2026-11-22 23:59:12 (792 queries).
HQ-SRV-RPT01 | 2026-11-21 01:11:41 to 02:35:17 – Sends 1,062 TXT queries (1,041 unique sub-names, 1,039 unique base32 chunks 00000–01038) to *.k7q2.t.cloudsync-backup.example.
HQ-LT-ACC07 | 2026-11-19 10:02:06 – 18:01:50 (10.10.1.37): 25 DGA bursts (23 NXDOMAINs each); resolves bzd4oepvbncride.example.
HQ-LT-ACC07 | 2026-11-20 09:49:04 – 18:28:19 (10.10.1.112): 27 DGA bursts (31–32 NXDOMAINs each); resolves vxecauqwrzert.example.
HQ-LT-ACC07 | 2026-11-21 09:53:50 – 13:55:35 (10.10.1.64): 13 DGA bursts (17 NXDOMAINs each); resolves ijskfrgluefp.example.
Data Exfiltration Summary (H3)
Source: HQ-SRV-RPT01 (10.10.5.21)
Destination: cloudsync-backup.example (subdomain tag .k7q2.t.)
Window: 2026-11-21 01:11:41 to 02:35:17 IST
Size & Format: 72,677 bytes decoded from 1,039 unique base32 chunks — CSV file bookings_nov2026.csv containing 1,200 data rows (1,201 lines including header).
First 3 lines of decoded payload:
bookings_nov2026.csvbooking_id,travel_date,route,coach,seat,fare_inr,channel,passenger_ref
GB-2611001,2026-11-02,KLP-BGM,GC-120,L6,990,callcentre,P-348759
GB-2611002,2026-11-09,KLP-BOM,GC-111,U2,799,web,P-142804
Benign Look-Alikes Ruled Out
*-PRN-0* → gcl.internal (H1): All 7 static printers poll gcl.internal every 900s (15 min) with low jitter (CV 0.021–0.089); normal internal printer telemetry.
*-NVR-01 → camvault.example (H1): All 4 depot CCTV recorders poll camvault.example every ~1,798s (30 min, CV 0.213–0.238); normal NTP/cloud heartbeat.
ALL → avshield.example (H3): 8,996 TXT queries and 8,997 unique sub-names across 112 clients (avg length 49.1 chars); normal endpoint security reputation lookups.
ALL → fastcdn.example (H3): 11,180 unique sub-names across 112 clients using A/AAAA only (0 TXT, avg length 25.8 chars); normal CDN traffic.
Log Quality Issues & Handling
Time zones: dns-hq.jsonl.gz logs UTC (Z), whereas dns-depots.log.gz logs local IST with no zone marker. All timestamps were parsed as timezone-aware datetimes, normalised to UTC internally, and converted to IST for reporting.
Damaged lines: Dropped 3 truncated/malformed JSON lines in dns-hq.jsonl.gz and 2 incomplete lines in dns-depots.log.gz.
Exact duplicates: Removed 57 exact duplicate lines from dns-depots.log.gz (0 in dns-hq.jsonl.gz).
Case / trailing dots: Normalised all qname values to lowercase without trailing dots.
Recommendations
1. Immediate Containment: Isolate BGM-CTR-02, HQ-LT-ACC07, and HQ-SRV-RPT01 immediately. Apply blocklist.txt to both dns-hq (10.10.5.53) and dns-depots (10.20.0.53).
2. Incident Response: Assess booking data exposure (bookings_nov2026.csv, 1,200 rows) for regulatory/customer notification, rotate credentials on HQ-SRV-RPT01, and re-image compromised endpoints.
3. Logging & Detection: Standardise dns-depots to UTC JSONL with answers, deploy automated DNS alerting (Section 4), and roll out endpoint telemetry (EDR/Sysmon).
