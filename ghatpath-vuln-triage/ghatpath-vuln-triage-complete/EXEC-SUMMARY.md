# Vulnerability status — one page for the managing director

**Where we stand on 1 December 2026:** Across our six core applications (315 packages scanned), we have **103 active security vulnerabilities** requiring action, **7** of which are critical **P1** issues and **7** of which are currently **overdue**.

**Most urgent (P1 — due within 7 days, or already overdue):**
- **booking-web** (`kav-parse`): Actively exploited critical flaw; **overdue since 9 November 2026**.
- **booking-web** (`bha-crypt`): Exploited high-severity flaw on the public website; due **8 December 2026**.
- **booking-web** (`pex-auth`): Exploited authentication flaw on the public website; due **8 December 2026**.
- **payments-adapter** (`nargzip`): Critical flaw affecting payment integration; **overdue since 28 August 2026**.
- **payments-adapter** (`fen-pay`): Critical flaw in the payment adapter; due **8 December 2026**.
- **payments-adapter** (`rav-mime`): Exploited flaw in the payment adapter; due **8 December 2026**.
- **kiosk-firmware** (`libpolsql`): Critical database flaw on ticket kiosks; due **8 December 2026**.

**Overdue:** Seven tickets from last quarter have missed their deadlines, including two P1 items on our public booking website and payments adapter. Delaying these fixes leaves customer bookings and payment processing exposed to known attacks.

**Decisions needed from you:**
1. Approve **4 major version upgrades** (including `bha-crypt` on `booking-web`) that may require brief testing windows.
2. Review **1 expired risk exception** and **3 active exceptions** to confirm whether they should be renewed or remediated.
3. Ask the development partner to fix **1 invalid "not affected" statement** and provide versions for **2 unversioned packages** (`booking-web:pol-cache` and `ops-dashboard:mor-uuid`).

**Next review:** Tuesday 5 January 2027.
