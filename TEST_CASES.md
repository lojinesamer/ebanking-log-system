# Manual Test Cases (execute + screen-record)

| ID | Req | Test case | Steps | Expected result | Actual | Pass/Fail |
|---|---|---|---|---|---|---|
| TC-01 | FR-14 | Login with valid credentials | Open /login → admin / admin123 | Dashboard opens | | |
| TC-02 | FR-14 | Login with wrong password | admin / wrong | "Invalid username or password" | | |
| TC-03 | FR-14 | Access logs without login | Open /logs in a private window | Redirected to login | | |
| TC-04 | FR-15 | Officer cannot export | Login officer → open /logs/export | 403 page | | |
| TC-05 | FR-1–5 | Receive event via API | `curl` POST /api/events (see README) | 201 + log_id; entry appears in Logs | | |
| TC-06 | EIR-2 | Wrong API key | POST without X-API-Key | 401 | | |
| TC-07 | NFR-5 | Sensitive data scrubbed | POST details `{"password":"x","pin":"1234"}` | Entry details show `[REMOVED]` | | |
| TC-08 | FR-7 | Logs cannot be edited/deleted | Run `UPDATE log_entry …` in sqlite | Error "Log entries are immutable" | | |
| TC-09 | FR-9 | Search by event + result | Auditor → Logs → LOGIN_FAILED + Failure | Only matching rows | | |
| TC-10 | FR-10 | Sort & paginate | Click "Time ⇅", click Next | Order flips; page 2 loads | | |
| TC-11 | FR-11 | Export CSV / PDF | Auditor → Export CSV, Export PDF | Files download | | |
| TC-12 | FR-12/13 | Suspicious activity alert | Admin → "Failed-login attack" → officer → Alerts | New Open alert | | |
| TC-13 | FR-12 | No alert below threshold | 2 failed logins only | No new alert | | |
| TC-14 | FR-13 | Handle alert | Officer → Take → Resolve | Status Investigating → Resolved | | |
| TC-15 | NFR-6 | Integrity check | Admin → Archive & Integrity → Verify | "All log entries passed" | | |
| TC-16 | FR-8 | Archive old logs | Admin → Run archive now | Old entries flagged "archived", none deleted | | |
| TC-17 | FR-17 | Generate report | Auditor → Reports → Weekly | Report page + CSV download | | |
| TC-18 | FR-16 | Log access is logged | Search logs, then check `log_access` table | SEARCH row with filters | | |
| TC-19 | FR-4 | Admin action logged | Admin creates a user → Logs → ADMIN_ACTION | Entry exists | | |
| TC-20 | NFR-7 | Session timeout | Idle 15 min, reload | Redirected to login | | |
