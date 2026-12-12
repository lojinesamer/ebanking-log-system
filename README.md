# E-Banking Log System (CSC3201 – Software Engineering)

Flask + SQLite + Bootstrap 5 implementation of the SRS (FR-1…FR-17, NFR-4…NFR-7) and ERD.

## Run
```bash
pip install -r requirements.txt
python seed.py        # demo data + users
python app.py         # http://127.0.0.1:5000
python -m pytest tests -q   # 23 automated tests
```
| User | Password | Role |
|---|---|---|
| admin | admin123 | Administrator |
| auditor | audit123 | Auditor |
| officer | officer123 | Security Officer |

Send events as the e-banking platform would:
```bash
curl -X POST localhost:5000/api/events -H "X-API-Key: ebank-demo-key" -H "Content-Type: application/json" \
  -d '{"event_type":"LOGIN_FAILED","result":"Failure","customer_id":1,"ip_address":"1.2.3.4"}'
```

## Modules (≥ 5, worked & tested)
| # | Module | Controller | Requirements |
|---|---|---|---|
| 1 | Authentication & Access Control (RBAC, 15-min session) | `controllers/auth.py` | FR-14, FR-15, NFR-7 |
| 2 | Log Collection API (+ sensitive-data scrubbing, SHA-256 hash) | `controllers/api.py`, `services/log_service.py` | FR-1–5, EIR-2, NFR-5, NFR-6 |
| 3 | Log Search, View & Export (CSV/PDF), access logging | `controllers/logs.py` | FR-9–11, FR-16 |
| 4 | Monitoring & Alerts (rule engine) | `controllers/alerts.py`, `services/alert_service.py` | FR-12, FR-13 |
| 5 | Reporting (daily/weekly/monthly) | `controllers/reports.py`, `services/report_service.py` | FR-17 |
| 6 | Administration, Archiving & Integrity check | `controllers/admin.py` | FR-4, FR-7, FR-8, NFR-6 |

## MVC mapping
- **Model:** `models/__init__.py` – one class per ERD table (Role, User, LogEntry, Alert, …)
- **View:** `templates/*.html` – Bootstrap 5, responsive
- **Controller:** `controllers/*.py` – Flask blueprints; business logic in `services/`

## Design notes
- **Immutability (FR-7):** SQLite triggers abort any UPDATE/DELETE on `log_entry` (only `archive_id` may change when archiving).
- **Tamper detection (NFR-6):** each entry stores a SHA-256 of its fields; "Verify all logs" recomputes them.
- **Demo helper:** the dashboard (admin) can simulate normal events or a failed-login attack to trigger an alert.
- Production TODO: HTTPS/TLS, AES-256 at rest (e.g. SQLCipher), real DB (PostgreSQL), change default passwords/API key.
