import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
from sqlalchemy import text

from app import create_app
from extensions import db
from models import Alert, LogAccess, LogEntry, utcnow
from seed import seed
from services.log_service import create_log

KEY = {"X-API-Key": "ebank-demo-key"}


@pytest.fixture()
def app(tmp_path):
    a = create_app({"TESTING": True, "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path}/t.db",
                    "REPORT_DIR": str(tmp_path / "rep"), "ARCHIVE_DIR": str(tmp_path / "arc")})
    with a.app_context():
        seed()
        yield a


def login(app, u, p):
    c = app.test_client()
    c.post("/login", data={"username": u, "password": p})
    return c


# TC-01 / TC-02 authentication (FR-14)
def test_login_ok(app):
    assert login(app, "admin", "admin123").get("/").status_code == 200

def test_login_wrong_password(app):
    r = app.test_client().post("/login", data={"username": "admin", "password": "bad"})
    assert b"Invalid username or password" in r.data

def test_logs_require_login(app):
    assert app.test_client().get("/logs").status_code == 302

# TC-03 roles (FR-15)
def test_officer_cannot_export(app):
    assert login(app, "officer", "officer123").get("/logs/export").status_code == 403

def test_auditor_can_export_csv(app):
    r = login(app, "auditor", "audit123").get("/logs/export?format=csv")
    assert r.status_code == 200 and r.data.startswith(b"log_id")

def test_auditor_can_export_pdf(app):
    r = login(app, "auditor", "audit123").get("/logs/export?format=pdf")
    assert r.data[:4] == b"%PDF"

def test_session_timeout_15_min(app):
    assert app.config["PERMANENT_SESSION_LIFETIME"].total_seconds() == 900

# TC-05..07 collection (FR-1..5, NFR-5)
def test_api_records_event_with_hash(app):
    r = app.test_client().post("/api/events", headers=KEY, json={
        "event_type": "TRANSFER", "result": "Success", "customer_id": 1, "ip_address": "1.2.3.4",
        "txn": {"txn_type": "TRANSFER", "amount": 100, "currency": "EGP", "txn_status": "Completed"}})
    assert r.status_code == 201
    e = db.session.get(LogEntry, r.json["log_id"])
    assert e.verify_integrity() and e.transaction.amount == 100

def test_api_rejects_bad_key(app):
    assert app.test_client().post("/api/events", json={}).status_code == 401

def test_api_rejects_unknown_event(app):
    r = app.test_client().post("/api/events", headers=KEY, json={"event_type": "NOPE", "result": "Success"})
    assert r.status_code == 400

def test_sensitive_data_not_logged(app):
    e = create_log("LOGIN_SUCCESS", "Success", customer_id=1,
                   details={"password": "secret1", "pin": "1234", "note": "card 4111111111111111"})
    assert "secret1" not in e.details and "1234\"" not in e.details and "4111111111111111" not in e.details
    assert "1111" in e.details

# TC-08/09 immutability (FR-7)
def test_cannot_update_log(app):
    with pytest.raises(Exception):
        db.session.execute(text("UPDATE log_entry SET result='Success' WHERE log_id=1"))
        db.session.commit()
    db.session.rollback()

def test_cannot_delete_log(app):
    with pytest.raises(Exception):
        db.session.execute(text("DELETE FROM log_entry WHERE log_id=1"))
        db.session.commit()
    db.session.rollback()

# TC-10..12 search (FR-9, FR-10)
def test_search_by_result_and_event(app):
    c = login(app, "auditor", "audit123")
    r = c.get("/logs?event_type=LOGIN_FAILED&result=Failure")
    assert r.status_code == 200 and b"LOGIN_SUCCESS" not in r.data.split(b"<tbody>")[1]

def test_pagination(app):
    c = login(app, "auditor", "audit123")
    assert b"Page 1 /" in c.get("/logs").data and b"Next" in c.get("/logs").data

def test_search_is_access_logged(app):
    login(app, "auditor", "audit123").get("/logs?result=Failure")
    assert LogAccess.query.filter_by(action="SEARCH").count() == 1   # FR-16

# TC-13/14 alerts (FR-12, FR-13)
def test_alert_after_three_failed_logins(app):
    before = Alert.query.count()
    for _ in range(3):
        create_log("LOGIN_FAILED", "Failure", customer_id=4, ip_address="9.9.9.9")
    assert Alert.query.count() == before + 1

def test_no_alert_for_two_failures(app):
    before = Alert.query.count()
    for _ in range(2):
        create_log("LOGIN_FAILED", "Failure", customer_id=5, ip_address="8.8.8.8")
    assert Alert.query.count() == before

def test_officer_can_resolve_alert(app):
    c = login(app, "officer", "officer123")
    aid = Alert.query.first().alert_id
    c.post(f"/alerts/{aid}/resolve")
    assert db.session.get(Alert, aid).status == "Resolved"

# TC-15 integrity (NFR-6)
def test_tamper_detected(app):
    db.session.execute(text("DROP TRIGGER log_entry_no_update"))   # simulate an attacker with raw DB access
    db.session.execute(text("UPDATE log_entry SET result = CASE result WHEN 'Success' THEN 'Failure' ELSE 'Success' END WHERE log_id=2"))
    db.session.commit(); db.session.expire_all()
    assert not db.session.get(LogEntry, 2).verify_integrity()
    assert db.session.get(LogEntry, 3).verify_integrity()

# TC-16 archive (FR-8)
def test_archive_flags_old_entries(app):
    c = login(app, "admin", "admin123")
    c.post("/admin/archive")
    assert LogEntry.query.filter(LogEntry.archive_id.isnot(None)).count() == 25
    assert LogEntry.query.count() >= 163          # nothing deleted

# TC-17 reports (FR-17)
def test_generate_weekly_report(app):
    c = login(app, "auditor", "audit123")
    r = c.post("/reports/generate", data={"report_type": "weekly"})
    assert r.status_code == 302 and os.path.exists(app.config["REPORT_DIR"] + "/report_1.csv")

# FR-4 admin actions logged
def test_admin_action_logged(app):
    c = login(app, "admin", "admin123")
    c.post("/admin/users", data={"username": "newbie", "full_name": "N B", "password": "abcdef", "role_id": 2})
    assert LogEntry.query.join(LogEntry.event_type.property.mapper.class_).filter_by(event_name="ADMIN_ACTION").count() == 1
