"""python seed.py  ->  creates demo users, event types, rules and sample logs."""
import random
from datetime import timedelta

from app import create_app
from extensions import db
from models import (Account, AlertRule, Customer, EventType, Permission, Role, User, utcnow)
from services.log_service import create_log

PERMS = ["view_logs", "export_logs", "view_alerts", "manage_alerts", "view_reports",
         "generate_reports", "manage_users", "archive_logs"]
ROLES = {
    "Administrator": ["view_logs", "manage_users", "archive_logs", "view_reports"],
    "Auditor": ["view_logs", "export_logs", "view_reports", "generate_reports"],
    "Security Officer": ["view_logs", "view_alerts", "manage_alerts", "view_reports"],
}
USERS = [("admin", "Alice Admin", "Administrator", "admin123"),
         ("auditor", "Adam Auditor", "Auditor", "audit123"),
         ("officer", "Sara Officer", "Security Officer", "officer123")]
EVENTS = [("LOGIN_SUCCESS", "auth", "Low"), ("LOGIN_FAILED", "auth", "Medium"),
          ("TRANSFER", "transaction", "Medium"), ("PAYMENT", "transaction", "Medium"),
          ("DEPOSIT", "transaction", "Low"), ("WITHDRAWAL", "transaction", "Medium"),
          ("PASSWORD_CHANGE", "account", "Medium"), ("PROFILE_UPDATE", "account", "Low"),
          ("CARD_BLOCK", "account", "High"), ("ADMIN_ACTION", "admin", "High")]


def seed():
    random.seed(7)
    perms = {n: Permission(permission_name=n, description=n.replace("_", " ")) for n in PERMS}
    db.session.add_all(perms.values())
    roles = {}
    for rn, ps in ROLES.items():
        roles[rn] = Role(role_name=rn, permissions=[perms[p] for p in ps])
        db.session.add(roles[rn])
    db.session.flush()
    for un, fn, rn, pw in USERS:
        u = User(username=un, full_name=fn, email=f"{un}@bank.example", role_id=roles[rn].role_id)
        u.set_password(pw)
        db.session.add(u)
    ets = {n: EventType(event_name=n, category=c, severity=s, description=n.title().replace("_", " ")) for n, c, s in EVENTS}
    db.session.add_all(ets.values())
    db.session.flush()
    db.session.add_all([
        AlertRule(rule_name="3+ failed logins in 5 minutes", event_type_id=ets["LOGIN_FAILED"].event_type_id, threshold_count=3, window_minutes=5),
        AlertRule(rule_name="5+ withdrawals in 10 minutes", event_type_id=ets["WITHDRAWAL"].event_type_id, threshold_count=5, window_minutes=10)])
    names = ["Omar Ahmed", "Jana Desouky", "Lojine Samer", "Mazen Fawzy", "Helen George"]
    custs = [Customer(full_name=n, email=f"c{i}@mail.example", phone=f"0100000000{i}") for i, n in enumerate(names)]
    db.session.add_all(custs)
    db.session.flush()
    accts = [Account(customer_id=c.customer_id, account_number=f"EG{1000 + c.customer_id}", account_type="Savings") for c in custs]
    db.session.add_all(accts)
    db.session.commit()

    now = utcnow()
    kinds = list(ets)
    kinds.remove("ADMIN_ACTION")
    for i in range(160):
        old = i < 25                       # some entries older than the retention period
        when = now - timedelta(days=random.randint(370, 480) if old else random.randint(0, 29), minutes=random.randint(0, 1400))
        name = random.choice(kinds)
        c = random.choice(custs)
        ok = "Failure" if name == "LOGIN_FAILED" else random.choices(["Success", "Failure"], [9, 1])[0]
        txn = None
        if ets[name].category == "transaction":
            a = random.choice(accts)
            txn = dict(txn_type=name, amount=round(random.uniform(20, 5000), 2), currency="EGP",
                       from_account_id=a.account_id, txn_status="Completed" if ok == "Success" else "Failed")
        create_log(name, ok, customer_id=c.customer_id, ip_address=f"10.0.{random.randint(0, 9)}.{random.randint(2, 250)}",
                   device=random.choice(["Chrome/Windows", "Android App", "iOS App", "Firefox/Linux"]),
                   channel=random.choice(["web", "mobile"]), event_time=when, txn=txn, evaluate=False)
    for k in range(3):                     # one brute-force burst so the demo has an alert
        create_log("LOGIN_FAILED", "Failure", customer_id=custs[0].customer_id, ip_address="203.0.113.9",
                   device="Unknown/Linux", event_time=now - timedelta(minutes=3 - k))


if __name__ == "__main__":
    app = create_app()
    with app.app_context():
        if User.query.count():
            print("Database already seeded.")
        else:
            seed()
            print("Seeded. Logins: admin/admin123, auditor/audit123, officer/officer123")
