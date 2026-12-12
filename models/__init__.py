"""MODEL layer (MVC) - one class per table in the ERD."""
import hashlib
from datetime import datetime, timezone

from werkzeug.security import check_password_hash, generate_password_hash

from extensions import db


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


role_permission = db.Table(
    "role_permission",
    db.Column("role_id", db.Integer, db.ForeignKey("role.role_id"), primary_key=True),
    db.Column("permission_id", db.Integer, db.ForeignKey("permission.permission_id"), primary_key=True),
)


# ---------- Security & access ----------
class Permission(db.Model):
    __tablename__ = "permission"
    permission_id = db.Column(db.Integer, primary_key=True)
    permission_name = db.Column(db.String(50), unique=True, nullable=False)
    description = db.Column(db.String(200))


class Role(db.Model):
    __tablename__ = "role"
    role_id = db.Column(db.Integer, primary_key=True)
    role_name = db.Column(db.String(30), unique=True, nullable=False)
    description = db.Column(db.String(200))
    permissions = db.relationship("Permission", secondary=role_permission, lazy="joined")

    def has_permission(self, name):
        return any(p.permission_name == name for p in self.permissions)


class User(db.Model):
    __tablename__ = "user"
    user_id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    full_name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(100))
    password_hash = db.Column(db.String(255), nullable=False)
    role_id = db.Column(db.Integer, db.ForeignKey("role.role_id"), nullable=False)
    status = db.Column(db.String(10), default="Active")
    created_at = db.Column(db.DateTime, default=utcnow)
    last_login = db.Column(db.DateTime)
    role = db.relationship("Role", lazy="joined")

    def set_password(self, pw):
        self.password_hash = generate_password_hash(pw)

    def check_password(self, pw):
        return check_password_hash(self.password_hash, pw)

    def has_permission(self, name):
        return self.role.has_permission(name)


class LogAccess(db.Model):
    """FR-16: every access to the logs is itself logged."""
    __tablename__ = "log_access"
    access_id = db.Column(db.BigInteger().with_variant(db.Integer, "sqlite"), primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.user_id"), nullable=False)
    action = db.Column(db.String(20))
    filter_used = db.Column(db.String(255))
    ip_address = db.Column(db.String(45))
    accessed_at = db.Column(db.DateTime, default=utcnow)
    user = db.relationship("User")


# ---------- Banking data ----------
class Customer(db.Model):
    __tablename__ = "customer"
    customer_id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(100))
    phone = db.Column(db.String(20))
    status = db.Column(db.String(10), default="Active")
    created_at = db.Column(db.DateTime, default=utcnow)


class Account(db.Model):
    __tablename__ = "account"
    account_id = db.Column(db.Integer, primary_key=True)
    customer_id = db.Column(db.Integer, db.ForeignKey("customer.customer_id"), nullable=False)
    account_number = db.Column(db.String(20), unique=True)
    account_type = db.Column(db.String(20))
    status = db.Column(db.String(10), default="Active")


# ---------- Log core ----------
class EventType(db.Model):
    __tablename__ = "event_type"
    event_type_id = db.Column(db.Integer, primary_key=True)
    event_name = db.Column(db.String(50), unique=True, nullable=False)
    category = db.Column(db.String(20))
    severity = db.Column(db.String(10))
    description = db.Column(db.String(200))


class Archive(db.Model):
    __tablename__ = "archive"
    archive_id = db.Column(db.Integer, primary_key=True)
    date_from = db.Column(db.Date)
    date_to = db.Column(db.Date)
    storage_location = db.Column(db.String(255))
    created_at = db.Column(db.DateTime, default=utcnow)


HASH_FIELDS = ("event_time", "event_type_id", "customer_id", "user_id",
               "ip_address", "device", "channel", "result", "details")


def compute_hash(**f):
    raw = "|".join(str(f.get(k) if f.get(k) is not None else "") for k in HASH_FIELDS)
    return hashlib.sha256(raw.encode()).hexdigest()


class LogEntry(db.Model):
    __tablename__ = "log_entry"
    log_id = db.Column(db.BigInteger().with_variant(db.Integer, "sqlite"), primary_key=True)
    event_time = db.Column(db.DateTime, nullable=False, index=True)
    event_type_id = db.Column(db.Integer, db.ForeignKey("event_type.event_type_id"), nullable=False, index=True)
    customer_id = db.Column(db.Integer, db.ForeignKey("customer.customer_id"), index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.user_id"))        # staff member (admin actions)
    archive_id = db.Column(db.Integer, db.ForeignKey("archive.archive_id"))
    ip_address = db.Column(db.String(45))
    device = db.Column(db.String(100))
    channel = db.Column(db.String(20))
    result = db.Column(db.String(10), nullable=False, index=True)
    details = db.Column(db.Text)
    entry_hash = db.Column(db.CHAR(64), nullable=False)
    event_type = db.relationship("EventType", lazy="joined")
    archive = db.relationship("Archive")
    transaction = db.relationship("TransactionDetail", uselist=False, backref="log_entry")

    def verify_integrity(self):
        """NFR-6: recompute the hash and compare."""
        data = {k: getattr(self, k) for k in HASH_FIELDS}
        return compute_hash(**data) == self.entry_hash


class TransactionDetail(db.Model):
    __tablename__ = "transaction_detail"
    txn_id = db.Column(db.BigInteger().with_variant(db.Integer, "sqlite"), primary_key=True)
    log_id = db.Column(db.BigInteger().with_variant(db.Integer, "sqlite"), db.ForeignKey("log_entry.log_id"), unique=True)
    txn_type = db.Column(db.String(20))
    amount = db.Column(db.Numeric(15, 2))
    currency = db.Column(db.CHAR(3))
    from_account_id = db.Column(db.Integer, db.ForeignKey("account.account_id"))
    to_account_id = db.Column(db.Integer, db.ForeignKey("account.account_id"))
    txn_status = db.Column(db.String(15))


# ---------- Alerts & reports ----------
class AlertRule(db.Model):
    __tablename__ = "alert_rule"
    rule_id = db.Column(db.Integer, primary_key=True)
    rule_name = db.Column(db.String(100), nullable=False)
    event_type_id = db.Column(db.Integer, db.ForeignKey("event_type.event_type_id"))
    threshold_count = db.Column(db.Integer, nullable=False)
    window_minutes = db.Column(db.Integer, nullable=False)
    is_active = db.Column(db.Boolean, default=True)
    event_type = db.relationship("EventType")


class Alert(db.Model):
    __tablename__ = "alert"
    alert_id = db.Column(db.Integer, primary_key=True)
    log_id = db.Column(db.BigInteger().with_variant(db.Integer, "sqlite"), db.ForeignKey("log_entry.log_id"))
    rule_id = db.Column(db.Integer, db.ForeignKey("alert_rule.rule_id"))
    assigned_to = db.Column(db.Integer, db.ForeignKey("user.user_id"))
    status = db.Column(db.String(15), default="Open")
    created_at = db.Column(db.DateTime, default=utcnow)
    resolved_at = db.Column(db.DateTime)
    log_entry = db.relationship("LogEntry")
    rule = db.relationship("AlertRule", lazy="joined")
    assignee = db.relationship("User")


class Report(db.Model):
    __tablename__ = "report"
    report_id = db.Column(db.Integer, primary_key=True)
    report_type = db.Column(db.String(10))
    generated_by = db.Column(db.Integer, db.ForeignKey("user.user_id"))
    period_start = db.Column(db.Date)
    period_end = db.Column(db.Date)
    generated_at = db.Column(db.DateTime, default=utcnow)
    file_path = db.Column(db.String(255))
    author = db.relationship("User")
