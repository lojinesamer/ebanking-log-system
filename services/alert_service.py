"""FR-12 / FR-13: rule-based suspicious activity detection."""
from datetime import timedelta

from extensions import db
from models import Alert, AlertRule, LogEntry


def _same_subject(q, entry):
    if entry.customer_id:
        return q.filter(LogEntry.customer_id == entry.customer_id)
    return q.filter(LogEntry.ip_address == entry.ip_address)


def evaluate_rules(entry):
    created = []
    rules = AlertRule.query.filter_by(is_active=True, event_type_id=entry.event_type_id).all()
    for rule in rules:
        since = entry.event_time - timedelta(minutes=rule.window_minutes)
        hits = _same_subject(LogEntry.query.filter(
            LogEntry.event_type_id == rule.event_type_id,
            LogEntry.event_time >= since, LogEntry.event_time <= entry.event_time), entry).count()
        if hits < rule.threshold_count:
            continue
        dup = _same_subject(Alert.query.join(LogEntry, Alert.log_id == LogEntry.log_id).filter(
            Alert.rule_id == rule.rule_id, Alert.status != "Resolved", LogEntry.event_time >= since), entry).first()
        if dup:
            continue
        alert = Alert(log_id=entry.log_id, rule_id=rule.rule_id, status="Open")
        db.session.add(alert)
        db.session.commit()
        created.append(alert)
    return created
