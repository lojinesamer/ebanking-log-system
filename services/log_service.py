"""Log collection + storage logic (FR-1..FR-8, NFR-5, NFR-6)."""
import json
import re
from datetime import datetime

from extensions import db
from models import (EventType, LogAccess, LogEntry, TransactionDetail,
                    compute_hash, utcnow)

SENSITIVE_KEYS = {"password", "pin", "cvv", "card_number", "pan", "secret"}
CARD_RE = re.compile(r"\b\d{13,19}\b")


def sanitize(value):
    """NFR-5: never store passwords, PINs or full card numbers."""
    if isinstance(value, dict):
        return {k: "[REMOVED]" if k.lower() in SENSITIVE_KEYS else sanitize(v) for k, v in value.items()}
    if isinstance(value, list):
        return [sanitize(v) for v in value]
    if isinstance(value, str):
        return CARD_RE.sub(lambda m: "*" * (len(m.group()) - 4) + m.group()[-4:], value)
    return value


def create_log(event_name, result, customer_id=None, user_id=None, ip_address=None,
               device=None, channel="web", details=None, event_time=None, txn=None, evaluate=True):
    et = EventType.query.filter_by(event_name=event_name).first()
    if et is None:
        raise ValueError(f"Unknown event type: {event_name}")
    details_txt = json.dumps(sanitize(details)) if isinstance(details, (dict, list)) else sanitize(details)
    event_time = event_time or utcnow()
    fields = dict(event_time=event_time, event_type_id=et.event_type_id, customer_id=customer_id,
                  user_id=user_id, ip_address=ip_address, device=device, channel=channel,
                  result=result, details=details_txt)
    entry = LogEntry(**fields, entry_hash=compute_hash(**fields))
    db.session.add(entry)
    db.session.flush()
    if txn:
        db.session.add(TransactionDetail(log_id=entry.log_id, **txn))
    db.session.commit()
    if evaluate:
        from services.alert_service import evaluate_rules
        evaluate_rules(entry)
    return entry


def record_access(user_id, action, filter_used=None, ip=None):
    """FR-16"""
    db.session.add(LogAccess(user_id=user_id, action=action, filter_used=(filter_used or "")[:255], ip_address=ip))
    db.session.commit()


def search_query(args):
    """FR-9/FR-10: filter + sort. `args` is a dict-like of request args."""
    q = LogEntry.query.join(EventType)
    if args.get("date_from"):
        q = q.filter(LogEntry.event_time >= datetime.strptime(args["date_from"], "%Y-%m-%d"))
    if args.get("date_to"):
        q = q.filter(LogEntry.event_time < datetime.strptime(args["date_to"], "%Y-%m-%d").replace(hour=23, minute=59, second=59))
    if args.get("customer_id"):
        q = q.filter(LogEntry.customer_id == int(args["customer_id"]))
    if args.get("event_type"):
        q = q.filter(EventType.event_name == args["event_type"])
    if args.get("result"):
        q = q.filter(LogEntry.result == args["result"])
    cols = {"event_time": LogEntry.event_time, "event_type": EventType.event_name,
            "result": LogEntry.result, "customer_id": LogEntry.customer_id}
    col = cols.get(args.get("sort"), LogEntry.event_time)
    return q.order_by(col.asc() if args.get("dir") == "asc" else col.desc())
