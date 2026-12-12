"""FR-17: daily / weekly / monthly reports."""
import csv
import os
from datetime import timedelta

from flask import current_app
from sqlalchemy import func

from extensions import db
from models import Alert, EventType, LogEntry, Report, utcnow

DAYS = {"daily": 1, "weekly": 7, "monthly": 30}


def summarize(start, end):
    stop = end + timedelta(days=1)
    rows = (db.session.query(EventType.event_name, LogEntry.result, func.count())
            .join(LogEntry, LogEntry.event_type_id == EventType.event_type_id)
            .filter(LogEntry.event_time >= start, LogEntry.event_time < stop)
            .group_by(EventType.event_name, LogEntry.result).all())
    alerts = Alert.query.filter(Alert.created_at >= start, Alert.created_at < stop).count()
    return rows, alerts


def generate(report_type, user_id):
    end = utcnow().date()
    start = end - timedelta(days=DAYS[report_type] - 1)
    rep = Report(report_type=report_type, generated_by=user_id, period_start=start, period_end=end)
    db.session.add(rep)
    db.session.flush()
    os.makedirs(current_app.config["REPORT_DIR"], exist_ok=True)
    rep.file_path = os.path.join(current_app.config["REPORT_DIR"], f"report_{rep.report_id}.csv")
    rows, alerts = summarize(start, end)
    with open(rep.file_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["event_type", "result", "count"])
        w.writerows(rows)
        w.writerow(["ALERTS_RAISED", "", alerts])
    db.session.commit()
    return rep
