"""Module 4 - Monitoring & alerts (FR-12, FR-13)."""
from flask import Blueprint, flash, g, redirect, render_template, url_for

from extensions import db
from models import Alert, AlertRule, utcnow
from controllers.auth import permission_required

bp = Blueprint("alerts", __name__, url_prefix="/alerts")


@bp.route("/")
@permission_required("view_alerts")
def index():
    alerts = Alert.query.order_by(Alert.created_at.desc()).all()
    rules = AlertRule.query.all()
    return render_template("alerts.html", alerts=alerts, rules=rules)


@bp.post("/<int:alert_id>/assign")
@permission_required("manage_alerts")
def assign(alert_id):
    a = db.get_or_404(Alert, alert_id)
    a.assigned_to, a.status = g.user.user_id, "Investigating"
    db.session.commit()
    return redirect(url_for("alerts.index"))


@bp.post("/<int:alert_id>/resolve")
@permission_required("manage_alerts")
def resolve(alert_id):
    a = db.get_or_404(Alert, alert_id)
    a.status, a.resolved_at = "Resolved", utcnow()
    db.session.commit()
    flash(f"Alert #{alert_id} resolved.", "success")
    return redirect(url_for("alerts.index"))
