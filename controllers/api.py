"""Module 2 - Log collection API (FR-1..FR-5, EIR-2)."""
from datetime import datetime

from flask import Blueprint, current_app, jsonify, request

from services.log_service import create_log

bp = Blueprint("api", __name__, url_prefix="/api")


@bp.post("/events")
def receive_event():
    if request.headers.get("X-API-Key") != current_app.config["API_KEY"]:
        return jsonify(error="Invalid API key"), 401
    d = request.get_json(silent=True) or {}
    if not d.get("event_type") or d.get("result") not in ("Success", "Failure"):
        return jsonify(error="event_type and result (Success/Failure) are required"), 400
    try:
        when = datetime.fromisoformat(d["event_time"]) if d.get("event_time") else None
        entry = create_log(d["event_type"], d["result"], customer_id=d.get("customer_id"),
                           user_id=d.get("user_id"), ip_address=d.get("ip_address") or request.remote_addr,
                           device=d.get("device"), channel=d.get("channel", "web"),
                           details=d.get("details"), event_time=when, txn=d.get("txn"))
    except ValueError as e:
        return jsonify(error=str(e)), 400
    return jsonify(log_id=entry.log_id, entry_hash=entry.entry_hash), 201
