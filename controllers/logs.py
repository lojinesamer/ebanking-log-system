"""Module 3 - Log search, view and export (FR-9, FR-10, FR-11, FR-16)."""
import csv
import io

from flask import Blueprint, Response, abort, current_app, g, render_template, request
from sqlalchemy import func

from extensions import db
from models import Alert, EventType, LogEntry, utcnow
from controllers.auth import login_required, permission_required
from services.log_service import record_access, search_query

bp = Blueprint("logs", __name__)


@bp.route("/")
@login_required
def dashboard():
    today = utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
    stats = {
        "total": LogEntry.query.count(),
        "today": LogEntry.query.filter(LogEntry.event_time >= today).count(),
        "failed_today": LogEntry.query.filter(LogEntry.event_time >= today, LogEntry.result == "Failure").count(),
        "open_alerts": Alert.query.filter(Alert.status != "Resolved").count(),
    }
    by_type = (db.session.query(EventType.event_name, func.count())
               .join(LogEntry).group_by(EventType.event_name).order_by(func.count().desc()).all())
    return render_template("dashboard.html", stats=stats, by_type=by_type)


@bp.route("/logs")
@permission_required("view_logs")
def search():
    page = request.args.get("page", 1, type=int)
    try:
        pag = search_query(request.args).paginate(page=page, per_page=current_app.config["PER_PAGE"], error_out=False)
    except ValueError:
        abort(400)
    record_access(g.user.user_id, "SEARCH", request.query_string.decode(), request.remote_addr)
    types = EventType.query.order_by(EventType.event_name).all()
    return render_template("logs.html", pag=pag, types=types, args=request.args)


@bp.route("/logs/<int:log_id>")
@permission_required("view_logs")
def detail(log_id):
    entry = db.get_or_404(LogEntry, log_id)
    record_access(g.user.user_id, "VIEW", f"log_id={log_id}", request.remote_addr)
    return render_template("log_detail.html", e=entry, ok=entry.verify_integrity())


@bp.route("/logs/export")
@permission_required("export_logs")
def export():
    fmt = request.args.get("format", "csv")
    rows = search_query(request.args).limit(5000).all()
    record_access(g.user.user_id, "EXPORT", f"{fmt}:{request.query_string.decode()}", request.remote_addr)
    header = ["log_id", "event_time", "event_type", "customer_id", "ip_address", "device", "channel", "result"]
    data = [[r.log_id, r.event_time.isoformat(sep=" "), r.event_type.event_name, r.customer_id or "",
             r.ip_address or "", r.device or "", r.channel or "", r.result] for r in rows]
    if fmt == "pdf":
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4, landscape
        from reportlab.platypus import SimpleDocTemplate, Table, TableStyle
        buf = io.BytesIO()
        t = Table([header] + data[:500], repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
                               ("FONTSIZE", (0, 0), (-1, -1), 7), ("GRID", (0, 0), (-1, -1), 0.25, colors.grey)]))
        SimpleDocTemplate(buf, pagesize=landscape(A4)).build([t])
        return Response(buf.getvalue(), mimetype="application/pdf",
                        headers={"Content-Disposition": "attachment; filename=logs.pdf"})
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(header)
    w.writerows(data)
    return Response(out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=logs.csv"})
