"""Module 5 - Reporting (FR-17)."""
from flask import Blueprint, abort, g, redirect, render_template, request, send_file, url_for

from extensions import db
from models import Report
from controllers.auth import permission_required
from services import report_service

bp = Blueprint("reports", __name__, url_prefix="/reports")


@bp.route("/")
@permission_required("view_reports")
def index():
    return render_template("reports.html", reports=Report.query.order_by(Report.generated_at.desc()).all())


@bp.post("/generate")
@permission_required("generate_reports")
def generate():
    rtype = request.form.get("report_type")
    if rtype not in report_service.DAYS:
        abort(400)
    rep = report_service.generate(rtype, g.user.user_id)
    return redirect(url_for("reports.view", report_id=rep.report_id))


@bp.route("/<int:report_id>")
@permission_required("view_reports")
def view(report_id):
    rep = db.get_or_404(Report, report_id)
    rows, alerts = report_service.summarize(rep.period_start, rep.period_end)
    return render_template("report_view.html", r=rep, rows=rows, alerts=alerts)


@bp.route("/<int:report_id>/download")
@permission_required("view_reports")
def download(report_id):
    return send_file(db.get_or_404(Report, report_id).file_path, as_attachment=True)
