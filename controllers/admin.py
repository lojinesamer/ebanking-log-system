"""Module 6 - Administration, archiving & integrity (FR-4, FR-8, NFR-6)."""
import csv
import os
import random
from datetime import timedelta

from flask import Blueprint, current_app, flash, g, redirect, render_template, request, url_for

from extensions import db
from models import Archive, Customer, LogEntry, Role, User, utcnow
from controllers.auth import permission_required
from services.log_service import create_log

bp = Blueprint("admin", __name__, url_prefix="/admin")


def audit(action, details):
    """FR-4: every administrator action is itself logged."""
    create_log("ADMIN_ACTION", "Success", user_id=g.user.user_id, ip_address=request.remote_addr,
               channel="admin", details={"action": action, **details})


@bp.route("/users", methods=["GET", "POST"])
@permission_required("manage_users")
def users():
    if request.method == "POST":
        if User.query.filter_by(username=request.form["username"]).first():
            flash("Username already exists.", "danger")
        else:
            u = User(username=request.form["username"], full_name=request.form["full_name"],
                     email=request.form.get("email"), role_id=int(request.form["role_id"]))
            u.set_password(request.form["password"])
            db.session.add(u)
            db.session.commit()
            audit("CREATE_USER", {"username": u.username})
            flash("User created.", "success")
        return redirect(url_for("admin.users"))
    return render_template("users.html", users=User.query.all(), roles=Role.query.all())


@bp.post("/users/<int:user_id>/toggle")
@permission_required("manage_users")
def toggle_user(user_id):
    u = db.get_or_404(User, user_id)
    if u.user_id != g.user.user_id:
        u.status = "Suspended" if u.status == "Active" else "Active"
        db.session.commit()
        audit("TOGGLE_USER", {"username": u.username, "status": u.status})
    return redirect(url_for("admin.users"))


@bp.route("/archive", methods=["GET", "POST"])
@permission_required("archive_logs")
def archive():
    if request.method == "POST":
        cutoff = utcnow() - timedelta(days=current_app.config["RETENTION_DAYS"])
        old = LogEntry.query.filter(LogEntry.event_time < cutoff, LogEntry.archive_id.is_(None)).order_by(LogEntry.event_time).all()
        if not old:
            flash("Nothing to archive.", "info")
            return redirect(url_for("admin.archive"))
        os.makedirs(current_app.config["ARCHIVE_DIR"], exist_ok=True)
        arc = Archive(date_from=old[0].event_time.date(), date_to=old[-1].event_time.date())
        db.session.add(arc)
        db.session.flush()
        arc.storage_location = os.path.join(current_app.config["ARCHIVE_DIR"], f"archive_{arc.archive_id}.csv")
        with open(arc.storage_location, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["log_id", "event_time", "event_type_id", "customer_id", "result", "entry_hash"])
            w.writerows([[e.log_id, e.event_time, e.event_type_id, e.customer_id, e.result, e.entry_hash] for e in old])
        LogEntry.query.filter(LogEntry.log_id.in_([e.log_id for e in old])).update({"archive_id": arc.archive_id})
        db.session.commit()
        audit("ARCHIVE_LOGS", {"archive_id": arc.archive_id, "count": len(old)})
        flash(f"Archived {len(old)} entries.", "success")
        return redirect(url_for("admin.archive"))
    return render_template("archive.html", archives=Archive.query.order_by(Archive.created_at.desc()).all(),
                           days=current_app.config["RETENTION_DAYS"])


@bp.post("/verify")
@permission_required("archive_logs")
def verify():
    bad = [e.log_id for e in LogEntry.query.all() if not e.verify_integrity()]
    flash("All log entries passed the integrity check." if not bad else f"TAMPERING DETECTED in log IDs: {bad[:20]}",
          "success" if not bad else "danger")
    return redirect(url_for("admin.archive"))


@bp.post("/simulate")
@permission_required("manage_users")
def simulate():
    """Demo helper: pretends to be the e-banking platform sending events."""
    scenario = request.form.get("scenario", "normal")
    cust = random.choice(Customer.query.all())
    if scenario == "attack":
        for _ in range(4):
            create_log("LOGIN_FAILED", "Failure", customer_id=cust.customer_id, ip_address="203.0.113.50",
                       device="Unknown/Linux", details={"reason": "bad password"})
        flash(f"Simulated 4 failed logins for customer {cust.customer_id} - check Alerts.", "warning")
    else:
        for name in random.sample(["LOGIN_SUCCESS", "TRANSFER", "PAYMENT", "DEPOSIT", "PROFILE_UPDATE"], 3):
            create_log(name, "Success", customer_id=cust.customer_id, ip_address="198.51.100.7", device="Chrome/Windows")
        flash("Simulated 3 normal events.", "success")
    return redirect(url_for("logs.dashboard"))
