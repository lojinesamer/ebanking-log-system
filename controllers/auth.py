"""Module 1 - Authentication & access control (FR-14, FR-15, NFR-7)."""
from functools import wraps

from flask import Blueprint, abort, flash, g, redirect, render_template, request, session, url_for

from extensions import db
from models import User, utcnow
from services.log_service import record_access

bp = Blueprint("auth", __name__)


def login_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        if g.user is None:
            return redirect(url_for("auth.login", next=request.path))
        return f(*a, **kw)
    return wrapper


def permission_required(name):
    def deco(f):
        @wraps(f)
        @login_required
        def wrapper(*a, **kw):
            if not g.user.has_permission(name):
                abort(403)
            return f(*a, **kw)
        return wrapper
    return deco


@bp.before_app_request
def load_user():
    uid = session.get("user_id")
    g.user = db.session.get(User, uid) if uid else None
    if g.user is not None and g.user.status != "Active":
        session.clear()
        g.user = None


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = User.query.filter_by(username=request.form["username"].strip()).first()
        if user and user.status == "Active" and user.check_password(request.form["password"]):
            session.clear()
            session["user_id"] = user.user_id
            session.permanent = True
            user.last_login = utcnow()
            db.session.commit()
            record_access(user.user_id, "LOGIN", ip=request.remote_addr)
            return redirect(request.args.get("next") or url_for("logs.dashboard"))
        flash("Invalid username or password.", "danger")
    return render_template("login.html")


@bp.route("/logout")
def logout():
    if g.user:
        record_access(g.user.user_id, "LOGOUT", ip=request.remote_addr)
    session.clear()
    return redirect(url_for("auth.login"))
