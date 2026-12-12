import os

from flask import Flask, render_template
from sqlalchemy import text

from config import Config
from extensions import db

IMMUTABLE_COLS = ("log_id, event_time, event_type_id, customer_id, user_id, ip_address, "
                  "device, channel, result, details, entry_hash")


def install_immutability_triggers():
    """FR-7: nobody (not even an admin) can edit or delete a log entry."""
    db.session.execute(text(f"""CREATE TRIGGER IF NOT EXISTS log_entry_no_update
        BEFORE UPDATE OF {IMMUTABLE_COLS} ON log_entry
        BEGIN SELECT RAISE(ABORT, 'Log entries are immutable'); END;"""))
    db.session.execute(text("""CREATE TRIGGER IF NOT EXISTS log_entry_no_delete
        BEFORE DELETE ON log_entry
        BEGIN SELECT RAISE(ABORT, 'Log entries cannot be deleted'); END;"""))
    db.session.commit()


def create_app(overrides=None):
    app = Flask(__name__)
    app.config.from_object(Config)
    app.config.update(overrides or {})
    os.makedirs(os.path.join(os.path.dirname(__file__), "instance"), exist_ok=True)
    db.init_app(app)

    from controllers import admin, alerts, api, auth, logs, reports
    for m in (auth, logs, api, alerts, reports, admin):
        app.register_blueprint(m.bp)

    with app.app_context():
        import models  # noqa: F401
        db.create_all()
        install_immutability_triggers()

    @app.errorhandler(403)
    def forbidden(_):
        return render_template("error.html", code=403, msg="You do not have permission for this page."), 403

    @app.errorhandler(404)
    def missing(_):
        return render_template("error.html", code=404, msg="Page not found."), 404

    return app


if __name__ == "__main__":
    create_app().run(debug=True)
