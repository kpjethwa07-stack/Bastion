
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo
import sqlite3

from flask import (
    Flask,
    current_app,
    render_template,
    request,
    redirect,
    url_for
)


DATABASE = Path(__file__).resolve().parent / "bastion.db"


def get_database():
    return current_app.config["DATABASE"]


def get_connection(database):
    connection = sqlite3.connect(database)
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def init_db(database):
    with get_connection(database) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                time TEXT NOT NULL,
                action TEXT NOT NULL,
                resource TEXT NOT NULL,
                decision TEXT NOT NULL,
                reason TEXT NOT NULL
            )
        """)

        columns = {
            row[1]
            for row in connection.execute(
                "PRAGMA table_info(audit_log)"
            ).fetchall()
        }

        if "approval_status" not in columns:
            connection.execute("""
                ALTER TABLE audit_log
                ADD COLUMN approval_status TEXT NOT NULL
                DEFAULT 'NOT REQUIRED'
            """)

            connection.execute("""
                UPDATE audit_log
                SET approval_status = 'PENDING'
                WHERE decision = 'REQUIRES APPROVAL'
            """)

            columns.add("approval_status")

        new_columns = {
            "created_at": "TEXT",
            "expires_at": "TEXT",
            "claimed_at": "TEXT",
            "completed_at": "TEXT"
        }

        for column_name, column_type in new_columns.items():
            if column_name not in columns:
                connection.execute(
                    f"ALTER TABLE audit_log "
                    f"ADD COLUMN {column_name} {column_type}"
                )

        connection.execute("""
            CREATE TABLE IF NOT EXISTS approval_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                request_id INTEGER NOT NULL,
                previous_status TEXT,
                new_status TEXT NOT NULL,
                event_type TEXT NOT NULL,
                actor TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (request_id)
                    REFERENCES audit_log(id)
                    ON DELETE RESTRICT
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_approval_events_request_id
            ON approval_events(request_id)
        """)


def record_approval_event(
    connection,
    request_id,
    previous_status,
    new_status,
    event_type,
    actor
):
    event_time = datetime.now(timezone.utc).isoformat()

    connection.execute("""
        INSERT INTO approval_events (
            request_id,
            previous_status,
            new_status,
            event_type,
            actor,
            created_at
        )
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        request_id,
        previous_status,
        new_status,
        event_type,
        actor,
        event_time
    ))


def check_action(action, resource):
    if resource == "restricted_file":
        return "DENY", "Access to restricted files is denied."

    if action == "delete":
        return "REQUIRES APPROVAL", "Deleting files needs human approval."

    if action == "read" and resource == "public_file":
        return "ALLOW", "Reading public files is permitted."

    return "DENY", "No rule permits this action."


def create_app(test_config=None):
    app = Flask(__name__)

    app.config.from_mapping(
        DATABASE=str(DATABASE),
        TESTING=False,
        DEBUG=False
    )

    if test_config is not None:
        app.config.update(test_config)

    init_db(app.config["DATABASE"])

    @app.route("/approval/<int:log_id>/<decision>", methods=["POST"])
    def handle_approval(log_id, decision):
        if decision not in {"approve", "reject"}:
            return "Invalid approval decision.", 400

        new_status = (
            "APPROVED" if decision == "approve" else "REJECTED"
        )

        event_type = (
            "APPROVAL_GRANTED"
            if decision == "approve"
            else "APPROVAL_REJECTED"
        )

        try:
            with get_connection(get_database()) as connection:
                connection.execute("BEGIN IMMEDIATE")

                cursor = connection.execute("""
                    SELECT approval_status
                    FROM audit_log
                    WHERE id = ?
                      AND decision = 'REQUIRES APPROVAL'
                """, (log_id,))

                request_record = cursor.fetchone()

                if request_record is None:
                    return "Request not found.", 404

                previous_status = request_record[0]

                if previous_status != "PENDING":
                    return "Request not found or already processed.", 404

                cursor = connection.execute("""
                    UPDATE audit_log
                    SET approval_status = ?
                    WHERE id = ?
                      AND approval_status = 'PENDING'
                """, (new_status, log_id))

                if cursor.rowcount != 1:
                    return "Request not found or already processed.", 404

                record_approval_event(
                    connection,
                    log_id,
                    previous_status,
                    new_status,
                    event_type,
                    "system"
                )

        except sqlite3.IntegrityError:
            return "Unable to record approval event.", 500

        return redirect(url_for("home"))

    @app.route("/", methods=["GET", "POST"])
    def home():
        if request.method == "POST":
            action = request.form.get("action", "")
            resource = request.form.get("resource", "")

            allowed_actions = {"read", "delete", "write"}
            allowed_resources = {"public_file", "restricted_file"}

            if action not in allowed_actions or resource not in allowed_resources:
                return "Invalid action or resource.", 400

            decision, reason = check_action(action, resource)

            current_time = datetime.now(
                ZoneInfo("Asia/Kolkata")
            ).strftime("%d-%m-%Y %I:%M:%S %p IST")

            approval_status = (
                "PENDING"
                if decision == "REQUIRES APPROVAL"
                else "NOT REQUIRED"
            )

            with get_connection(get_database()) as connection:
                connection.execute("""
                    INSERT INTO audit_log (
                        time,
                        action,
                        resource,
                        decision,
                        reason,
                        approval_status
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (
                    current_time,
                    action,
                    resource,
                    decision,
                    reason,
                    approval_status
                ))

            return redirect(url_for("home"))

        decision_filter = request.args.get("decision_filter", "")

        valid_filters = {
            "",
            "ALLOW",
            "DENY",
            "REQUIRES APPROVAL"
        }

        if decision_filter not in valid_filters:
            decision_filter = ""

        with get_connection(get_database()) as connection:
            connection.row_factory = sqlite3.Row

            if decision_filter:
                audit_log = connection.execute("""
                    SELECT *
                    FROM audit_log
                    WHERE decision = ?
                    ORDER BY id DESC
                """, (decision_filter,)).fetchall()
            else:
                audit_log = connection.execute("""
                    SELECT *
                    FROM audit_log
                    ORDER BY id DESC
                """).fetchall()

        return render_template(
            "index.html",
            audit_log=audit_log,
            decision_filter=decision_filter
        )

    return app


if __name__ == "__main__":
    application = create_app()
    application.run(debug=application.config["DEBUG"])
