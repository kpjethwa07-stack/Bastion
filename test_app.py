
import os
import sqlite3
import tempfile

import pytest

from app import app, check_action, init_db


@pytest.fixture
def test_db():
    db_file = tempfile.NamedTemporaryFile(delete=False)
    db_file.close()

    original_database = app.config.get("DATABASE")
    original_testing = app.config.get("TESTING", False)

    app.config["DATABASE"] = db_file.name
    app.config["TESTING"] = True

    with sqlite3.connect(db_file.name) as connection:
        connection.execute("""
            CREATE TABLE audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                time TEXT NOT NULL,
                action TEXT NOT NULL,
                resource TEXT NOT NULL,
                decision TEXT NOT NULL,
                reason TEXT NOT NULL,
                approval_status TEXT NOT NULL DEFAULT 'PENDING'
            )
        """)

    yield db_file.name

    if original_database is None:
        app.config.pop("DATABASE", None)
    else:
        app.config["DATABASE"] = original_database

    app.config["TESTING"] = original_testing
    os.unlink(db_file.name)


def create_pending_request(db_file):
    with sqlite3.connect(db_file) as connection:
        cursor = connection.execute("""
            INSERT INTO audit_log
                (time, action, resource, decision, reason, approval_status)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            "18-10-2026 01:00:00 PM IST",
            "delete",
            "public_file",
            "REQUIRES APPROVAL",
            "Deleting files needs human approval.",
            "PENDING"
        ))
        return cursor.lastrowid


def test_public_file_read_is_allowed(test_db):
    decision, _ = check_action("read", "public_file")
    assert decision == "ALLOW"


def test_delete_requires_approval(test_db):
    decision, _ = check_action("delete", "public_file")
    assert decision == "REQUIRES APPROVAL"


def test_restricted_file_is_denied(test_db):
    decision, _ = check_action("read", "restricted_file")
    assert decision == "DENY"


def test_write_public_file_is_denied(test_db):
    decision, _ = check_action("write", "public_file")
    assert decision == "DENY"


def test_home_page_loads(test_db):
    with app.test_client() as client:
        response = client.get("/")
        assert response.status_code == 200


def test_form_submission_creates_audit_log(test_db):
    with app.test_client() as client:
        response = client.post(
            "/",
            data={"action": "read", "resource": "public_file"},
            follow_redirects=True
        )
        assert response.status_code == 200


def test_audit_log_saves_submission(test_db):
    with app.test_client() as client:
        client.post(
            "/",
            data={"action": "read", "resource": "public_file"}
        )

    with sqlite3.connect(test_db) as connection:
        row = connection.execute("""
            SELECT action, resource, decision, approval_status
            FROM audit_log ORDER BY id DESC LIMIT 1
        """).fetchone()

    assert row == ("read", "public_file", "ALLOW", "NOT REQUIRED")


def test_invalid_action_is_rejected(test_db):
    with app.test_client() as client:
        response = client.post(
            "/",
            data={"action": "hack", "resource": "public_file"}
        )
    assert response.status_code == 400


def test_invalid_resource_is_rejected(test_db):
    with app.test_client() as client:
        response = client.post(
            "/",
            data={"action": "read", "resource": "secret_database"}
        )
    assert response.status_code == 400


def test_sql_injection_input_is_rejected(test_db):
    with app.test_client() as client:
        response = client.post(
            "/",
            data={"action": "read", "resource": "' OR 1=1 --"}
        )
    assert response.status_code == 400


def test_delete_approval_is_logged(test_db):
    with app.test_client() as client:
        client.post(
            "/",
            data={"action": "delete", "resource": "public_file"}
        )

    with sqlite3.connect(test_db) as connection:
        row = connection.execute("""
            SELECT action, resource, decision, approval_status
            FROM audit_log ORDER BY id DESC LIMIT 1
        """).fetchone()

    assert row == (
        "delete",
        "public_file",
        "REQUIRES APPROVAL",
        "PENDING"
    )


def test_approve_pending_request(test_db):
    log_id = create_pending_request(test_db)

    with app.test_client() as client:
        response = client.post(f"/approval/{log_id}/approve")

    assert response.status_code == 302

    with sqlite3.connect(test_db) as connection:
        status = connection.execute(
            "SELECT approval_status FROM audit_log WHERE id = ?",
            (log_id,)
        ).fetchone()[0]

    assert status == "APPROVED"


def test_reject_pending_request(test_db):
    log_id = create_pending_request(test_db)

    with app.test_client() as client:
        response = client.post(f"/approval/{log_id}/reject")

    assert response.status_code == 302

    with sqlite3.connect(test_db) as connection:
        status = connection.execute(
            "SELECT approval_status FROM audit_log WHERE id = ?",
            (log_id,)
        ).fetchone()[0]

    assert status == "REJECTED"


def test_request_cannot_be_approved_twice(test_db):
    log_id = create_pending_request(test_db)

    with app.test_client() as client:
        first = client.post(f"/approval/{log_id}/approve")
        second = client.post(f"/approval/{log_id}/approve")

    assert first.status_code == 302
    assert second.status_code == 404


def test_invalid_approval_decision_is_rejected(test_db):
    with app.test_client() as client:
        response = client.post("/approval/1/unknown")

    assert response.status_code == 400


def test_old_database_migration_sets_existing_records_to_not_required(test_db):
    with sqlite3.connect(test_db) as connection:
        connection.execute("DROP TABLE audit_log")

        connection.execute("""
            CREATE TABLE audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                time TEXT NOT NULL,
                action TEXT NOT NULL,
                resource TEXT NOT NULL,
                decision TEXT NOT NULL,
                reason TEXT NOT NULL
            )
        """)

        connection.execute("""
            INSERT INTO audit_log
                (time, action, resource, decision, reason)
            VALUES (?, ?, ?, ?, ?)
        """, (
            "17-12-2026 10:00:00 AM IST",
            "read",
            "public_file",
            "ALLOW",
            "Reading public files is permitted."
        ))

    init_db()

    with sqlite3.connect(test_db) as connection:
        status = connection.execute(
            "SELECT approval_status FROM audit_log WHERE id = 1"
        ).fetchone()[0]

    assert status == "NOT REQUIRED"


def test_old_database_migration_sets_approval_requests_to_pending(test_db):
    with sqlite3.connect(test_db) as connection:
        connection.execute("DROP TABLE audit_log")

        connection.execute("""
            CREATE TABLE audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                time TEXT NOT NULL,
                action TEXT NOT NULL,
                resource TEXT NOT NULL,
                decision TEXT NOT NULL,
                reason TEXT NOT NULL
            )
        """)

        connection.execute("""
            INSERT INTO audit_log
                (time, action, resource, decision, reason)
            VALUES (?, ?, ?, ?, ?)
        """, (
            "17-12-2026 10:00:00 AM IST",
            "delete",
            "public_file",
            "REQUIRES APPROVAL",
            "Deleting files needs human approval."
        ))

    init_db()

    with sqlite3.connect(test_db) as connection:
        status = connection.execute(
            "SELECT approval_status FROM audit_log WHERE id = 1"
        ).fetchone()[0]

    assert status == "PENDING"
