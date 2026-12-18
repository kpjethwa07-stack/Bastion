
import os
import sqlite3
import tempfile

import pytest

from app import create_app, check_action


@pytest.fixture
def test_db():
    db_file = tempfile.NamedTemporaryFile(delete=False)
    db_file.close()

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

    if os.path.exists(db_file.name):
        os.unlink(db_file.name)


@pytest.fixture
def app(test_db):
    application = create_app({
        "TESTING": True,
        "DATABASE": test_db
    })
    return application


@pytest.fixture
def client(app):
    return app.test_client()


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


def test_public_file_read_is_allowed():
    decision, _ = check_action("read", "public_file")
    assert decision == "ALLOW"


def test_delete_requires_approval():
    decision, _ = check_action("delete", "public_file")
    assert decision == "REQUIRES APPROVAL"


def test_restricted_file_is_denied():
    decision, _ = check_action("read", "restricted_file")
    assert decision == "DENY"


def test_write_public_file_is_denied():
    decision, _ = check_action("write", "public_file")
    assert decision == "DENY"


def test_home_page_loads(client):
    response = client.get("/")
    assert response.status_code == 200


def test_form_submission_creates_audit_log(client):
    response = client.post(
        "/",
        data={"action": "read", "resource": "public_file"},
        follow_redirects=True
    )
    assert response.status_code == 200


def test_audit_log_saves_submission(client, test_db):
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


def test_invalid_action_is_rejected(client):
    response = client.post(
        "/",
        data={"action": "hack", "resource": "public_file"}
    )
    assert response.status_code == 400


def test_invalid_resource_is_rejected(client):
    response = client.post(
        "/",
        data={"action": "read", "resource": "secret_database"}
    )
    assert response.status_code == 400


def test_sql_injection_input_is_rejected(client):
    response = client.post(
        "/",
        data={"action": "read", "resource": "' OR 1=1 --"}
    )
    assert response.status_code == 400


def test_delete_approval_is_logged(client, test_db):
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


def test_approve_pending_request(client, test_db):
    log_id = create_pending_request(test_db)

    response = client.post(f"/approval/{log_id}/approve")

    assert response.status_code == 302

    with sqlite3.connect(test_db) as connection:
        status = connection.execute(
            "SELECT approval_status FROM audit_log WHERE id = ?",
            (log_id,)
        ).fetchone()[0]

    assert status == "APPROVED"


def test_reject_pending_request(client, test_db):
    log_id = create_pending_request(test_db)

    response = client.post(f"/approval/{log_id}/reject")

    assert response.status_code == 302

    with sqlite3.connect(test_db) as connection:
        status = connection.execute(
            "SELECT approval_status FROM audit_log WHERE id = ?",
            (log_id,)
        ).fetchone()[0]

    assert status == "REJECTED"


def test_request_cannot_be_approved_twice(client, test_db):
    log_id = create_pending_request(test_db)

    first = client.post(f"/approval/{log_id}/approve")
    second = client.post(f"/approval/{log_id}/approve")

    assert first.status_code == 302
    assert second.status_code == 404


def test_invalid_approval_decision_is_rejected(client):
    response = client.post("/approval/1/unknown")
    assert response.status_code == 400


def test_old_database_migration_sets_existing_records_to_not_required(tmp_path):
    database = str(tmp_path / "old_allow.db")

    with sqlite3.connect(database) as connection:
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

    create_app({"TESTING": True, "DATABASE": database})

    with sqlite3.connect(database) as connection:
        status = connection.execute(
            "SELECT approval_status FROM audit_log WHERE id = 1"
        ).fetchone()[0]

    assert status == "NOT REQUIRED"


def test_old_database_migration_sets_approval_requests_to_pending(tmp_path):
    database = str(tmp_path / "old_approval.db")

    with sqlite3.connect(database) as connection:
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

    create_app({"TESTING": True, "DATABASE": database})

    with sqlite3.connect(database) as connection:
        status = connection.execute(
            "SELECT approval_status FROM audit_log WHERE id = 1"
        ).fetchone()[0]

    assert status == "PENDING"
def test_debug_is_disabled_by_default(tmp_path):
    database = tmp_path / "debug_test.db"

    application = create_app({
        "DATABASE": str(database)
    })

    assert application.config["DEBUG"] is False