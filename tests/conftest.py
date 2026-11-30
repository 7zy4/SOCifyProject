import hashlib
import os
import secrets
import shutil
import sqlite3
import sys
import zlib
from collections.abc import Callable, Iterator
from datetime import timedelta
from pathlib import Path

import pytest
from flask import Flask
from flask.testing import FlaskClient

from socify import create_app
from socify.db import connect_path, get_db, transaction
from socify.events import ingest_event
from socify.schema import ensure_schema
from socify.seeding import seed_demo_data
from socify.timeutils import utc_now

DEMO_LOGIN_VALUE = "Demo-Safe-Password-2026!"

# The isolation, POSIX permission and native rendering contracts are verified on Linux, where the product runs.
linux_only = pytest.mark.skipif(sys.platform != "linux", reason="requires Linux isolation, POSIX file permissions or native rendering libraries")


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """With SOCIFY_TEST_SHARD=<index>/<total>, run one share of the tests so CI can spread the browser suite.

    A stable hash of each test's id picks its shard, so every test runs in exactly one shard on every machine.
    """
    shard = os.environ.get("SOCIFY_TEST_SHARD")
    if not shard:
        return
    index, total = (int(part) for part in shard.split("/"))
    if not 1 <= index <= total:
        raise pytest.UsageError(f"SOCIFY_TEST_SHARD must be <index>/<total> with 1 <= index <= total, not {shard}")
    kept, other = [], []
    for item in items:
        (kept if zlib.crc32(item.nodeid.encode()) % total == index - 1 else other).append(item)
    if other:
        config.hook.pytest_deselected(items=other)
        items[:] = kept


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    """Stop this process's shared Playwright driver and Chromium (tests.e2e.browser_helpers), if a journey started them.

    Under pytest-xdist each worker is its own session and process, so each closes its own browser."""
    helpers = sys.modules.get("tests.e2e.browser_helpers")
    if helpers is not None:
        helpers.stop_shared_playwright()


def issue_session(app: Flask, user_id: int, workspace_id: int = 1) -> str:
    """Record a server-side session as a successful login does and return the browser's raw session identifier.

    Requests are authenticated through auth_sessions in tests exactly as in production; there is no test-only bypass.
    """
    raw = secrets.token_urlsafe(32)
    now = utc_now()
    connection = sqlite3.connect(str(app.config["DATABASE"]))
    try:
        connection.execute(
            "INSERT INTO auth_sessions (session_hash, user_id, workspace_id, created_at, last_seen_at, expires_at, ip_address, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                hashlib.sha256(raw.encode()).hexdigest(),
                user_id,
                workspace_id,
                now.isoformat().replace("+00:00", "Z"),
                now.isoformat().replace("+00:00", "Z"),
                (now + app.permanent_session_lifetime).isoformat().replace("+00:00", "Z"),
                "127.0.0.1",
                "pytest",
            ),
        )
        connection.commit()
    finally:
        connection.close()
    return raw


@pytest.fixture
def autopsy_case(app, client, login_as):
    login_as("analyst")
    response = client.post(
        "/api/cases", json={"title": "Internal incident review", "reason": "alert_review", "objective": "Establish impact from retained evidence"}
    )
    assert response.status_code == 201, response.json
    return response.json["id"]


@pytest.fixture(scope="session")
def template_database(tmp_path_factory: pytest.TempPathFactory) -> Path:
    # Session-scoped, so built once per process; under pytest-xdist every worker has its own session and its own base
    # temporary directory, so workers never share (or contend on) a template or a test database.
    path = tmp_path_factory.mktemp("socify-template") / "template.db"
    connection = connect_path(str(path), True)
    try:
        ensure_schema(connection)
        seed_demo_data(connection, DEMO_LOGIN_VALUE)
    finally:
        connection.close()
    return path


@pytest.fixture
def app(tmp_path: Path, template_database: Path) -> Iterator[Flask]:
    database = tmp_path / "test.db"
    shutil.copy2(template_database, database)
    application = create_app(
        {
            "DATABASE": str(database),
            "TESTING": True,
            # Independent tool suites exercise the existing tools independently of the new intake/selection policy.
            # tests/integration/test_workspace.py covers the production-default policy explicitly.
            "REQUIRE_CASE_APPROVAL": False,
            "REQUIRE_INVESTIGATION_SELECTION": False,
            "WTF_CSRF_ENABLED": False,
            "SECRET_KEY": "test-session-key",
            "CREDENTIAL_KEY": "test-credential-key",
            "RATE_LIMIT_LOGIN_ATTEMPTS": 3,
            "MAX_CONTENT_LENGTH": 2 * 1024 * 1024,
            "MAX_IMPORT_ROWS": 10000,
        }
    )
    yield application


@pytest.fixture
def client(app: Flask) -> FlaskClient:
    return app.test_client()


@pytest.fixture
def database(app: Flask) -> Iterator[sqlite3.Connection]:
    connection = sqlite3.connect(app.config["DATABASE"], isolation_level=None)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    yield connection
    connection.close()


@pytest.fixture
def user_ids(database: sqlite3.Connection) -> dict[str, int]:
    rows = database.execute("SELECT id, role FROM users").fetchall()
    return {str(row["role"]): int(row["id"]) for row in rows}


@pytest.fixture
def login_as(app: Flask, client: FlaskClient, user_ids: dict[str, int]) -> Callable[[str], None]:
    def authenticate(role: str) -> None:
        with client.session_transaction() as browser_session:
            browser_session.clear()
            browser_session["user_id"] = user_ids[role]
            browser_session["workspace_id"] = 1
            browser_session["user_role"] = role
            browser_session["session_id"] = issue_session(app, user_ids[role])

    return authenticate


@pytest.fixture
def invite(app: Flask, user_ids: dict[str, int]) -> Callable[..., str]:
    """Issue a team invitation as the manager's invitation view stores it and return the token the invitee receives."""

    def issue(email: str, role: str = "analyst") -> str:
        token = secrets.token_urlsafe(32)
        connection = sqlite3.connect(str(app.config["DATABASE"]))
        try:
            connection.execute(
                "INSERT INTO team_invitations (workspace_id, email, role, token_hash, created_by, expires_at) VALUES (1, ?, ?, ?, ?, ?)",
                (
                    email.strip().lower(),
                    role,
                    hashlib.sha256(token.encode()).hexdigest(),
                    user_ids["soc_manager"],
                    (utc_now() + timedelta(days=1)).isoformat().replace("+00:00", "Z"),
                ),
            )
            connection.commit()
        finally:
            connection.close()
        return token

    return issue


@pytest.fixture
def store_event(app: Flask, user_ids: dict[str, int]) -> Callable[..., int]:
    """Store one event through socify.events.ingest_event, the function every producer uses, and return its row id."""

    def store(payload: dict[str, object], role: str = "analyst") -> int:
        with app.app_context(), transaction():
            return ingest_event(get_db(), dict(payload), user_ids[role], 1)[0]

    return store


@pytest.fixture
def event_payload() -> dict[str, object]:
    return {
        "source": "acceptance-fixture",
        "source_type": "synthetic",
        "severity": "medium",
        "category": "authentication",
        "event_type": "failed_login",
        "title": "Synthetic failed login",
        "description": "Isolated acceptance event",
        "source_ip": "198.51.100.20",
        "username": "amina",
        "hostname": "idp-lab-01",
        "action": "login",
        "outcome": "failed",
        "raw_payload": {"synthetic": True, "outcome": "failed", "action": "login"},
    }
