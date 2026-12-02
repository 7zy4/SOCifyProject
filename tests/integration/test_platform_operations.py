import json
import sqlite3
from collections.abc import Callable
from pathlib import Path

import pytest
from flask.testing import FlaskClient

from socify.attack_snapshot import load_stix_snapshot
from socify.operations import backup_database, migration_dry_run, restore_database, verify_database


def test_platform_read_models_and_ui_routes(client: FlaskClient, login_as: Callable[[str], None]) -> None:
    assert client.get("/health/live").json["status"] == "live"
    assert client.get("/health/ready").json["status"] == "ready"
    assert client.get("/test").status_code == 404  # the old redirect-only route was removed
    login_as("admin")
    for path in ("/cases", "/my-tasks", "/team", "/playbooks", "/analysis-library", "/audit", "/admin", "/profile", "/monitoring", "/reports"):
        response = client.get(path)
        assert response.status_code == 200, path
        assert 'dir="rtl"' in response.text
    for path in ("/api/health", "/api/admin/role-matrix"):
        assert client.get(path).status_code == 200
    assert client.get("/api/audit?page=invalid").status_code == 400
    audit = client.get("/api/audit?page=1&page_size=10&action=login&resource=session")
    assert audit.status_code == 200
    assert audit.json["page_size"] == 10


def test_attack_snapshot_loads_compact_and_stix_formats(tmp_path: Path, database: sqlite3.Connection) -> None:
    compact = {
        "techniques": [
            {
                "technique_id": "T9999",
                "name": "Synthetic Technique",
                "tactics": ["discovery"],
                "description": "Sample fixture",
                "source_url": "https://attack.mitre.org/",
                "is_subtechnique": False,
            }
        ]
    }
    compact_path = tmp_path / "compact.json"
    compact_path.write_text(json.dumps(compact), encoding="utf-8")
    assert load_stix_snapshot(database, str(compact_path), "test", allow_partial=True) == 1
    assert database.execute("SELECT name FROM attack_techniques WHERE technique_id = 'T9999'").fetchone()[0] == "Synthetic Technique"
    stix = {
        "objects": [
            {
                "type": "attack-pattern",
                "name": "Synthetic Sub-technique",
                "description": "Fixture",
                "x_mitre_is_subtechnique": True,
                "external_references": [{"source_name": "mitre-attack", "external_id": "T9999.001"}],
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
            },
            {"type": "identity", "name": "ignored"},
        ]
    }
    stix_path = tmp_path / "stix.json"
    stix_path.write_text(json.dumps(stix), encoding="utf-8")
    assert load_stix_snapshot(database, str(stix_path), "test-2", allow_partial=True) == 1
    invalid = tmp_path / "invalid.json"
    invalid.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError):
        load_stix_snapshot(database, str(invalid), "bad")


def test_backup_restore_and_migration_drill(app, tmp_path: Path) -> None:
    source = Path(app.config["DATABASE"])
    backup = tmp_path / "backup.db"
    restored = tmp_path / "restored.db"
    assert verify_database(str(source))["integrity"] == "ok"
    assert backup_database(str(source), str(backup))["foreign_key_violations"] == 0
    assert restore_database(str(backup), str(restored))["integrity"] == "ok"
    assert migration_dry_run(str(restored))["schema_version"] == "2"
    with pytest.raises(ValueError):
        backup_database(str(tmp_path / "missing.db"), str(backup))
    with pytest.raises(ValueError):
        restore_database(str(tmp_path / "missing.db"), str(restored))
    with pytest.raises(ValueError):
        migration_dry_run(str(tmp_path / "missing.db"))


def _wal_database(path: Path, value: str) -> sqlite3.Connection:
    connection = sqlite3.connect(str(path), isolation_level=None)
    connection.execute("PRAGMA journal_mode = WAL")
    connection.execute("PRAGMA wal_autocheckpoint = 0")
    connection.execute("CREATE TABLE IF NOT EXISTS marker(value TEXT)")
    connection.execute("INSERT INTO marker(value) VALUES (?)", (value,))
    return connection


def test_restore_never_replays_the_replaced_database_write_ahead_log(app, tmp_path: Path) -> None:
    backup = tmp_path / "backup.db"
    backup_database(str(app.config["DATABASE"]), str(backup))
    destination = tmp_path / "live.db"
    # The database being replaced holds committed rows only in its -wal file.
    holder = _wal_database(destination, "from the replaced database")
    stale = destination.with_name(destination.name + "-wal")
    assert stale.stat().st_size > 0
    # While it is open elsewhere the restore refuses, and nothing beside it changes.
    with pytest.raises(RuntimeError, match="in use"):
        restore_database(str(backup), str(destination))
    assert stale.exists()
    holder.close()
    # A -wal left by a process that ended without closing is folded in or removed, never applied to the restored file.
    leftover = _wal_database(destination, "left behind")
    wal = stale.read_bytes()
    leftover.close()
    stale.write_bytes(wal)
    result = restore_database(str(backup), str(destination))
    assert result["integrity"] == "ok"
    for suffix in ("-wal", "-shm", "-journal"):
        assert not destination.with_name(destination.name + suffix).exists(), suffix
    restored = sqlite3.connect(str(destination))
    try:
        assert restored.execute("SELECT name FROM sqlite_master WHERE name = 'marker'").fetchone() is None
        assert restored.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert restored.execute("SELECT value FROM schema_meta WHERE key = 'schema_version'").fetchone()[0] == "2"
    finally:
        restored.close()
    assert not list(tmp_path.glob("socify-restore-*"))


def test_source_crud_validation_and_explicit_connector_status(client: FlaskClient, login_as: Callable[[str], None]) -> None:
    login_as("admin")
    assert client.post("/api/sources", json={}).status_code == 422
    assert client.post("/api/sources", json={"name": "x", "type": "unknown"}).status_code == 422
    created = client.post("/api/sources", json={"name": "Sample file", "type": "file", "credential": "temporary-secret"})
    assert created.status_code == 201
    source_id = created.json["id"]
    listed = client.get("/api/sources")
    source = next(item for item in listed.json if item["id"] == source_id)
    assert source["credentials_stored"] is True
    assert "credential_ciphertext" not in source
    assert client.patch(f"/api/sources/{source_id}", json={}).status_code == 422
    updated = client.patch(f"/api/sources/{source_id}", json={"name": "Sample file updated", "credential": None})
    assert updated.status_code == 200
    assert updated.json["credentials_stored"] is False
    tested = client.post(f"/api/sources/{source_id}/test")
    assert tested.status_code == 200
    assert tested.json["status"] == "connected"
    assert client.delete(f"/api/sources/{source_id}").status_code == 204
    resumed = client.patch(f"/api/sources/{source_id}", json={"is_active": True})
    assert resumed.json["is_active"] == 1 and resumed.json["status"] == "not_tested"
    stopped = client.patch(f"/api/sources/{source_id}", json={"is_active": False})
    assert stopped.json["is_active"] == 0 and stopped.json["status"] == "disabled"
    assert client.patch("/api/sources/999999", json={"name": "Missing"}).status_code == 404


def test_auth_profile_session_and_admin_validation(client: FlaskClient, login_as: Callable[[str], None], user_ids: dict[str, int]) -> None:
    assert client.get("/login").status_code == 200
    assert client.get("/register").status_code == 200
    assert client.post("/api/auth/login", json={}).status_code == 401
    assert client.post("/api/auth/register", json={}).status_code == 403
    login_as("admin")
    assert client.get("/api/auth/me").status_code == 200
    assert client.get("/api/auth/sessions").status_code == 200
    assert client.delete("/api/auth/sessions/999999").status_code == 404
    users = client.get("/api/admin/users")
    assert users.status_code == 200
    analyst_id = user_ids["analyst"]
    assert client.patch(f"/api/admin/users/{analyst_id}", json={}).status_code == 422
    assert client.patch(f"/api/admin/users/{analyst_id}", json={"role": "invalid"}).status_code == 422
    assert client.patch("/api/admin/users/999999", json={"is_active": True}).status_code == 404
    assert client.delete("/api/admin/users/999999/mfa").status_code == 422
