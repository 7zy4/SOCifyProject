import os
import sqlite3
import tempfile
from pathlib import Path

from .db import connect_path, connect_readonly
from .schema import ensure_schema

# The files SQLite keeps beside a database. A -wal left from an earlier file is replayed into whatever database next
# opens under that name, so a restored file must never meet one.
SIDECARS = ("-wal", "-shm", "-journal")


def verify_database(path: str) -> dict[str, object]:
    connection = connect_readonly(path)
    try:
        integrity = str(connection.execute("PRAGMA integrity_check").fetchone()[0])
        foreign_keys = list(connection.execute("PRAGMA foreign_key_check").fetchall())
        version = connection.execute("SELECT value FROM schema_meta WHERE key = 'schema_version'").fetchone()
        return {
            "integrity": integrity,
            "foreign_key_violations": len(foreign_keys),
            "schema_version": version["value"] if version else None,
            "migration_version": int(connection.execute("PRAGMA user_version").fetchone()[0]),
        }
    finally:
        connection.close()


def backup_database(source: str, destination: str) -> dict[str, object]:
    source_path = Path(source).resolve()
    destination_path = Path(destination).resolve()
    if not source_path.is_file() or source_path == destination_path:
        raise ValueError("source must be an existing database distinct from destination")
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    # A backup holds every team's data: the file is its owner's alone (0600) before the first page is written to it.
    os.close(os.open(destination_path, os.O_WRONLY | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600))
    os.chmod(destination_path, 0o600)
    source_connection = connect_readonly(str(source_path))
    destination_connection = sqlite3.connect(str(destination_path))
    try:
        source_connection.backup(destination_connection)
        # A backup is one self-contained file: the copy leaves WAL mode, so no -wal or -shm file is needed beside it.
        destination_connection.execute("PRAGMA journal_mode = DELETE")
    finally:
        destination_connection.close()
        source_connection.close()
    result = verify_database(str(destination_path))
    if result["integrity"] != "ok" or result["foreign_key_violations"]:
        raise RuntimeError("backup verification failed")
    return result


def _sidecars(path: Path) -> list[Path]:
    return [path.with_name(path.name + suffix) for suffix in SIDECARS]


def _retire_destination(path: Path) -> None:
    """Fold the database being replaced into its own file and remove its sidecars. A database still open elsewhere
    (the application running) refuses the switch out of WAL mode, and the restore stops before anything changes."""
    if path.is_file():
        try:
            connection = sqlite3.connect(str(path), timeout=5)
        except sqlite3.DatabaseError as exc:
            raise RuntimeError("destination database cannot be opened; move it aside before restoring") from exc
        try:
            connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            mode = str(connection.execute("PRAGMA journal_mode = DELETE").fetchone()[0]).lower()
        except sqlite3.OperationalError as exc:
            raise RuntimeError("destination database is in use; stop the application before restoring") from exc
        except sqlite3.DatabaseError:
            # A damaged file is being replaced anyway; only its sidecars must not survive it.
            mode = "delete"
        finally:
            connection.close()
        if mode != "delete":
            raise RuntimeError("destination database is in use; stop the application before restoring")
    for sidecar in _sidecars(path):
        sidecar.unlink(missing_ok=True)


def restore_database(backup: str, destination: str) -> dict[str, object]:
    backup_path = Path(backup).resolve()
    destination_path = Path(destination).resolve()
    if not backup_path.is_file() or backup_path == destination_path:
        raise ValueError("backup must be an existing database distinct from destination")
    source_result = verify_database(str(backup_path))
    if source_result["integrity"] != "ok" or source_result["foreign_key_violations"]:
        raise RuntimeError("backup is not safe to restore")
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(prefix="socify-restore-", suffix=".db", dir=destination_path.parent)
    os.close(descriptor)
    try:
        backup_connection = connect_readonly(str(backup_path))
        restored_connection = sqlite3.connect(temporary_name)
        try:
            backup_connection.backup(restored_connection)
            # The restored copy is one self-contained file, as a backup is; the application turns WAL on when it opens it.
            restored_connection.execute("PRAGMA journal_mode = DELETE")
        finally:
            restored_connection.close()
            backup_connection.close()
        result = verify_database(temporary_name)
        if result["integrity"] != "ok" or result["foreign_key_violations"]:
            raise RuntimeError("restored database verification failed")
        _retire_destination(destination_path)
        os.replace(temporary_name, destination_path)
        return result
    finally:
        for leftover in (Path(temporary_name), *_sidecars(Path(temporary_name))):
            leftover.unlink(missing_ok=True)


def migration_dry_run(source: str) -> dict[str, object]:
    source_path = Path(source).resolve()
    if not source_path.is_file():
        raise ValueError("source database does not exist")
    descriptor, temporary_name = tempfile.mkstemp(prefix="socify-migration-", suffix=".db")
    os.close(descriptor)
    try:
        backup_database(str(source_path), temporary_name)
        connection = connect_path(temporary_name, True)
        try:
            ensure_schema(connection)
        finally:
            connection.close()
        return verify_database(temporary_name)
    finally:
        if os.path.exists(temporary_name):
            os.unlink(temporary_name)
