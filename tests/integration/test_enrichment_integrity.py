"""Enrichment keeps SOCify's database and the outbox consistent: lookups are claimed and committed before their outbox
messages are written, a failure in between is compensated, a KEV sync can never stay "pending" for ever, terminal
cases take no lookups, and reserved internal names never pass the final send check."""

import sqlite3
from datetime import timedelta

import pytest

from socify.enrichment.providers import RESERVED_SUFFIXES, reserved_domain, sendable
from socify.outbox import connect_outbox, validate_message
from socify.timeutils import utc_now

SHA = "e" * 64


@pytest.fixture
def enrichment(app, tmp_path, client, login_as):
    app.config.update(ENRICHMENT_PROVIDERS=["virustotal"], OUTBOX_DATABASE=str(tmp_path / "outbox.db"), EGRESS_ENABLED=True)
    login_as("soc_manager")
    assert client.put("/api/enrichment/settings", json={"providers": ["virustotal"], "internal_domains": []}).status_code == 200
    return app


def _indicator(client, case_id, kind="sha256", value=SHA):
    created = client.post(f"/api/cases/{case_id}/records/indicator", json={"type": kind, "value": value, "classification": "observable", "source": "EDR"})
    assert created.status_code == 201, created.json


def _old(delta):
    return (utc_now() - delta).isoformat().replace("+00:00", "Z")


def test_lookups_are_committed_before_their_outbox_messages_are_written(enrichment, client, login_as, autopsy_case, database, monkeypatch):
    from socify import outbox as outbox_module
    from socify.db import get_db

    login_as("analyst")
    _indicator(client, autopsy_case)
    seen = []
    original = outbox_module.enqueue

    def spy(*args, **kwargs):
        seen.append((get_db().in_transaction, database.execute("SELECT state, outbox_id FROM enrichment_results").fetchone()[:]))
        return original(*args, **kwargs)

    monkeypatch.setattr(outbox_module, "enqueue", spy)
    answer = client.post(f"/api/cases/{autopsy_case}/enrichment", json={"all": True})
    assert answer.status_code == 202 and answer.json["queued"] == 1
    assert seen == [(False, ("pending", None))]
    row = database.execute("SELECT state, outbox_id FROM enrichment_results").fetchone()
    assert row["state"] == "pending" and row["outbox_id"] is not None


def test_a_lookup_that_cannot_be_queued_is_failed_at_once_and_can_be_asked_again(enrichment, client, login_as, autopsy_case, database, monkeypatch):
    from socify import outbox as outbox_module

    login_as("analyst")
    _indicator(client, autopsy_case)

    def broken(*_args, **_kwargs):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(outbox_module, "enqueue", broken)
    answer = client.post(f"/api/cases/{autopsy_case}/enrichment", json={"all": True})
    assert answer.status_code == 202 and answer.json["queued"] == 0
    assert database.execute("SELECT state, error_code FROM enrichment_results").fetchone()[:] == ("failed", "ENRICHMENT_QUEUE_FAILED")
    monkeypatch.undo()
    assert client.post(f"/api/cases/{autopsy_case}/enrichment", json={"all": True}).json["queued"] == 1


def test_a_claim_that_never_got_its_message_is_failed_once_stale(enrichment, client, login_as, autopsy_case, database):
    login_as("analyst")
    _indicator(client, autopsy_case)
    database.execute(
        "INSERT INTO enrichment_results(workspace_id, provider, indicator_type, indicator_value, state, outbox_id, requested_at) VALUES (1, 'virustotal', 'sha256', ?, 'pending', NULL, ?)",
        (SHA, _old(timedelta(hours=2))),
    )
    result = client.get(f"/api/cases/{autopsy_case}/enrichment").json["items"][0]["results"][0]
    assert result["state"] == "failed" and result["error_code"] == "ENRICHMENT_QUEUE_LOST" and result["fresh"] is False


@pytest.mark.parametrize("status", ["closed", "cancelled"])
def test_a_terminal_case_takes_no_lookups(enrichment, client, login_as, autopsy_case, database, status):
    login_as("analyst")
    _indicator(client, autopsy_case)
    database.execute("UPDATE incident_cases SET status = ? WHERE id = ?", (status, autopsy_case))
    assert client.get(f"/api/cases/{autopsy_case}/enrichment").json["can_request"] is False
    refused = client.post(f"/api/cases/{autopsy_case}/enrichment", json={"all": True})
    assert refused.status_code == 409 and refused.json["error"]["code"] == "CASE_CLOSED"
    assert database.execute("SELECT COUNT(*) FROM enrichment_results").fetchone()[0] == 0


# The KEV catalogue sync ---------------------------------------------------------------------------------------------------


def test_a_stale_pending_kev_sync_never_blocks_the_next_one(enrichment, client, login_as, database):
    login_as("soc_manager")
    database.execute(
        "INSERT INTO kev_catalogs(workspace_id, state, outbox_id, updated_at) VALUES (1, 'pending', 999, ?) "
        "ON CONFLICT(workspace_id) DO UPDATE SET state = 'pending', outbox_id = 999, updated_at = excluded.updated_at",
        (_old(timedelta(hours=3)),),
    )
    started = client.post("/api/enrichment/kev/sync")
    assert started.status_code == 202 and started.json["kev"]["state"] == "pending"
    assert client.post("/api/enrichment/kev/sync").json["error"]["code"] == "KEV_SYNC_RUNNING"


def test_a_kev_sync_whose_message_failed_or_vanished_ends_as_failed(enrichment, client, login_as, database):
    login_as("soc_manager")
    assert client.post("/api/enrichment/kev/sync").status_code == 202
    message = database.execute("SELECT outbox_id FROM kev_catalogs WHERE workspace_id = 1").fetchone()[0]
    outbox = connect_outbox(enrichment.config["OUTBOX_DATABASE"])
    outbox.execute("UPDATE outbox_messages SET status = 'failed', last_error = 'KEV_FETCH_FAILED' WHERE id = ?", (message,))
    outbox.commit()
    # A failed message is not a running sync: a new one starts at once.
    assert client.post("/api/enrichment/kev/sync").status_code == 202
    message = database.execute("SELECT outbox_id FROM kev_catalogs WHERE workspace_id = 1").fetchone()[0]
    outbox.execute("DELETE FROM outbox_messages WHERE id = ?", (message,))
    outbox.commit()
    outbox.close()
    kev = client.get("/api/enrichment/settings").json["kev"]
    assert kev["state"] == "failed" and kev["error_code"] == "KEV_SYNC_LOST"


def test_two_kev_syncs_at_once_start_one(enrichment, client, login_as, database, monkeypatch):
    from socify import enrichment as module
    from socify import outbox as outbox_module

    login_as("soc_manager")
    nested = []
    original = outbox_module.enqueue

    def second_request_meanwhile(*args, **kwargs):
        # The other manager's request arrives once this one has committed its claim.
        if not nested:
            nested.append(client.post("/api/enrichment/kev/sync").json)
        return original(*args, **kwargs)

    monkeypatch.setattr(outbox_module, "enqueue", second_request_meanwhile)
    assert client.post("/api/enrichment/kev/sync").status_code == 202
    assert nested[0]["error"]["code"] == "KEV_SYNC_RUNNING"
    outbox = connect_outbox(enrichment.config["OUTBOX_DATABASE"])
    assert outbox.execute("SELECT COUNT(*) FROM outbox_messages WHERE target = 'cisa_kev'").fetchone()[0] == 1
    outbox.close()
    assert timedelta(hours=1) == module.KEV_PENDING_TIMEOUT


def test_a_kev_sync_that_cannot_be_queued_fails_cleanly(enrichment, client, login_as, database, monkeypatch):
    from socify import outbox as outbox_module

    login_as("soc_manager")

    def broken(*_args, **_kwargs):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(outbox_module, "enqueue", broken)
    refused = client.post("/api/enrichment/kev/sync")
    assert refused.status_code == 503 and refused.json["error"]["code"] == "KEV_QUEUE_FAILED"
    assert database.execute("SELECT state, error_code FROM kev_catalogs WHERE workspace_id = 1").fetchone()[:] == ("failed", "KEV_QUEUE_FAILED")
    monkeypatch.undo()
    assert client.post("/api/enrichment/kev/sync").status_code == 202


# The final send check -------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["printer.local", "files.internal", "dc01.corp", "nas.lan", "router.home", "tv.home.arpa", "box.localhost", "pc.localdomain"])
def test_reserved_internal_names_fail_the_one_check_every_layer_applies(name):
    assert reserved_domain(name) and not sendable("domain", name)
    # The outbox applies the same check, so a message built around the application is refused too.
    with pytest.raises(ValueError):
        validate_message("enrichment", "virustotal", {"provider": "virustotal", "indicator_type": "domain", "indicator_value": name})


def test_public_names_that_only_contain_a_reserved_word_still_pass():
    for name in ("local-news.com", "internal.example.org.sa", "corp.com", "home.depot.com"):
        assert sendable("domain", name), name
    assert set(RESERVED_SUFFIXES) >= {"local", "internal", "corp", "lan", "home", "home.arpa", "localhost", "localdomain"}


def test_the_egress_lookup_refuses_a_reserved_name_before_any_request():
    from socify.enrichment.providers import EnrichmentFailure, lookup

    calls = []
    with pytest.raises(EnrichmentFailure) as failure:
        lookup("virustotal", "key", lambda *args: calls.append(args) or (200, {}), "domain", "fileserver.corp")
    assert failure.value.code == "ENRICHMENT_NOT_SENDABLE" and calls == []
