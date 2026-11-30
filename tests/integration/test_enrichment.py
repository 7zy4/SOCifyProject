"""Indicator enrichment: off by default, private and internal values never leave, lookups through egress, cached claims, KEV."""

import io
import json

import pytest

from scripts import run_egress_worker
from socify.config import EgressSettings
from socify.outbox import connect_outbox, validate_message

SHA = "b" * 64
KEV = {
    "catalogVersion": "2026.11.20",
    "dateReleased": "2026-11-20T15:00:00.000Z",
    "count": 1,
    "vulnerabilities": [
        {
            "cveID": "CVE-2024-3400",
            "vendorProject": "Palo Alto Networks",
            "product": "PAN-OS",
            "vulnerabilityName": "PAN-OS Command Injection Vulnerability",
            "dateAdded": "2024-04-12",
            "shortDescription": "Command injection.",
            "requiredAction": "Apply mitigations per vendor instructions.",
            "dueDate": "2024-04-19",
            "knownRansomwareCampaignUse": "Unknown",
        }
    ],
}


@pytest.fixture
def enrichment(app, tmp_path):
    app.config.update(ENRICHMENT_PROVIDERS=["virustotal", "abuseipdb"], OUTBOX_DATABASE=str(tmp_path / "outbox.db"))
    return app


def _indicators(client, case_id):
    for kind, value in (
        ("ip", "8.8.8.8"),
        ("ip", "10.0.0.5"),
        ("domain", "evil-example.com"),
        ("domain", "files.corp.example.sa"),
        ("domain", "printer.local"),
        ("sha256", SHA),
        ("cve", "cve-2024-3400"),
        ("url", "https://evil-example.com/login"),
    ):
        created = client.post(
            f"/api/cases/{case_id}/records/indicator", json={"type": kind, "value": value, "classification": "observable", "source": "Proxy log"}
        )
        assert created.status_code == 201, (kind, created.json)


def _settings(transport_answers):
    return EgressSettings(
        outbox="",
        allowlist=frozenset({"www.virustotal.com", "api.abuseipdb.com", "www.cisa.gov"}),
        webhooks={},
        webhook_secrets={},
        max_attempts=3,
        smtp={},
        relay_token=None,
        relay_port=8081,
        enrichment_keys={"virustotal": "vt-key", "abuseipdb": "ab-key"},  # pragma: allowlist secret - synthetic keys
    )


def _deliver(app, monkeypatch, answer):
    sent = []

    def fake_transport(settings, limit=256 * 1024, timeout=20.0):
        def transport(method, url, headers, body):
            sent.append((method, url, headers))
            return answer(url)

        return transport

    monkeypatch.setattr(run_egress_worker, "enrichment_transport", fake_transport)
    settings = _settings(None)
    outbox = connect_outbox(app.config["OUTBOX_DATABASE"])
    try:
        while run_egress_worker.deliver_one(outbox, settings):
            pass
    finally:
        outbox.close()
    return sent


def test_enrichment_is_off_until_egress_and_the_manager_turn_it_on(enrichment, client, login_as, autopsy_case):
    login_as("analyst")
    _indicators(client, autopsy_case)
    view = client.get(f"/api/cases/{autopsy_case}/enrichment").json
    assert view["egress_enabled"] is False and view["providers"] == []
    assert client.post(f"/api/cases/{autopsy_case}/enrichment", json={"all": True}).json["error"]["code"] == "EGRESS_DISABLED"
    login_as("soc_manager")
    settings = client.get("/api/enrichment/settings").json
    assert [(item["name"], item["enabled"]) for item in settings["providers"]] == [("virustotal", False), ("abuseipdb", False)]
    refused = client.put("/api/enrichment/settings", json={"providers": ["virustotal"], "internal_domains": []})
    assert refused.status_code == 409 and refused.json["error"]["code"] == "EGRESS_DISABLED"
    enrichment.config.update(EGRESS_ENABLED=True)
    login_as("analyst")
    assert client.post(f"/api/cases/{autopsy_case}/enrichment", json={"all": True}).json["error"]["code"] == "ENRICHMENT_DISABLED"
    assert client.put("/api/enrichment/settings", json={"providers": ["virustotal"], "internal_domains": []}).status_code == 403
    login_as("soc_manager")
    for bad in ({"providers": ["shodan"], "internal_domains": []}, {"providers": [], "internal_domains": ["bad domain"]}, {"providers": []}):
        assert client.put("/api/enrichment/settings", json=bad).status_code == 422, bad


def test_only_public_values_leave_and_answers_come_back_as_cached_claims(enrichment, client, login_as, autopsy_case, monkeypatch, database):
    enrichment.config.update(EGRESS_ENABLED=True)
    login_as("soc_manager")
    saved = client.put("/api/enrichment/settings", json={"providers": ["virustotal", "abuseipdb"], "internal_domains": ["corp.example.sa"]})
    assert saved.status_code == 200 and saved.json["internal_domains"] == ["corp.example.sa"]
    login_as("analyst")
    _indicators(client, autopsy_case)
    view = client.get(f"/api/cases/{autopsy_case}/enrichment").json
    reasons = {(item["type"], item["value"]): item["skip_reason"] for item in view["items"]}
    assert reasons == {
        ("ip", "8.8.8.8"): None,
        ("ip", "10.0.0.5"): "private_address",
        ("domain", "evil-example.com"): None,
        ("domain", "files.corp.example.sa"): "internal_domain",
        ("domain", "printer.local"): "internal_domain",
        ("sha256", SHA): None,
        ("cve", "CVE-2024-3400"): None,
    }
    queued = client.post(f"/api/cases/{autopsy_case}/enrichment", json={"all": True})
    assert queued.status_code == 202 and queued.json == {"queued": 4, "fresh": 0, "skipped": 4, "truncated": 0}
    outbox = connect_outbox(enrichment.config["OUTBOX_DATABASE"])
    payloads = [json.loads(row["payload"]) for row in outbox.execute("SELECT payload FROM outbox_messages WHERE kind = 'enrichment' ORDER BY id")]
    outbox.close()
    sent_values = {item["indicator_value"] for item in payloads}
    assert sent_values == {"8.8.8.8", "evil-example.com", SHA}
    assert not {"10.0.0.5", "files.corp.example.sa", "printer.local", "CVE-2024-3400"} & sent_values

    def answer(url):
        if "abuseipdb" in url:
            return 200, {"data": {"abuseConfidenceScore": 0, "totalReports": 0}}
        if url.endswith("/domains/evil-example.com"):
            return 404, None
        return 200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 9, "suspicious": 0, "harmless": 60, "undetected": 5}}}}

    sent = _deliver(enrichment, monkeypatch, answer)
    assert len(sent) == 4 and all(headers.get("x-apikey") == "vt-key" or headers.get("Key") == "ab-key" for _method, _url, headers in sent)
    results = {
        (item["value"], result["provider"]): result for item in client.get(f"/api/cases/{autopsy_case}/enrichment").json["items"] for result in item["results"]
    }
    assert results[(SHA, "virustotal")]["state"] == "found" and results[(SHA, "virustotal")]["summary"]["malicious"] == 9
    assert results[("evil-example.com", "virustotal")]["state"] == "not_found" and results[("8.8.8.8", "abuseipdb")]["fresh"] is True
    again = client.post(f"/api/cases/{autopsy_case}/enrichment", json={"type": "ip", "value": "8.8.8.8"}).json
    assert again == {"queued": 0, "fresh": 2, "skipped": 0, "truncated": 0}
    assert client.post(f"/api/cases/{autopsy_case}/enrichment", json={"type": "ip", "value": "9.9.9.9"}).json["error"]["code"] == "INDICATOR_NOT_IN_CASE"
    custody = database.execute(
        "SELECT COUNT(*) FROM autopsy_custody WHERE case_id = ? AND action = 'indicators_enrichment_requested'", (autopsy_case,)
    ).fetchone()[0]
    assert custody == 1
    login_as("instructor")
    assert client.get(f"/api/cases/{autopsy_case}/enrichment").status_code == 404


def test_a_failed_lookup_is_recorded_and_can_be_requested_again(enrichment, client, login_as, autopsy_case, monkeypatch):
    enrichment.config.update(EGRESS_ENABLED=True, ENRICHMENT_PROVIDERS=["virustotal"])
    login_as("soc_manager")
    client.put("/api/enrichment/settings", json={"providers": ["virustotal"], "internal_domains": []})
    login_as("analyst")
    client.post(f"/api/cases/{autopsy_case}/records/indicator", json={"type": "sha256", "value": SHA, "classification": "observable", "source": "EDR"})
    client.post(f"/api/cases/{autopsy_case}/enrichment", json={"all": True})
    _deliver(enrichment, monkeypatch, lambda url: (401, None))
    result = client.get(f"/api/cases/{autopsy_case}/enrichment").json["items"][0]["results"][0]
    assert result["state"] == "failed" and result["error_code"] == "ENRICHMENT_AUTH_FAILED" and result["fresh"] is False
    assert client.post(f"/api/cases/{autopsy_case}/enrichment", json={"all": True}).json["queued"] == 1


def test_the_kev_catalogue_comes_from_an_upload_or_through_egress_and_marks_case_cves(enrichment, client, login_as, autopsy_case, monkeypatch):
    login_as("analyst")
    client.post(
        f"/api/cases/{autopsy_case}/records/indicator", json={"type": "cve", "value": "CVE-2024-3400", "classification": "observable", "source": "Scanner"}
    )
    upload = {"file": (io.BytesIO(json.dumps(KEV).encode()), "known_exploited_vulnerabilities.json")}
    assert client.post("/api/enrichment/kev", data=upload, content_type="multipart/form-data").status_code == 403
    login_as("soc_manager")
    bad = {"file": (io.BytesIO(b'{"vulnerabilities": []}'), "kev.json")}
    assert client.post("/api/enrichment/kev", data=bad, content_type="multipart/form-data").status_code == 422
    upload = {"file": (io.BytesIO(json.dumps(KEV).encode()), "known_exploited_vulnerabilities.json")}
    stored = client.post("/api/enrichment/kev", data=upload, content_type="multipart/form-data")
    assert stored.status_code == 201 and stored.json["kev"]["entry_count"] == 1 and stored.json["kev"]["source"] == "upload"
    item = client.get(f"/api/cases/{autopsy_case}/enrichment").json["items"][0]
    assert item["kev"]["name"] == "PAN-OS Command Injection Vulnerability" and item["kev"]["due_date"] == "2024-04-19"
    assert client.post("/api/enrichment/kev/sync").json["error"]["code"] == "EGRESS_DISABLED"
    enrichment.config.update(EGRESS_ENABLED=True)
    assert client.post("/api/enrichment/kev/sync").json["kev"]["state"] == "pending"
    assert client.post("/api/enrichment/kev/sync").json["error"]["code"] == "KEV_SYNC_RUNNING"
    newer = {**KEV, "catalogVersion": "2026.11.27", "vulnerabilities": [*KEV["vulnerabilities"], {**KEV["vulnerabilities"][0], "cveID": "CVE-2025-0282"}]}
    sent = _deliver(enrichment, monkeypatch, lambda url: (200, newer))
    assert sent[0][1] == "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    kev = client.get("/api/enrichment/settings").json["kev"]
    assert kev["state"] == "ready" and kev["source"] == "egress" and kev["entry_count"] == 2 and kev["catalog_version"] == "2026.11.27"


@pytest.mark.parametrize(
    "payload",
    [
        {"provider": "virustotal", "indicator_type": "ip", "indicator_value": "10.1.2.3"},
        {"provider": "virustotal", "indicator_type": "ip", "indicator_value": 134744072},
        {"provider": "abuseipdb", "indicator_type": "domain", "indicator_value": "example.com"},
        {"provider": "virustotal", "indicator_type": "url", "indicator_value": "https://example.com/"},
        {"provider": "virustotal", "indicator_type": "sha256", "indicator_value": SHA, "case": "CASE-1"},
    ],
)
def test_the_outbox_refuses_enrichment_messages_that_could_leak(payload):
    with pytest.raises(ValueError):
        validate_message("enrichment", payload["provider"], payload)
    with pytest.raises(ValueError):
        validate_message("enrichment", "cisa_kev", {"operation": "kev_sync", "extra": 1})


def test_a_finished_kev_sync_read_by_two_requests_is_stored_and_audited_once(enrichment, client, login_as, monkeypatch, database, user_ids):
    """Two pages open at once read the same finished catalogue message. Only the request that claims the pending
    catalogue stores it; before the fix both replaced the entries and both wrote a kev_updated audit entry."""
    from flask import g

    from socify import enrichment as module
    from socify import outbox

    login_as("soc_manager")
    enrichment.config.update(EGRESS_ENABLED=True)
    assert client.post("/api/enrichment/kev/sync").json["kev"]["state"] == "pending"
    _deliver(enrichment, monkeypatch, lambda url: (200, KEV))
    # Delivery is done, but nothing has read the result back yet.
    assert database.execute("SELECT state FROM kev_catalogs WHERE workspace_id = 1").fetchone()[0] == "pending"
    original = outbox.connect_outbox
    started, nested = [], []

    def other_request_first(path):
        if not started:
            started.append(True)
            nested.append(module.sync_results(1))
        return original(path)

    monkeypatch.setattr(outbox, "connect_outbox", other_request_first)
    with enrichment.test_request_context():
        g.current_user = {"id": user_ids["soc_manager"], "workspace_id": 1, "role": "soc_manager"}
        assert module.sync_results(1) == 0
    assert nested == [1]
    assert database.execute("SELECT COUNT(*) FROM security_audit_logs WHERE action = 'kev_updated'").fetchone()[0] == 1
    assert database.execute("SELECT state, entry_count FROM kev_catalogs WHERE workspace_id = 1").fetchone()[:] == ("ready", 1)
