"""Enrichment provider contracts: the exact request each lookup sends and how each answer is reduced."""

import json
from urllib.parse import parse_qs, urlsplit

import pytest

from socify.enrichment import providers
from socify.enrichment.providers import EnrichmentFailure

SHA = "a" * 64
KEY = "test-key"  # pragma: allowlist secret - synthetic test key


class Recorder:
    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = []

    def __call__(self, method, url, headers, body):
        self.calls.append({"method": method, "url": url, "headers": headers, "body": body})
        return self.answers.pop(0)


def test_virustotal_looks_up_without_uploading_and_reports_engine_counts():
    transport = Recorder(
        (200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 12, "suspicious": 1, "harmless": 50, "undetected": 7}, "reputation": -40}}})
    )
    result = providers.lookup("virustotal", KEY, transport, "sha256", SHA)
    call = transport.calls[0]
    assert call["method"] == "GET" and call["url"] == f"https://www.virustotal.com/api/v3/files/{SHA}" and call["headers"] == {"x-apikey": KEY}
    assert call["body"] is None
    assert result == {
        "state": "found",
        "summary": {"malicious": 12, "suspicious": 1, "harmless": 50, "undetected": 7, "reputation": -40, "last_analysis_date": None},
    }
    assert providers.lookup("virustotal", KEY, Recorder((404, None)), "domain", "example.com")["state"] == "not_found"


@pytest.mark.parametrize(
    ("status", "code", "retry"),
    [
        (429, "ENRICHMENT_PROVIDER_BUSY", True),
        (503, "ENRICHMENT_PROVIDER_BUSY", True),
        (401, "ENRICHMENT_AUTH_FAILED", False),
        (400, "ENRICHMENT_PROVIDER_REFUSED", False),
    ],
)
def test_provider_errors_are_coded_and_only_transient_ones_retry(status, code, retry):
    with pytest.raises(EnrichmentFailure) as failure:
        providers.lookup("virustotal", KEY, Recorder((status, None)), "ip", "8.8.8.8")
    assert failure.value.code == code and failure.value.retry is retry


def test_abuseipdb_checks_an_address_with_its_key_header():
    answer = {
        "data": {
            "abuseConfidenceScore": 87,
            "totalReports": 120,
            "countryCode": "NL",
            "isp": "Example\nHosting",
            "usageType": "Data Center",
            "isWhitelisted": False,
        }
    }
    transport = Recorder((200, answer))
    result = providers.lookup("abuseipdb", KEY, transport, "ip", "8.8.8.8")
    call = transport.calls[0]
    query = parse_qs(urlsplit(call["url"]).query)
    assert call["url"].startswith("https://api.abuseipdb.com/api/v2/check?") and query == {"ipAddress": ["8.8.8.8"], "maxAgeInDays": ["90"]}
    assert call["headers"] == {"Key": KEY, "Accept": "application/json"}
    assert result["summary"]["abuse_confidence"] == 87 and result["summary"]["isp"] == "Example Hosting" and result["summary"]["whitelisted"] is False


def test_threatfox_searches_exactly_and_keeps_only_this_address_for_ip_indicators():
    transport = Recorder(
        (
            200,
            {
                "query_status": "ok",
                "data": [{"ioc": "evil-example.com", "malware_printable": "Cobalt Strike", "threat_type": "botnet_cc", "confidence_level": 75}],
            },
        )
    )
    result = providers.lookup("threatfox", KEY, transport, "domain", "evil-example.com")
    call = transport.calls[0]
    assert call["method"] == "POST" and call["url"] == "https://threatfox-api.abuse.ch/api/v1/" and call["headers"]["Auth-Key"] == KEY
    assert json.loads(call["body"]) == {"query": "search_ioc", "search_term": "evil-example.com", "exact_match": True}
    assert result["summary"]["malware"] == ["Cobalt Strike"] and result["summary"]["confidence"] == 75
    loose = Recorder((200, {"query_status": "ok", "data": [{"ioc": "8.8.8.80:443"}, {"ioc": "8.8.8.8:443", "malware_printable": "AsyncRAT"}]}))
    assert providers.lookup("threatfox", KEY, loose, "ip", "8.8.8.8")["summary"]["malware"] == ["AsyncRAT"]
    assert json.loads(loose.calls[0]["body"])["exact_match"] is False
    assert providers.lookup("threatfox", KEY, Recorder((200, {"query_status": "no_result"})), "sha256", SHA)["state"] == "not_found"
    with pytest.raises(EnrichmentFailure) as failure:
        providers.lookup("threatfox", KEY, Recorder((200, {"query_status": "unknown_auth_key"})), "sha256", SHA)
    assert failure.value.code == "ENRICHMENT_AUTH_FAILED"


def test_urlhaus_and_malwarebazaar_send_form_queries():
    hosts = Recorder(
        (200, {"query_status": "ok", "url_count": 3, "urls": [{"url_status": "online", "threat": "malware_download", "tags": ["exe", "\u202eexe"]}]})
    )
    result = providers.lookup("urlhaus", KEY, hosts, "domain", "evil-example.com")
    assert hosts.calls[0]["url"] == "https://urlhaus-api.abuse.ch/v1/host/" and parse_qs(hosts.calls[0]["body"].decode()) == {"host": ["evil-example.com"]}
    assert (
        result["summary"]["url_count"] == 3
        and result["summary"]["online"] == 1
        and result["summary"]["threats"] == ["malware_download"]
        and result["summary"]["tags"] == ["exe"]
    )
    samples = Recorder((200, {"query_status": "ok", "data": [{"signature": "AgentTesla", "file_type": "exe", "tags": ["stealer"]}]}))
    found = providers.lookup("malwarebazaar", KEY, samples, "sha256", SHA)
    assert parse_qs(samples.calls[0]["body"].decode()) == {"query": ["get_info"], "hash": [SHA]} and samples.calls[0]["headers"]["Auth-Key"] == KEY
    assert found["summary"]["signature"] == "AgentTesla" and found["summary"]["tags"] == ["stealer"]
    assert providers.lookup("malwarebazaar", KEY, Recorder((200, {"query_status": "hash_not_found"})), "sha256", SHA)["state"] == "not_found"


@pytest.mark.parametrize(
    ("provider", "kind", "value"),
    [
        ("virustotal", "ip", "10.0.0.5"),
        ("virustotal", "ip", "127.0.0.1"),
        ("virustotal", "ip", "100.64.0.1"),
        ("virustotal", "ip", "224.0.0.1"),
        ("virustotal", "domain", "not a domain"),
        ("virustotal", "sha256", "A" * 64),
        ("virustotal", "url", "https://example.com/"),
        ("abuseipdb", "domain", "example.com"),
        ("unknown", "ip", "8.8.8.8"),
    ],
)
def test_nothing_private_or_unsupported_is_sent(provider, kind, value):
    transport = Recorder()
    with pytest.raises(EnrichmentFailure) as failure:
        providers.lookup(provider, KEY, transport, kind, value)
    assert failure.value.code == "ENRICHMENT_NOT_SENDABLE" and transport.calls == []


def test_a_missing_key_is_reported_before_any_request():
    with pytest.raises(EnrichmentFailure) as failure:
        providers.lookup("virustotal", "", Recorder(), "ip", "8.8.8.8")
    assert failure.value.code == "ENRICHMENT_KEY_MISSING"


def test_answers_are_reduced_to_short_clean_values():
    noisy = {"data": {"abuseConfidenceScore": "87", "totalReports": True, "isp": "x" * 500, "usageType": {"nested": 1}, "countryCode": "Saudi Arabia"}}
    summary = providers.lookup("abuseipdb", KEY, Recorder((200, noisy)), "ip", "8.8.8.8")["summary"]
    assert summary["abuse_confidence"] is None and summary["total_reports"] is None and len(summary["isp"]) == 120
    assert summary["usage_type"] is None and summary["country"] == "Sa"


def test_the_kev_catalogue_is_validated_and_reduced():
    document = {
        "title": "CISA Catalog of Known Exploited Vulnerabilities",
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
                "shortDescription": "Command injection in GlobalProtect.",
                "requiredAction": "Apply mitigations per vendor instructions.",
                "dueDate": "2024-04-19",
                "knownRansomwareCampaignUse": "Unknown",
            }
        ],
    }
    catalog = providers.parse_kev(document)
    assert catalog["count"] == 1 and catalog["catalog_version"] == "2026.11.20"
    assert catalog["entries"][0] == {
        "cve": "CVE-2024-3400",
        "vendor": "Palo Alto Networks",
        "product": "PAN-OS",
        "name": "PAN-OS Command Injection Vulnerability",
        "date_added": "2024-04-12",
        "due_date": "2024-04-19",
        "ransomware": "Unknown",
        "action": "Apply mitigations per vendor instructions.",
    }
    transport = Recorder((200, document))
    assert providers.fetch_kev(transport)["count"] == 1 and transport.calls[0]["url"] == providers.KEV_URL
    for bad in ({}, {**document, "vulnerabilities": []}, {**document, "vulnerabilities": [{"cveID": "CVE-24-1"}]}):
        with pytest.raises(ValueError):
            providers.parse_kev(bad)
    with pytest.raises(EnrichmentFailure) as failure:
        providers.fetch_kev(Recorder((200, {"not": "kev"})))
    assert failure.value.code == "KEV_INVALID"
