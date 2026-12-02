"""SOCIFY_HTTPS=1 behind a TLS proxy: requests count as HTTPS from the operator's setting, so form posts get the strict
same-origin Referer check, and the large-upload paths accept their documented sizes before any form parsing."""

import io
import re

import pytest

from socify import create_app
from socify.request_limits import LARGE_UPLOAD_LIMITS, MULTIPART_SLACK
from tests.conftest import DEMO_LOGIN_VALUE


def token(response) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', response.text)
    assert match, response.text[:400]
    return match.group(1)


@pytest.fixture
def https_app(app):
    secure = create_app(
        {
            "DATABASE": app.config["DATABASE"],
            "TESTING": True,
            "SECRET_KEY": "test-session-key",
            "CREDENTIAL_KEY": "test-credential-key",
            "SESSION_COOKIE_SECURE": True,
        }
    )
    return secure


def test_requests_are_https_from_the_setting_and_never_from_a_client_header(https_app, app):
    seen = {}

    @https_app.get("/__scheme")
    def scheme():
        from flask import request

        seen["secure"] = request.is_secure
        return "ok"

    # NGINX speaks plain HTTP to the application; the setting alone makes the request secure.
    assert https_app.test_client().get("/__scheme", base_url="http://localhost").status_code == 200
    assert seen["secure"] is True

    @app.get("/__scheme_plain")
    def scheme_plain():
        from flask import request

        seen["plain"] = request.is_secure
        return "ok"

    # Without SOCIFY_HTTPS a client's X-Forwarded-Proto cannot make a request secure.
    app.test_client().get("/__scheme_plain", base_url="http://localhost", headers={"X-Forwarded-Proto": "https"})
    assert seen["plain"] is False


def test_a_form_post_needs_a_same_origin_referer_in_https_mode(https_app):
    client = https_app.test_client()
    csrf = token(client.get("/login", base_url="http://localhost"))
    fields = {"csrf_token": csrf, "email": "analyst@socify.local", "password": DEMO_LOGIN_VALUE}
    missing = client.post("/login", base_url="http://localhost", data=fields)
    assert missing.status_code == 400 and "CSRF: REFERRER_MISSING" in missing.text
    foreign = client.post("/login", base_url="http://localhost", data=fields, headers={"Referer": "https://evil.example/login"})
    assert foreign.status_code == 400 and "CSRF: REFERRER_MISMATCH" in foreign.text
    accepted = client.post("/login", base_url="http://localhost", data=fields, headers={"Referer": "https://localhost/login"})
    assert accepted.status_code == 302


def test_production_csrf_messages_do_not_send_people_to_the_codespaces_ports_panel(https_app):
    client = https_app.test_client()
    csrf = token(client.get("/login", base_url="http://localhost"))
    response = client.post("/login", base_url="http://localhost", data={"csrf_token": csrf, "email": "a@b.c", "password": "x"})
    assert response.status_code == 400
    assert "Ports" not in response.text


def test_kev_and_capsule_uploads_may_exceed_the_general_limit_and_others_may_not(app, client, login_as):
    from socify.autopsy_capsules import MAX_ARCHIVE
    from socify.enrichment import KEV_UPLOAD_LIMIT

    assert LARGE_UPLOAD_LIMITS["/api/enrichment/kev"] == KEV_UPLOAD_LIMIT + MULTIPART_SLACK
    assert LARGE_UPLOAD_LIMITS["/api/cases/import-capsule"] == MAX_ARCHIVE + MULTIPART_SLACK
    app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024
    login_as("soc_manager")
    body = b"{" + b" " * (3 * 1024 * 1024) + b"}"
    kev = client.post("/api/enrichment/kev", data={"file": (io.BytesIO(body), "kev.json")}, content_type="multipart/form-data")
    # Past the general limit, the KEV path reaches its own validation instead of a 413 for the whole request.
    assert kev.status_code == 422, kev.json
    assert kev.json["error"]["code"] == "INVALID_KEV_FILE"
    from flask import request

    with app.test_request_context("/api/cases", method="POST"):
        assert request.max_content_length == 1024 * 1024
    with app.test_request_context("/api/enrichment/kev", method="POST"):
        assert request.max_content_length == KEV_UPLOAD_LIMIT + MULTIPART_SLACK
    # Every other upload path keeps the general limit.
    sample = client.post(f"/api/cases/{_first_case(client)}/samples", data={"file": (io.BytesIO(body), "sample.bin")}, content_type="multipart/form-data")
    assert sample.status_code == 413


def _first_case(client) -> int:
    response = client.post("/api/cases", json={"title": "Upload limit case", "reason": "alert_review", "objective": "Check the limit"})
    assert response.status_code == 201, response.json
    return int(response.json["id"])
