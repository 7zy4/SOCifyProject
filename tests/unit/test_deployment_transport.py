"""The documented TLS-proxy deployment is configured from .env, not hard-coded: Compose passes
SOCIFY_HTTPS, SOCIFY_TRUSTED_HOSTS and SOCIFY_TRUSTED_PROXIES through, production refuses plain HTTP unless the operator
allows it on purpose, and NGINX trusts X-Forwarded-For only from an operator-named proxy, never from the client."""

import logging
import re
from pathlib import Path

import pytest
import yaml
from flask import Flask

from socify import require_secure_transport

ROOT = Path(__file__).parents[2]


def _compose(name: str = "docker-compose.yml") -> dict:
    return yaml.safe_load((ROOT / name).read_text(encoding="utf-8"))


def test_compose_takes_the_transport_settings_from_the_environment():
    environment = _compose()["services"]["socify"]["environment"]
    assert environment["SOCIFY_HTTPS"] == "${SOCIFY_HTTPS:-0}"
    assert environment["SOCIFY_ALLOW_PLAIN_HTTP"] == "${SOCIFY_ALLOW_PLAIN_HTTP:-0}"
    assert environment["SOCIFY_TRUSTED_HOSTS"] == "${SOCIFY_TRUSTED_HOSTS:-localhost,127.0.0.1}"
    assert environment["SOCIFY_TRUSTED_PROXIES"] == "${SOCIFY_TRUSTED_PROXIES:-1}"


def _app(**config) -> Flask:
    app = Flask(__name__)
    app.config.update({"ENV_NAME": "production", "SESSION_COOKIE_SECURE": False, "ALLOW_PLAIN_HTTP": False, **config})
    return app


def test_production_refuses_plain_http_unless_allowed_on_purpose(caplog):
    with pytest.raises(RuntimeError, match="SOCIFY_HTTPS=1 is required in production"):
        require_secure_transport(_app())
    with caplog.at_level(logging.WARNING, logger="socify"):
        require_secure_transport(_app(ALLOW_PLAIN_HTTP=True))
    assert "SOCIFY_ALLOW_PLAIN_HTTP=1" in caplog.text and "HSTS is off" in caplog.text
    caplog.clear()
    require_secure_transport(_app(SESSION_COOKIE_SECURE=True))
    require_secure_transport(_app(ENV_NAME="development"))
    assert caplog.text == ""
    # Only the web entry point checks it: the workers build the same configuration but serve no HTTP.
    assert "require_secure_transport(app)" in (ROOT / "app.py").read_text(encoding="utf-8")


def test_the_allowance_and_https_are_read_from_the_environment(monkeypatch):
    from socify.config import build_config

    monkeypatch.setenv("SOCIFY_HTTPS", "1")
    monkeypatch.setenv("SOCIFY_ALLOW_PLAIN_HTTP", "1")
    config = build_config()
    assert config["SESSION_COOKIE_SECURE"] is True and config["ALLOW_PLAIN_HTTP"] is True


def test_nginx_never_trusts_a_client_supplied_forwarded_for():
    conf = (ROOT / "deploy" / "nginx.conf").read_text(encoding="utf-8")
    assert "$http_x_forwarded_for" not in conf and "proxy_add_x_forwarded_for" not in conf
    assert conf.count("proxy_set_header X-Forwarded-For $remote_addr;") == 2
    # The operator's trusted proxy, if any, comes from one include that is empty by default.
    assert re.search(r"^\s*include /app/deploy/trusted-proxy\.d/\*\.conf;$", conf, flags=re.M)
    assert "set_real_ip_from" not in conf


def test_the_trusted_proxy_files_name_one_proxy_and_are_off_by_default():
    example = (ROOT / "deploy" / "trusted-proxy.conf.example").read_text(encoding="utf-8")
    directives = [line for line in example.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    assert directives == ["set_real_ip_from 192.0.2.10;", "real_ip_header X-Forwarded-For;", "real_ip_recursive on;"]
    overlay = _compose("docker-compose.tls-proxy.yml")
    assert overlay["services"]["ingress"]["volumes"] == ["./deploy/trusted-proxy.conf:/app/deploy/trusted-proxy.d/trusted-proxy.conf:ro"]
    assert "ingress" in _compose()["services"] and "volumes" not in _compose()["services"]["ingress"]
    assert "deploy/trusted-proxy.conf" in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
