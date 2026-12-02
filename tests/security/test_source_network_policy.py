"""Controlled DNS and transport adversaries; never contact an external host."""

import importlib
import socket
from unittest.mock import MagicMock

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from socify import outbound
from socify.security import safe_external_endpoint
from socify.validation import ValidationError

sources = importlib.import_module("socify.sources")


@pytest.mark.parametrize("url", ["https://siem.example:bad/events", "https://siem.example:65536/events", "https://[broken/events"])
def test_invalid_source_authorities_are_rejected_without_raising(url):
    assert safe_external_endpoint(url, {"siem.example"})[0] is False


@pytest.mark.parametrize("address", ["100.64.0.1", "127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "fc00::1", "224.0.0.1"])
def test_non_global_source_addresses_are_blocked(monkeypatch, address):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 443))])
    assert safe_external_endpoint("https://siem.example/events", {"siem.example"})[0] is False


@pytest.mark.parametrize("addresses", [[], ["8.8.8.8", "127.0.0.1"], ["8.8.8.8", "100.64.0.1"]])
def test_empty_or_mixed_dns_answers_fail_closed(monkeypatch, addresses):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 443)) for address in addresses])
    assert safe_external_endpoint("https://siem.example/events", {"siem.example"})[0] is False


def test_global_ipv6_answer_remains_supported(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:4860:4860::8888", 443, 0, 0))])
    assert safe_external_endpoint("https://siem.example/events", {"siem.example"}) == (True, "ok")


def test_changed_dns_cannot_connect_to_a_private_address(monkeypatch):
    lookups, attempts = [], []

    def resolve(host, port, *args, **kwargs):
        lookups.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8" if len(lookups) == 1 else "127.0.0.1", port))]

    def connect(address):
        attempts.append(address)
        raise OSError("Controlled transport termination before any network call")

    fake_socket = MagicMock()
    fake_socket.connect.side_effect = connect
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("NO_PROXY", "*")
    monkeypatch.setenv("SOCIFY_SOURCE_ALLOWLIST", "siem.example")
    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    monkeypatch.setattr(socket, "socket", lambda *args, **kwargs: fake_socket)
    assert safe_external_endpoint("https://siem.example/events", {"siem.example"})[0]
    with pytest.raises((ValueError, OSError)):
        sources._fetch_remote_events_bytes("https://siem.example/events", {})
    assert ("127.0.0.1", 443) not in attempts


def test_connect_preserves_remaining_budget_after_tcp_and_tls(monkeypatch):
    clock = [100.0]
    fake_socket = MagicMock()

    def connect(_address):
        clock[0] += 2

    def handshake(connection, **kwargs):
        assert kwargs["server_hostname"] == "siem.example"
        clock[0] += 2
        return connection

    target = outbound.ExternalTarget("siem.example", 443, "/events", ((socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443)),))
    connection = outbound._PinnedHTTPSConnection(target, deadline=105.0)
    context = MagicMock()
    context.wrap_socket.side_effect = handshake
    connection._context = context
    fake_socket.connect.side_effect = connect
    monkeypatch.setattr(socket, "socket", lambda *args, **kwargs: fake_socket)
    monkeypatch.setattr(outbound.time, "monotonic", lambda: clock[0])
    try:
        connection.connect()
        assert [call.args[0] for call in fake_socket.settimeout.call_args_list] == [5.0, 3.0, 1.0]
    finally:
        connection.close()


@given(st.text(max_size=512))
@settings(max_examples=400, deadline=None)
def test_arbitrary_url_text_fails_closed_without_dns_for_unlisted_hosts(value):
    # Empty allowlist also proves malformed input cannot trigger DNS/network work.
    from unittest.mock import patch

    with patch("socket.getaddrinfo", side_effect=AssertionError("Unexpected DNS query")):
        assert safe_external_endpoint(value, set())[0] is False


# 6to4 for 127.0.0.1 and 169.254.169.254, Teredo whose client is 127.0.0.1, and the shared-space metadata address.
TUNNELLED = ["2002:7f00:1::1", "2002:a9fe:a9fe::", "2001:0:4136:e378:8000:63bf:80ff:fffe", "100.100.100.200"]


@pytest.mark.parametrize("address", TUNNELLED)
def test_tunnelled_and_shared_addresses_are_judged_by_what_they_reach(monkeypatch, address):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: [(family, socket.SOCK_STREAM, 6, "", (address, 443))])
    assert safe_external_endpoint("https://siem.example/events", {"siem.example"})[0] is False
    with pytest.raises(ValidationError):
        outbound.resolve_external_target("https://siem.example/events", {"siem.example"}, private_hosts=frozenset({"siem.example"}))


@pytest.mark.parametrize(("address", "internal"), [("10.0.0.5", True), ("fd12::5", True), ("100.64.0.1", False), ("198.18.0.1", False), ("2001:db8::1", False)])
def test_an_internal_connector_may_use_a_private_lan_address_only(monkeypatch, address, internal):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: [(family, socket.SOCK_STREAM, 6, "", (address, 443))])
    resolve = lambda: outbound.resolve_external_target("https://wazuh.example/", {"wazuh.example"}, private_hosts=frozenset({"wazuh.example"}))  # noqa: E731
    if internal:
        assert resolve().hostname == "wazuh.example"
    else:
        with pytest.raises(ValidationError):
            resolve()


def test_a_model_endpoint_refuses_every_address_that_is_not_global_or_on_the_lan():
    from socify.ai_provider import forbidden_address, local_address

    assert forbidden_address("100.100.100.200") and forbidden_address("2002:a9fe:a9fe::") and forbidden_address("192.0.2.10")
    assert not local_address("100.64.0.1") and local_address("fd00::1") and local_address("192.168.1.10") and local_address("127.0.0.1")
    assert not forbidden_address("8.8.8.8") and not forbidden_address("10.1.2.3")
