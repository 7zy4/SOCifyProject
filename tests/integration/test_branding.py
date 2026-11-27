"""Report branding per team: validated PNG logo, manager-only changes, and reports that carry the team's identity."""

import io
import struct
import zlib

import pytest

from socify.autopsy_report_render import bundled_report_asset_fetcher, render_docx, render_html
from tests.conftest import linux_only


def _png(width=4, height=2):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    raw = b"".join(b"\x00" + b"\xff\x00\x00" * width for _ in range(height))
    return (
        b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")
    )


def _upload(client, content):
    return client.post("/api/team/branding/logo", data={"file": (io.BytesIO(content), "logo.png")}, content_type="multipart/form-data")


def test_only_a_manager_sets_branding_and_the_logo_is_checked(client, login_as):
    login_as("analyst")
    assert client.put("/api/team/branding", json={"display_name": "Client SOC"}).status_code == 403
    assert _upload(client, _png()).status_code == 403
    login_as("soc_manager")
    for bad in ({"accent": "red"}, {"display_name": "x" * 81}, {"footer": 5}, {"script": "x"}):
        assert client.put("/api/team/branding", json=bad).status_code == 422, bad
    for content in (b"GIF89a....", _png(1300, 10), _png() + b"0" * (210 * 1024)):
        assert _upload(client, content).status_code == 422
    saved = client.put(
        "/api/team/branding", json={"display_name": "Bank Al Example SOC", "accent": "#0A5C36", "header": "Confidential", "footer": "Prepared by Provider SOC"}
    )
    assert saved.status_code == 200 and saved.json["accent"] == "#0a5c36"
    logo = _upload(client, _png())
    assert logo.status_code == 200 and logo.json["logo"].startswith("data:image/png;base64,")
    assert client.delete("/api/team/branding/logo").json["logo"] is None


def test_reports_carry_the_team_identity(client, login_as, autopsy_case):
    login_as("soc_manager")
    client.put(
        "/api/team/branding", json={"display_name": "Bank Al Example SOC", "accent": "#0a5c36", "header": "Confidential", "footer": "Prepared by Provider SOC"}
    )
    _upload(client, _png())
    base = f"/api/cases/{autopsy_case}"
    created = client.post(f"{base}/reports", json={"version": client.get(base).json["version"], "template": "executive_brief", "language": "en"})
    assert created.status_code == 202, created.json
    snapshot = client.get(f"{base}/reports/{created.json['id']}").json["payload"]
    assert snapshot["brand"]["display_name"] == "Bank Al Example SOC"
    html = render_html(snapshot)
    assert "Bank Al Example SOC" in html and 'class="report-logo"' in html and "Prepared by Provider SOC" in html and "#0a5c36" in html
    assert render_docx(snapshot)[:2] == b"PK"


@linux_only
def test_the_renderer_accepts_the_team_logo(client, login_as, autopsy_case):
    login_as("soc_manager")
    logo = _upload(client, _png()).json["logo"]
    assert bundled_report_asset_fetcher(logo).headers["Content-Type"] == "image/png"


@linux_only
@pytest.mark.parametrize("url", ["data:image/svg+xml;base64,PHN2Zz4=", "data:image/png;base64,R0lGODlh", "https://example.com/logo.png"])
def test_the_renderer_refuses_anything_but_a_valid_png_logo(url):
    from weasyprint.urls import URLFetchingError

    with pytest.raises(URLFetchingError):
        bundled_report_asset_fetcher(url)
