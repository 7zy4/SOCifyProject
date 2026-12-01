"""The password ZIP malware samples leave in: a standard reader opens it with the
conventional password "infected" and only with it, and the sample's bytes never appear in the archive in the clear."""

import io
import os
import zipfile
from datetime import UTC, datetime

import pytest

from socify.autopsy_samples import _member_name
from socify.zip_crypto import SAMPLE_ARCHIVE_PASSWORD, encrypted_zip

MOMENT = datetime(2026, 12, 1, 9, 30, 44, tzinfo=UTC)


@pytest.mark.parametrize("content", [b"", b"MZ\x90\x00" + b"\x00" * 60 + b"This program cannot be run in DOS mode", os.urandom(70000)])
def test_a_standard_reader_opens_it_with_the_password_only(content):
    archive = zipfile.ZipFile(io.BytesIO(encrypted_zip("sample.exe", content, MOMENT)))
    (member,) = archive.infolist()
    assert (member.filename, member.flag_bits & 1, member.compress_type, member.file_size) == ("sample.exe", 1, zipfile.ZIP_DEFLATED, len(content))
    assert member.date_time == (2026, 12, 1, 9, 30, 44)
    assert SAMPLE_ARCHIVE_PASSWORD == "infected"  # noqa: S105  # pragma: allowlist secret - the public convention
    assert archive.read("sample.exe", pwd=b"infected") == content
    with pytest.raises(RuntimeError):
        archive.read("sample.exe")
    with pytest.raises(RuntimeError, match="Bad password"):
        archive.read("sample.exe", pwd=b"not-infected")


def test_the_sample_never_appears_in_the_clear():
    marker = b"EICAR-LIKE-MARKER-" * 50
    assert marker[:64] not in encrypted_zip("sample.bin", marker, MOMENT)


@pytest.mark.parametrize(
    "name", ["", "dir/sample.exe", "..\\sample.exe", "سجل.exe", "x" * 201, ".", "..", "sample\x00.exe", "sample\n.exe", "tab\t.exe", "del\x7f.exe"]
)
def test_only_a_plain_member_name_is_written(name):
    with pytest.raises(ValueError):
        encrypted_zip(name, b"x", MOMENT)


@pytest.mark.parametrize(
    ("stored", "expected"),
    [
        ("invoice.pdf.exe", "invoice.pdf.exe"),
        ("../../etc/passwd", "etc_passwd"),
        ("فاتورة.exe", "exe"),
        ("", "quarantined-7.bin"),
        ("...", "quarantined-7.bin"),
        # Windows device names, with or without an extension and in any case.
        ("CON", "quarantined-7.bin"),
        ("con.txt", "quarantined-7.bin"),
        ("Aux.exe", "quarantined-7.bin"),
        ("NUL.tar.gz", "quarantined-7.bin"),
        ("prn_", "quarantined-7.bin"),
        ("COM1.dll", "quarantined-7.bin"),
        ("lpt9", "quarantined-7.bin"),
        ("CONSOLE.exe", "CONSOLE.exe"),
        ("COM10.exe", "COM10.exe"),
        ("icon.exe", "icon.exe"),
    ],
)
def test_the_member_name_is_the_stored_name_made_plain(stored, expected):
    assert _member_name(stored, 7) == expected
