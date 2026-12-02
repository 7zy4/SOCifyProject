"""One MIME walker for both email inspections: the full inspection and the quick triage once each
walked the tree with their own copy of the limits. Both now refuse the same trees, count the same parts and read the
same text and links."""

from email.message import EmailMessage
from pathlib import Path

import pytest

from socify import autopsy_email
from socify.autopsy_email import MAX_ATTACHMENTS, MAX_MIME_DEPTH, MAX_MIME_PARTS, inspect_email, inspect_email_with_attachment_triage
from socify.validation import ValidationError

ROOT = Path(__file__).parents[2]


def _message() -> EmailMessage:
    message = EmailMessage()
    message["From"] = "Payroll <payroll@example.test>"
    message["To"] = "analyst@example.test"
    message["Subject"] = "Invoice"
    message.set_content("See https://portal.example.test/pay now.")
    message.add_alternative('<p>Open <a href="https://portal.example.test/pay">the portal</a></p>', subtype="html")
    message.add_attachment(b"%PDF-1.4 sample", maintype="application", subtype="pdf", filename="invoice.pdf")
    return message


def _nested(depth: int) -> EmailMessage:
    message = _message()
    current = message
    for _ in range(depth):
        inner = EmailMessage()
        inner.set_content("inner")
        inner.make_mixed()
        current.attach(inner)
        current = inner
    return message


def _many_parts(count: int) -> EmailMessage:
    message = _message()
    for number in range(count):
        message.add_attachment(f"note {number}".encode(), maintype="text", subtype="csv", filename=f"part-{number}.csv")
    return message


def test_both_inspections_read_the_same_tree_the_same_way():
    content = bytes(_message())
    full, quick = inspect_email(content), inspect_email_with_attachment_triage(content)
    assert full["mime_parts"] == quick["mime_parts"] == 5
    assert full["body"] == quick["body"] and full["urls"] == ["https://portal.example.test/pay"] == quick["urls"]
    assert [item["sha256"] for item in full["attachments"]] == [item["sha256"] for item in quick["attachments"]]


@pytest.mark.parametrize(
    "message",
    [_nested(MAX_MIME_DEPTH + 1), _many_parts(MAX_ATTACHMENTS + 1), _many_parts(MAX_MIME_PARTS)],
    ids=["too-deep", "too-many-attachments", "too-many-parts"],
)
def test_both_inspections_refuse_the_same_trees(message):
    content = bytes(message)
    for inspect in (inspect_email, inspect_email_with_attachment_triage):
        with pytest.raises(ValidationError):
            inspect(content)


def test_there_is_one_walker():
    # The inspectors live where the isolated analysis process can load them (socify/email_static.py).
    source = (ROOT / "socify" / "email_static.py").read_text(encoding="utf-8")
    assert source.count("pending = [(message, 0)]") == 1
    assert source.count("leaves, part_count = _walk_mime_parts(message)") == 2
    assert autopsy_email._walk_mime_parts.__doc__
