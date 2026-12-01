"""Every uploaded XML document is parsed one strict way: no document type, no entity, no external
reference. The row estimate once parsed with defusedxml's defaults, which allow a document type."""

import ast
from pathlib import Path

import pytest

from socify.ingestion import _estimated_rows, parse_untrusted_xml
from socify.validation import ValidationError

ROOT = Path(__file__).parents[2]
EVENT = b'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4625</EventID></System></Event>'


@pytest.mark.parametrize(
    "document",
    [
        b"<!DOCTYPE Event [<!ELEMENT Event ANY>]>" + EVENT,
        b'<!DOCTYPE Event SYSTEM "http://example.test/event.dtd">' + EVENT,
        b'<?xml version="1.0"?><!doctype Event [<!ENTITY x "y">]><Event>&x;</Event>',
    ],
)
def test_document_types_and_entities_are_refused_everywhere(document):
    with pytest.raises(ValidationError):
        parse_untrusted_xml(document)
    with pytest.raises(ValidationError):
        _estimated_rows("sysmon_xml", document)


def test_plain_events_are_read_and_counted():
    assert parse_untrusted_xml(EVENT).tag.endswith("Event")
    assert _estimated_rows("sysmon_xml", b"<Events>" + EVENT * 3 + b"</Events>") == 3


def test_no_other_module_parses_xml_on_its_own():
    calls = []
    for path in sorted((ROOT / "socify").rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and getattr(node.func, "attr", None) in {"fromstring", "parse", "iterparse", "XMLParser"}:
                owner = getattr(node.func.value, "id", "") if isinstance(node.func, ast.Attribute) else ""
                if owner in {"ElementTree", "ET", "etree", "minidom"}:
                    calls.append(f"{path.relative_to(ROOT)}:{node.lineno}")
    assert calls == ["socify/ingestion.py:" + str(_line_of_helper())]


def _line_of_helper() -> int:
    source = (ROOT / "socify" / "ingestion.py").read_text(encoding="utf-8").splitlines()
    start = next(index for index, line in enumerate(source) if line.startswith("def parse_untrusted_xml("))
    return next(index + 1 for index in range(start, len(source)) if "ElementTree.fromstring(" in source[index])
