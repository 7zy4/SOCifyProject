"""Identifiers SOCify checks are ASCII: a technique id written with Arabic-Indic (or any other) digits is not an id."""

import pytest

from socify import ai_triage
from socify.validation import TECHNIQUE_ID, TECHNIQUE_IN_TEXT


@pytest.mark.parametrize("value", ["T1059", "T1059.001", "T0001"])
def test_technique_ids_are_accepted(value):
    assert TECHNIQUE_ID.fullmatch(value)
    assert TECHNIQUE_IN_TEXT.findall(f"seen {value} here") == [value]


@pytest.mark.parametrize("value", ["T١٠٥٩", "T۱۰۵۹", "T1059.٠٠١", "T１０５９", "T1059\n", "T105", "t1059"])
def test_lookalike_technique_ids_are_refused(value):
    assert TECHNIQUE_ID.fullmatch(value) is None


@pytest.mark.parametrize("value", ["T١٠٥٩", "T۱۰۵۹", "T１０５９"])
def test_lookalike_technique_ids_are_not_found_in_text(value):
    assert TECHNIQUE_IN_TEXT.findall(f"seen {value} here") == []


def test_a_model_answer_with_arabic_indic_technique_digits_keeps_none_of_them(app):
    pack = {
        "items": [{"id": "E1", "kind": "field", "label": "Title", "text": "Credential dumping T1003"}],
        "attack_catalog": {"T1003": "OS Credential Dumping"},
    }
    answer = {
        "verdict": "needs_investigation",
        "confidence": 0.5,
        "summary": {"ar": "ملخص", "en": "Summary", "citations": ["E1"]},
        "findings": [],
        "attack_ids": ["T١٠٠٣", "T1003"],
    }
    with app.app_context():
        result, _ = ai_triage.validate(answer, pack)
    assert result["attack_ids"] == ["T1003"]
