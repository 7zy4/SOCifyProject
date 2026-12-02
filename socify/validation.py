"""Messages deliberately authored for users, separated from internal exceptions, and identifier patterns shared by
every module that checks them."""

import re

# An ATT&CK technique or sub-technique id. ASCII digits only: ``\d`` also matches Arabic-Indic and other digits, which
# no catalogue id contains.
TECHNIQUE_ID = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")
TECHNIQUE_IN_TEXT = re.compile(r"\bT[0-9]{4}(?:\.[0-9]{3})?\b")

# The bidirectional formatting characters: the Arabic letter mark, the left-to-right and right-to-left marks, the
# embeddings and overrides, and the isolates. Every module that keeps them out of a page, a report, a file name or a
# provider's text uses this one set, so none of them misses one the others catch.
BIDI_CONTROL_CHARS = "\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069"
BIDI_CONTROLS = re.compile(f"[{BIDI_CONTROL_CHARS}]")


def ascii_integer(value: object, digits: int = 19) -> int | None:
    """``value`` as a non-negative integer when it is text of 1 to ``digits`` ASCII digits, else None.

    Request text is checked against [0-9] only: str.isdigit() and str.isdecimal() also accept superscripts and other
    scripts' digits, and int() then either fails on them (an unhandled error) or silently reads them."""
    if not isinstance(value, str) or not re.fullmatch(rf"[0-9]{{1,{int(digits)}}}", value):
        return None
    return int(value)


class ValidationError(ValueError):
    def __init__(self, message: str):
        super().__init__(message)
        self.public_message = message


def public_error_message(error: BaseException, fallback: str) -> str:
    """Never serialize database, parser, filesystem, or other library exceptions."""
    if isinstance(error, ValidationError):
        return error.public_message[:500]
    return fallback
