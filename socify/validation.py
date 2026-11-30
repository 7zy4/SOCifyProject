"""Messages deliberately authored for users, separated from internal exceptions, and identifier patterns shared by
every module that checks them."""

import re

# An ATT&CK technique or sub-technique id. ASCII digits only: ``\d`` also matches Arabic-Indic and other digits, which
# no catalogue id contains.
TECHNIQUE_ID = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")
TECHNIQUE_IN_TEXT = re.compile(r"\bT[0-9]{4}(?:\.[0-9]{3})?\b")


class ValidationError(ValueError):
    def __init__(self, message: str):
        super().__init__(message)
        self.public_message = message


def public_error_message(error: BaseException, fallback: str) -> str:
    """Never serialize database, parser, filesystem, or other library exceptions."""
    if isinstance(error, ValidationError):
        return error.public_message[:500]
    return fallback
