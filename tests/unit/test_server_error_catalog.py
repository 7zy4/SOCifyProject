"""Every user-facing server error reads in English in the English interface, and no Arabic message carries a raw field
name or internal key. The sweep reads the source, so a new error_response() is checked without being listed."""

import ast
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ARABIC = re.compile(r"[؀-ۿ]")
SCRIPT = (ROOT / "static" / "localization.js").read_text(encoding="utf-8")
CATALOG = json.JSONDecoder().raw_decode(SCRIPT.split("const english = ", 1)[1])[0]
ERROR_CODES = set(re.findall(r"\b([A-Z][A-Z0-9_]+):", SCRIPT.split("const errors = {", 1)[1].split("\n  };", 1)[0]))


def _messages() -> dict[tuple[str, str], str]:
    """(code, Arabic message) -> where: literal messages, module-level message constants and public_error_message()
    fallbacks, as error_response() and the re-authentication helpers send them."""
    found: dict[tuple[str, str], str] = {}
    for path in sorted((ROOT / "socify").rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        constants = {
            target.id: node.value.value
            for node in tree.body
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)
            for target in node.targets
            if isinstance(target, ast.Name)
        }
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = getattr(node.func, "id", getattr(node.func, "attr", None))
            args = node.args[1:] if name == "_reauthentication_failed" else node.args
            if name == "step_up_refusal" and len(node.args) == 3:
                # The shared password re-check answers REAUTHENTICATION_REQUIRED with the caller's message.
                args = [ast.Constant("REAUTHENTICATION_REQUIRED"), node.args[2]]
            elif name not in {"error_response", "_reauthentication_failed"} or len(args) < 2 or not isinstance(args[0], ast.Constant):
                continue
            message = args[1]
            if isinstance(message, ast.Constant):
                text = message.value
            elif isinstance(message, ast.Name):
                text = constants.get(message.id)
            elif (
                isinstance(message, ast.Call)
                and getattr(message.func, "id", None) == "public_error_message"
                and len(message.args) > 1
                and isinstance(message.args[1], ast.Constant)
            ):
                text = message.args[1].value
            else:
                continue
            if isinstance(text, str) and ARABIC.search(text):
                found.setdefault((args[0].value, text), f"{path.relative_to(ROOT)}:{node.lineno}")
    return found


def test_every_server_error_has_an_english_reading():
    messages = _messages()
    assert len(messages) > 400
    missing = [
        f"{where} {code}: {text}"
        for (code, text), where in sorted(messages.items(), key=lambda item: item[1])
        if text not in CATALOG and code not in ERROR_CODES
    ]
    assert missing == [], "\n".join(missing)
    assert not [text for (_, text) in messages if text in CATALOG and ARABIC.search(CATALOG[text])]


def test_the_errors_named_in_review_resolve_in_english():
    messages = _messages()
    by_code: dict[str, set[str]] = {}
    for code, text in messages:
        by_code.setdefault(code, set()).add(text)
    for code in (
        "REAUTHENTICATION_REQUIRED",
        "HANDOFF_REQUIRED",
        "TOKEN_NOT_FOUND",
        "INTAKE_ALERT_NOT_FOUND",
        "CONTAINMENT_RETRY_FORBIDDEN",
        "MFA_ALREADY_ENABLED",
    ):
        assert by_code.get(code), code
        assert all(text in CATALOG or code in ERROR_CODES for text in by_code[code]), code
    assert {"LOGIN_RATE_LIMITED", "TOKEN_LIMIT_REACHED"} <= ERROR_CODES
    managers = [text for code, text in messages if code == "PERMISSION_DENIED" and "مدير الأمن السيبراني" in text]
    assert len(managers) >= 7 and all(text in CATALOG for text in managers)


def test_arabic_messages_name_fields_in_words_not_raw_keys():
    raw = [
        f"{where}: {text}" for (_, text), where in _messages().items() if re.search(r"\b[a-z][a-z0-9]*_[a-z0-9_]+\b|\b(?:enabled|done|true|false|null)\b", text)
    ]
    assert raw == []
