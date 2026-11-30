"""User-authored display names, selected by interface language (or by the language of a report being built)."""

from flask import g, has_app_context, has_request_context, request


def localized_name(name, name_ar, name_en):
    language = "ar"
    if has_app_context() and g.get("name_language") in {"ar", "en"}:
        # A report snapshot names people in the report's language, whatever the requesting interface shows.
        language = g.name_language
    elif has_request_context():
        language = request.headers.get("X-SOCify-Language", request.cookies.get("socify-language", "ar"))
    return (name_en if language == "en" else name_ar) or name
