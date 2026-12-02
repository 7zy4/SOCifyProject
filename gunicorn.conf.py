import os
import re


def _setting(name: str, default: int, low: int, high: int) -> int:
    """A bounded whole number; unset or empty keeps the default, anything else out of range stops start-up by name."""
    value = os.environ.get(name, "").strip()
    if not value:
        return default
    if not re.fullmatch(r"[0-9]{1,9}", value) or not low <= int(value) <= high:
        raise RuntimeError(f"{name} must be a whole number between {low} and {high}")
    return int(value)


bind = f"{os.environ.get('SOCIFY_HOST', '127.0.0.1')}:{_setting('SOCIFY_PORT', 5000, 1, 65535)}"
workers = _setting("SOCIFY_WORKERS", 2, 1, 64)
threads = _setting("SOCIFY_THREADS", 4, 1, 64)
# A report waits for the isolated analysis service up to SOCIFY_ANALYSIS_TIMEOUT_SECONDS (the same bounds and default as
# socify/autopsy_worker.py); a worker is never timed out before that answer can arrive. NGINX's proxy_read_timeout
# (deploy/nginx.conf) covers the largest analysis budget, so the application's own limits end a slow request first.
timeout = max(_setting("SOCIFY_REQUEST_TIMEOUT", 60, 10, 900), _setting("SOCIFY_ANALYSIS_TIMEOUT_SECONDS", 50, 20, 600) + 15)
graceful_timeout = 30
keepalive = 5
# The application logs one line per request without the query string (socify/__init__.py); Gunicorn's access
# line would repeat it with the full query string and the ingress address instead of the client's.
accesslog = None
errorlog = "-"
capture_output = True
# Process management uses the container supervisor; the root filesystem is read-only.
control_socket_disable = True
