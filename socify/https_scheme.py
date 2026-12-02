"""Mark every request HTTPS when the operator says a TLS proxy terminates it (SOCIFY_HTTPS=1)."""

from collections.abc import Callable, Iterable
from typing import Any


class HttpsScheme:
    """Behind the operator's TLS reverse proxy the application only ever sees plain HTTP from NGINX, so without this
    ``request.is_secure`` is False and Flask-WTF skips its strict same-origin Referer check on form posts.

    The scheme comes from the operator's SOCIFY_HTTPS setting alone, never from a client header such as
    X-Forwarded-Proto, so no client can choose it."""

    def __init__(self, application: Callable):
        self.application = application

    def __call__(self, environ: dict[str, Any], start_response: Callable) -> Iterable[bytes]:
        environ["wsgi.url_scheme"] = "https"
        return self.application(environ, start_response)
