import uuid

import structlog
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request


# An API serves JSON, never a page to frame or script: nothing here needs to be embeddable.
_SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
    # Responses carry tokens and per-user data; a shared proxy or the browser's back/forward cache
    # must not keep them. No route sets its own Cache-Control today, so this applies to all.
    "Cache-Control": "no-store",
}


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Defensive response headers on every API response. setdefault: a route that sets its own wins."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        # A route that sets its own CSP has decided its framing policy (frame-ancestors), so a blanket
        # X-Frame-Options: DENY must not contradict it. Only the report-template preview does this.
        own_csp = "content-security-policy" in response.headers
        for name, value in _SECURITY_HEADERS.items():
            if own_csp and name == "X-Frame-Options":
                continue
            response.headers.setdefault(name, value)
        return response


class RequestIDMiddleware(BaseHTTPMiddleware):
    """Binds a request ID to structlog's contextvars for the life of the request, so every
    log line emitted while handling it (across routers/services) carries the same id —
    and echoes it back as a response header so a client-reported issue can be traced to
    its exact log lines. Reuses an inbound `X-Request-ID` if the proxy in front already set one.
    """

    async def dispatch(self, request: Request, call_next):
        request_id = request.headers.get("x-request-id") or str(uuid.uuid4())
        structlog.contextvars.clear_contextvars()
        structlog.contextvars.bind_contextvars(request_id=request_id)
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        return response
