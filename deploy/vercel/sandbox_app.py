"""Require a host access key before reaching the NetraIDS Sandbox deployment."""

import hashlib
import hmac
import os
import secrets
import time
from collections.abc import Callable
from urllib.parse import parse_qs

from starlette.concurrency import run_in_threadpool
from starlette.datastructures import MutableHeaders
from starlette.requests import ClientDisconnect, HTTPConnection, Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from api import app as detector_app
from api import readiness

COOKIE_NAME = "__Host-netra-access"
SESSION_SECONDS = 45 * 60
MAX_LOGIN_BYTES = 2048
LOGIN_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
    "base-uri 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
}


def _login_page(*, error: bool = False) -> HTMLResponse:
    message = '<p role="alert">That access key was not accepted.</p>' if error else ""
    return HTMLResponse(
        f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NetraIDS access</title>
<style>
  html {{ color-scheme: dark; font: 1rem system-ui; background: #0d1424; color: #f2f6ff; }}
  body {{ margin: 0; min-height: 100vh; display: grid; place-items: center; }}
  main {{ box-sizing: border-box; width: min(28rem, 92vw); padding: 2rem; border: 1px solid #42506a;
    border-radius: 1rem; background: #161f33; }}
  h1 {{ margin: 0 0 1rem; }}
  form {{ display: grid; gap: .75rem; }}
  button, input {{ font: inherit; box-sizing: border-box; width: 100%; padding: .65rem;
    border: 1px solid #60708f; border-radius: .4rem; }}
  button {{ color: #09151a; background: #75e4d8; font-weight: 700; cursor: pointer; }}
</style></head>
<body><main><h1>NetraIDS</h1>
<p>Enter your access key to open this analysis workspace.</p>
{message}
<form action="/_host/session" method="post">
  <label for="key">Access key</label>
  <input id="key" name="key" type="password" autocomplete="current-password" required>
  <button type="submit">Open workspace</button>
</form></main></body></html>""",
        status_code=401 if error else 200,
        headers=LOGIN_HEADERS,
    )


async def _submitted_key(request: Request) -> str:
    media_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if media_type != "application/x-www-form-urlencoded":
        return ""
    body = bytearray()
    try:
        async for chunk in request.stream():
            if len(body) + len(chunk) > MAX_LOGIN_BYTES:
                return ""
            body.extend(chunk)
        fields = parse_qs(body.decode("ascii"), keep_blank_values=True, max_num_fields=1, errors="strict")
    except (ClientDisconnect, ValueError):
        return ""
    keys = fields.get("key", [])
    return keys[0] if len(keys) == 1 else ""


class SandboxAccessGate:
    def __init__(self, application: ASGIApp, ready: Callable[[], Response], *, access_key: str):
        self.application = application
        self.ready = ready
        self.access_key = access_key.encode("utf-8")

    def _sign(self, payload: str) -> str:
        return hmac.new(
            self.access_key, b"netraids-sandbox-access-v1:" + payload.encode("ascii"), hashlib.sha256,
        ).hexdigest()

    def _authorized(self, connection: HTTPConnection) -> bool:
        token = connection.cookies.get(COOKIE_NAME, "")
        if not token.isascii() or len(token) > 128:
            return False
        payload, _, signature = token.rpartition(".")
        expires, _, nonce = payload.partition(".")
        return bool(
            nonce and expires.isdigit() and int(expires) > int(time.time())
            and hmac.compare_digest(signature, self._sign(payload))
        )

    async def _login(self, request: Request) -> Response:
        key = await _submitted_key(request)
        if not hmac.compare_digest(key.encode("utf-8"), self.access_key):
            return _login_page(error=True)
        response = RedirectResponse("/", status_code=303, headers={"Referrer-Policy": "no-referrer"})
        expires = int(time.time()) + SESSION_SECONDS
        payload = f"{expires}.{secrets.token_urlsafe(16)}"
        response.set_cookie(
            COOKIE_NAME, f"{payload}.{self._sign(payload)}", max_age=SESSION_SECONDS,
            secure=True, httponly=True, samesite="strict", path="/",
        )
        return response

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "websocket":
            if self.access_key and self._authorized(HTTPConnection(scope)):
                await self.application(scope, receive, send)
            else:
                await send({"type": "websocket.close", "code": 1008})
            return
        if scope["type"] != "http":
            await self.application(scope, receive, send)
            return

        async def private_send(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["Cache-Control"] = "private, no-store"
                headers["X-Content-Type-Options"] = "nosniff"
            await send(message)

        request = Request(scope, receive)
        path = scope["path"]
        method = request.method
        if path == "/_host/ready" and method in {"GET", "HEAD"}:
            ready = bool(self.access_key and (await run_in_threadpool(self.ready)).status_code == 200)
            response = JSONResponse({"status": "ready" if ready else "unavailable"}, status_code=200 if ready else 503)
        elif not self.access_key:
            response = JSONResponse({"detail": "Hosted access is unavailable."}, status_code=503)
        elif path == "/_host/session" and method == "POST":
            response = await self._login(request)
        elif self._authorized(request):
            await self.application(scope, receive, private_send)
            return
        elif path == "/" and method in {"GET", "HEAD"}:
            response = _login_page()
        else:
            response = JSONResponse({"detail": "Hosted access is required."}, status_code=401)
        await response(scope, receive, private_send)


app = SandboxAccessGate(detector_app, readiness, access_key=os.getenv("NETRA_HOST_ACCESS_KEY", ""))
