import asyncio
import time
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase
from unittest.mock import patch

from httpx import ASGITransport, AsyncClient
from starlette.applications import Starlette
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.routing import Route

from deploy.vercel.sandbox_app import COOKIE_NAME, SESSION_SECONDS, SandboxAccessGate

TEST_KEY = "fixture-host-key"


class SandboxAccessTests(IsolatedAsyncioTestCase):
    def setUp(self):
        self.is_running = False

        @asynccontextmanager
        async def lifespan(_app):
            self.is_running = True
            try:
                yield
            finally:
                self.is_running = False

        async def home(_request):
            return PlainTextResponse("Workspace")

        async def submit_capture(request):
            return PlainTextResponse(
                "Queued" if request.headers.get("X-Capture-Session") else "Capture session required",
                status_code=202 if request.headers.get("X-Capture-Session") else 403,
            )

        self.service = Starlette(routes=[
            Route("/", home),
            Route("/jobs", submit_capture, methods=["POST"]),
        ], lifespan=lifespan)

    def gate(self, *, key=TEST_KEY, ready_status=200):
        def ready():
            return JSONResponse({"checks": {"internal": "private"}}, status_code=ready_status)

        return SandboxAccessGate(self.service, ready, access_key=key)

    def client(self, **options):
        return AsyncClient(
            transport=ASGITransport(app=self.gate(**options)),
            base_url="https://sandbox.example",
            follow_redirects=False,
        )

    async def test_public_readiness_discloses_status_only(self):
        for upstream, expected in ((200, 200), (500, 503), (503, 503)):
            with self.subTest(upstream=upstream):
                async with self.client(ready_status=upstream) as client:
                    response = await client.get("/_host/ready")
                    self.assertEqual(response.status_code, expected)
                    self.assertEqual(response.json(), {"status": "ready" if expected == 200 else "unavailable"})
                    self.assertEqual(response.headers["Cache-Control"], "private, no-store")

    async def test_missing_configuration_keeps_the_app_closed(self):
        async with self.client(key="") as client:
            self.assertEqual((await client.get("/_host/ready")).status_code, 503)
            self.assertEqual((await client.get("/")).status_code, 503)
            self.assertEqual((await client.post("/_host/session", data={"key": TEST_KEY})).status_code, 503)

    async def test_app_lifespan_is_preserved(self):
        events = iter([{"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}])

        async def receive():
            return next(events)

        async def send(message):
            self.assertEqual(self.is_running, message["type"] == "lifespan.startup.complete")
            messages.append(message["type"])

        messages = []
        await asyncio.wait_for(self.gate()({"type": "lifespan", "state": {}}, receive, send), timeout=1)
        self.assertEqual(messages, ["lifespan.startup.complete", "lifespan.shutdown.complete"])
        self.assertFalse(self.is_running)

    async def test_login_requires_a_bounded_form_and_does_not_echo_credentials(self):
        async with self.client() as client:
            public = await client.get("/")
            self.assertEqual(public.status_code, 200)
            self.assertIn('name="key"', public.text)
            self.assertIn("frame-ancestors 'none'", public.headers["Content-Security-Policy"])
            self.assertEqual(public.headers["Cache-Control"], "private, no-store")
            self.assertEqual((await client.post("/jobs")).status_code, 401)

            for value in ("wrong", "x" * 2048):
                with self.subTest(size=len(value)):
                    bad = await client.post("/_host/session", data={"key": value})
                    self.assertEqual(bad.status_code, 401)
                    self.assertNotIn("set-cookie", bad.headers)
                    self.assertNotIn(f">{value}<", bad.text)
            self.assertEqual((await client.post("/_host/session", json={"key": TEST_KEY})).status_code, 401)

    async def test_secure_login_preserves_original_capture_authorization(self):
        async with self.client() as client:
            response = await client.post("/_host/session", data={"key": TEST_KEY})
            self.assertEqual(response.status_code, 303)
            self.assertEqual(response.headers["location"], "/")
            cookie = response.headers["set-cookie"]
            for attribute in (
                f"{COOKIE_NAME}=", "Secure", "HttpOnly", "SameSite=strict", "Path=/",
                f"Max-Age={SESSION_SECONDS}",
            ):
                self.assertIn(attribute, cookie)
            self.assertNotIn("Domain=", cookie)
            self.assertNotIn(TEST_KEY, cookie)
            self.assertEqual((await client.get("/")).text, "Workspace")
            self.assertEqual((await client.post("/jobs")).status_code, 403)
            self.assertEqual((await client.post("/jobs", headers={"X-Capture-Session": "fixture"})).status_code, 202)

    async def test_expired_or_tampered_cookies_cannot_reach_the_app(self):
        async with self.client() as client:
            await client.post("/_host/session", data={"key": TEST_KEY})
            valid = client.cookies.get(COOKIE_NAME)
            now = time.time()
            with patch("deploy.vercel.sandbox_app.time", SimpleNamespace(time=lambda: now + SESSION_SECONDS)):
                self.assertEqual((await client.post("/jobs")).status_code, 401)

            client.cookies.clear()
            replacement = "0" if valid[-1] != "0" else "1"
            forged = {"Cookie": f"{COOKIE_NAME}={valid[:-1]}{replacement}"}
            self.assertEqual((await client.post("/jobs", headers=forged)).status_code, 401)
