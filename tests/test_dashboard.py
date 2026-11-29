from __future__ import annotations

from types import SimpleNamespace

from aiohttp.test_utils import TestClient, TestServer

from core.config import get_guild_config
from core.dashboard import DashboardServer


class BotStub:
    def __init__(self) -> None:
        self.guilds = [SimpleNamespace(id=10, name="Test Guild")]


async def _client(server: DashboardServer) -> TestClient:
    client = TestClient(TestServer(server._app))
    await client.start_server()
    return client


async def test_healthz_is_public() -> None:
    server = DashboardServer(BotStub(), "secret")
    client = await _client(server)
    try:
        response = await client.get("/healthz")
        assert response.status == 200
        assert await response.text() == "ok"
    finally:
        await client.close()


async def test_dashboard_requires_login_and_api_token() -> None:
    server = DashboardServer(BotStub(), "secret")
    client = await _client(server)
    try:
        response = await client.get("/", allow_redirects=False)
        assert response.status == 302
        assert response.headers["Location"] == "/login"

        response = await client.get("/api/stats")
        assert response.status == 401
    finally:
        await client.close()


async def test_login_rejects_wrong_token_and_accepts_correct_one() -> None:
    server = DashboardServer(BotStub(), "secret")
    client = await _client(server)
    try:
        response = await client.post("/login", data={"token": "wrong"}, allow_redirects=False)
        assert response.status == 401

        response = await client.post("/login", data={"token": "secret"}, allow_redirects=False)
        assert response.status == 302
        assert response.headers["Location"] == "/"

        response = await client.get("/api/stats")
        assert response.status == 200
        payload = await response.json()
        assert payload["guild_id"] == 10
    finally:
        await client.close()


async def test_bearer_token_authorizes_api() -> None:
    server = DashboardServer(BotStub(), "secret")
    client = await _client(server)
    try:
        response = await client.get("/api/stats", headers={"Authorization": "Bearer secret"})
        assert response.status == 200

        response = await client.get("/api/stats", headers={"Authorization": "Bearer wrong"})
        assert response.status == 401
    finally:
        await client.close()


async def test_settings_post_requires_csrf_and_saves_values() -> None:
    server = DashboardServer(BotStub(), "secret")
    client = await _client(server)
    try:
        response = await client.post("/login", data={"token": "secret"}, allow_redirects=False)
        assert response.status == 302

        session_cookie = next(cookie for cookie in client.session.cookie_jar if cookie.key == "sg_session")
        csrf = server._sessions[session_cookie.value]["csrf"]

        response = await client.post(
            "/settings?guild_id=10",
            data={"score_alert": "55"},
            allow_redirects=False,
        )
        assert response.status == 403

        response = await client.post(
            "/settings?guild_id=10",
            data={"csrf": csrf, "score_alert": "55", "ui_language": "en"},
            allow_redirects=False,
        )
        assert response.status == 302

        gc = get_guild_config(10)
        assert gc.get("score_alert") == 55
        assert gc.get("ui_language") == "en"
    finally:
        await client.close()
