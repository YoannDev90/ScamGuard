from __future__ import annotations

from types import SimpleNamespace

from aiohttp.test_utils import TestClient, TestServer

from core.cases import create_case, get_case, list_audit, save_quarantine_snapshot
from core.config import get_guild_config
from core.dashboard import DashboardServer, _parse_dashboard_users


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
        audit = list_audit(10)
        assert audit[0]["action"] == "settings.update"
        assert audit[0]["actor"] == "dashboard"
        assert "score_alert" in audit[0]["details"]
    finally:
        await client.close()


def test_dashboard_users_parser() -> None:
    assert _parse_dashboard_users("alice:token-a, bob:token-b, broken") == {
        "alice": "token-a",
        "bob": "token-b",
    }


async def test_named_token_is_recorded_as_audit_actor() -> None:
    server = DashboardServer(BotStub(), "", users={"alice": "alice-token"})
    client = await _client(server)
    try:
        response = await client.post("/login", data={"token": "alice-token"}, allow_redirects=False)
        assert response.status == 302
        session_cookie = next(cookie for cookie in client.session.cookie_jar if cookie.key == "sg_session")
        csrf = server._sessions[session_cookie.value]["csrf"]

        response = await client.post(
            "/settings?guild_id=10",
            data={"csrf": csrf, "score_alert": "66"},
            allow_redirects=False,
        )
        assert response.status == 302
        assert list_audit(10)[0]["actor"] == "alice"

        response = await client.get("/api/stats", headers={"Authorization": "Bearer alice-token"})
        assert response.status == 200
    finally:
        await client.close()


class RoleStub:
    def __init__(self, role_id: int) -> None:
        self.id = role_id
        self.managed = False

    def is_default(self) -> bool:
        return self.id == 1

    def __gt__(self, other) -> bool:
        return self.id > other.id


class MemberStub:
    id = 20

    def __init__(self, roles) -> None:
        self.roles = roles
        self.edited_roles = None

    async def edit(self, roles=None, reason=None) -> None:
        self.edited_roles = roles


class GuildStub:
    id = 10
    name = "Test Guild"

    def __init__(self) -> None:
        self.default_role = RoleStub(1)
        self.me = type("Me", (), {"top_role": RoleStub(100)})()
        self.member = MemberStub([self.default_role, RoleStub(99)])
        self._roles = {1: self.default_role, 11: RoleStub(11), 99: RoleStub(99)}

    def get_role(self, role_id):
        return self._roles.get(role_id)

    def get_member(self, _user_id):
        return self.member

    async def fetch_member(self, _user_id):
        return self.member


async def test_case_release_from_dashboard_restores_roles() -> None:
    guild = GuildStub()
    bot = SimpleNamespace(guilds=[guild])
    case_id = create_case(10, 20, score=80, reason="test")
    save_quarantine_snapshot(10, 20, 99, [11])

    server = DashboardServer(bot, "secret")
    client = await _client(server)
    try:
        response = await client.post("/login", data={"token": "secret"}, allow_redirects=False)
        assert response.status == 302
        session_cookie = next(cookie for cookie in client.session.cookie_jar if cookie.key == "sg_session")
        csrf = server._sessions[session_cookie.value]["csrf"]

        response = await client.post(
            f"/cases/{case_id}/release?guild_id=10",
            data={"csrf": csrf},
            allow_redirects=False,
        )
        assert response.status == 302
        assert get_case(case_id)["status"] == "released"
        assert [role.id for role in guild.member.edited_roles] == [11]
        assert list_audit(10)[0]["action"] == "case.release"
    finally:
        await client.close()


async def test_case_reopen_from_dashboard_writes_audit() -> None:
    case_id = create_case(10, 20, score=80, reason="test")
    server = DashboardServer(BotStub(), "secret")
    client = await _client(server)
    try:
        response = await client.post("/login", data={"token": "secret"}, allow_redirects=False)
        assert response.status == 302
        session_cookie = next(cookie for cookie in client.session.cookie_jar if cookie.key == "sg_session")
        csrf = server._sessions[session_cookie.value]["csrf"]

        response = await client.post(
            f"/cases/{case_id}/reopen?guild_id=10",
            data={"csrf": csrf},
            allow_redirects=False,
        )
        assert response.status == 302
        assert get_case(case_id)["status"] == "open"
        assert list_audit(10)[0]["action"] == "case.reopen"
    finally:
        await client.close()
