from __future__ import annotations

import pytest

from core.url_intel import (
    clear_url_intel_cache,
    domain_signals,
    redirect_signals,
    resolve_redirect_chain,
)


class ConfigStub:
    def __init__(self, **values) -> None:
        self.values = values

    def get(self, key: str, default=None):
        return self.values.get(key, default)


def _gc(**values):
    defaults = dict(
        trusted_domains=["discord.com"],
        brand_domains=["paypal.com", "apple.com"],
        url_userinfo_score=20,
        url_punycode_score=10,
        url_mixed_script_score=15,
        url_lookalike_score=20,
        url_redirect_chain_score=5,
        url_redirect_cross_domain_score=10,
        url_redirect_meta_refresh_score=15,
        url_redirect_loop_score=10,
        url_redirect_to_ip_score=10,
    )
    defaults.update(values)
    return ConfigStub(**defaults)


@pytest.fixture(autouse=True)
def clear_cache():
    clear_url_intel_cache()
    yield
    clear_url_intel_cache()


def test_userinfo_and_lookalike_domains_are_flagged() -> None:
    assert ("url_userinfo", 20) in domain_signals("https://discord.com@evil.example", _gc())
    assert ("url_lookalike_paypal", 20) in domain_signals("https://paypa1.com/login", _gc())


def test_mixed_script_and_punycode_are_flagged() -> None:
    mixed = domain_signals("https://аpple.com", _gc())
    assert ("url_mixed_script", 15) in mixed
    assert ("url_lookalike_apple", 20) in mixed

    puny = domain_signals("https://xn--80ak6aa92e.com", _gc())
    assert ("url_punycode", 10) in puny


def test_trusted_exact_domain_is_not_a_lookalike() -> None:
    assert domain_signals("https://discord.com/channels/1", _gc()) == []


class ContentStub:
    def __init__(self, body: bytes = b"") -> None:
        self.body = body

    async def read(self, _size: int) -> bytes:
        return self.body


class ResponseStub:
    def __init__(self, status: int, headers: dict[str, str] | None = None, body: bytes = b"") -> None:
        self.status = status
        self.headers = headers or {}
        self.content = ContentStub(body)


class RequestStub:
    def __init__(self, response: ResponseStub) -> None:
        self.response = response

    async def __aenter__(self):
        return self.response

    async def __aexit__(self, *args):
        return False


class SessionStub:
    def __init__(self, responses: dict[str, ResponseStub]) -> None:
        self.responses = responses

    def get(self, url, **_kwargs):
        return RequestStub(self.responses[url])


async def _safe(_url: str) -> bool:
    return True


async def test_redirect_chain_crosses_domains() -> None:
    session = SessionStub(
        {
            "https://start.example/a": ResponseStub(302, {"Location": "https://other.example/b"}),
            "https://other.example/b": ResponseStub(200),
        }
    )

    result = await resolve_redirect_chain(session, "https://start.example/a", _safe)
    signals = dict(redirect_signals(result, _gc()))

    assert result.final_domain == "other.example"
    assert result.cross_domain is True
    assert signals["url_redirect_cross_domain"] == 10


async def test_meta_refresh_is_detected_without_following_it() -> None:
    session = SessionStub(
        {
            "https://start.example/a": ResponseStub(
                200,
                {"Content-Type": "text/html"},
                b'<meta http-equiv="refresh" content="0; url=https://evil.example">',
            ),
        }
    )

    result = await resolve_redirect_chain(session, "https://start.example/a", _safe)
    signals = dict(redirect_signals(result, _gc()))

    assert result.meta_refresh is True
    assert signals["url_redirect_meta_refresh"] == 15
