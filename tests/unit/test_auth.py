"""Tests for auth resolution."""

from __future__ import annotations

import pytest

from src.core.auth import AuthError, resolve_auth
from src.core.models import AuthConfig


class TestResolveAuth:
    def test_bearer_token(self):
        config = AuthConfig(method="bearer", token="my-token")
        ctx = resolve_auth(config, "https://example.com")
        assert ctx.method == "bearer"
        assert ctx.inject_as == "header"
        assert ctx.header_value == "Bearer my-token"

    def test_cookie_token(self):
        config = AuthConfig(method="cookie", token="session=abc123")
        ctx = resolve_auth(config, "https://example.com")
        assert ctx.method == "cookie"
        assert ctx.inject_as == "cookie"
        assert ctx.header_value == "session=abc123"

    def test_api_key(self):
        config = AuthConfig(method="api_key", token="key-123")
        ctx = resolve_auth(config, "https://example.com")
        assert ctx.header_name == "X-API-Key"
        assert ctx.header_value == "key-123"

    def test_missing_token_raises(self):
        config = AuthConfig(method="bearer", token=None)
        with pytest.raises(AuthError, match="Token required"):
            resolve_auth(config, "https://example.com")

    def test_unknown_method_raises(self):
        config = AuthConfig(method="unknown", token="abc")
        with pytest.raises(AuthError, match="Unknown auth method"):
            resolve_auth(config, "https://example.com")

    def test_login_without_url_raises(self):
        config = AuthConfig(method="login")
        with pytest.raises(AuthError, match="Login URL required"):
            resolve_auth(config, "https://example.com")
