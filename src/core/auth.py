"""Auth manager: resolves AuthConfig into AuthContext with token injection."""

from __future__ import annotations

import logging

import requests

from src.core.models import AuthConfig, AuthContext

logger = logging.getLogger("scanner")


class AuthError(Exception):
    """Raised when authentication setup fails."""


def resolve_auth(auth_config: AuthConfig, base_url: str) -> AuthContext:
    """Resolve an AuthConfig into a ready-to-use AuthContext.

    For raw token methods (bearer/cookie/api_key): builds context directly.
    For login method: executes login flow and extracts token from response.
    """
    if auth_config.method == "login":
        return _execute_login_flow(auth_config, base_url)

    if auth_config.token is None:
        raise AuthError(f"Token required for auth method '{auth_config.method}'")

    if auth_config.method == "bearer":
        return AuthContext(
            method="bearer",
            token=auth_config.token,
            inject_as="header",
            header_name="Authorization",
            header_value=f"Bearer {auth_config.token}",
        )
    elif auth_config.method == "cookie":
        return AuthContext(
            method="cookie",
            token=auth_config.token,
            inject_as="cookie",
            header_name="Cookie",
            header_value=auth_config.token,
        )
    elif auth_config.method == "api_key":
        return AuthContext(
            method="api_key",
            token=auth_config.token,
            inject_as="header",
            header_name="X-API-Key",
            header_value=auth_config.token,
        )
    else:
        raise AuthError(f"Unknown auth method: {auth_config.method}")


def _execute_login_flow(auth_config: AuthConfig, base_url: str) -> AuthContext:
    """Execute a login HTTP request and extract the auth token from the response."""
    if not auth_config.login_url:
        raise AuthError("Login URL required for login auth method")

    url = f"{base_url.rstrip('/')}{auth_config.login_url}"
    method = (auth_config.login_method or "POST").upper()

    logger.info("Executing login flow: %s %s", method, url)

    try:
        response = requests.request(
            method=method,
            url=url,
            json=auth_config.login_body,
            timeout=10,
        )
    except Exception as e:
        raise AuthError(f"Login request failed: {e}")

    if response.status_code >= 400:
        raise AuthError(
            f"Login returned {response.status_code}: {response.text[:200]}"
        )

    token_from = auth_config.extract_token_from or "body"
    token_name = auth_config.extract_token_name

    if not token_name:
        raise AuthError("extract.token_name is required for login auth")

    token = _extract_token(response, token_from, token_name)

    if token_from == "cookie":
        return AuthContext(
            method="cookie",
            token=token,
            inject_as="cookie",
            header_name="Cookie",
            header_value=f"{token_name}={token}",
        )
    else:
        # Header or body extraction — inject as Bearer by default
        return AuthContext(
            method="bearer",
            token=token,
            inject_as="header",
            header_name="Authorization",
            header_value=f"Bearer {token}",
        )


def _extract_token(
    response: requests.Response, token_from: str, token_name: str
) -> str:
    """Extract a token from an HTTP response."""
    if token_from == "header":
        value = response.headers.get(token_name)
        if not value:
            raise AuthError(
                f"Token header '{token_name}' not found in login response"
            )
        return value

    elif token_from == "cookie":
        value = response.cookies.get(token_name)
        if not value:
            raise AuthError(
                f"Cookie '{token_name}' not found in login response"
            )
        return value

    elif token_from == "body":
        try:
            data = response.json()
        except Exception:
            raise AuthError("Login response is not valid JSON")

        # Support dot-delimited paths: "data.access_token"
        parts = token_name.split(".")
        current = data
        for part in parts:
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                raise AuthError(
                    f"Token path '{token_name}' not found in login response body"
                )
        if not isinstance(current, str):
            current = str(current)
        return current

    else:
        raise AuthError(f"Unknown token extraction method: {token_from}")
