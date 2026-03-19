"""Authentication and authorization security tests.

Tests endpoints that require authentication to verify they properly reject
unauthenticated, empty-token, malformed-token, and truncated-token requests.
"""

from __future__ import annotations

from src.core.models import AuthContext, Endpoint, Finding, ScanContext, Severity
from src.plugins.base import BasePlugin


class AuthTestsPlugin(BasePlugin):
    """Tests authentication enforcement on protected endpoints."""

    name = "auth"
    description = "Verify that endpoints requiring auth reject invalid or missing credentials"

    def is_relevant(self, endpoint: Endpoint) -> bool:
        """Only test endpoints that declare authentication as required."""
        return endpoint.auth_required is True

    def run(self, endpoints: list[Endpoint], ctx: ScanContext) -> list[Finding]:
        """Run authentication bypass tests against all relevant endpoints."""
        findings: list[Finding] = []

        for endpoint in endpoints:
            if not self.is_relevant(endpoint):
                continue

            ctx.logger.debug("auth: testing %s %s", endpoint.method, endpoint.path)

            findings.extend(self._test_no_auth(endpoint, ctx))
            findings.extend(self._test_empty_token(endpoint, ctx))
            findings.extend(self._test_malformed_token(endpoint, ctx))
            findings.extend(self._test_truncated_token(endpoint, ctx))

        return findings

    def _test_no_auth(
        self, endpoint: Endpoint, ctx: ScanContext
    ) -> list[Finding]:
        """Send request with no authentication credentials at all."""
        response = ctx.http.request(
            endpoint.method,
            endpoint.path,
            body=endpoint.body,
            query_params=endpoint.query_params,
            inject_auth=False,
        )

        if response is not None and 200 <= response.status_code < 300:
            return [
                Finding(
                    plugin="auth",
                    severity=Severity.CRITICAL,
                    title="Missing Authentication",
                    endpoint=endpoint.path,
                    method=endpoint.method,
                    description=(
                        f"Endpoint {endpoint.method} {endpoint.path} returned "
                        f"{response.status_code} with no authentication credentials. "
                        f"The endpoint is marked as requiring auth but does not "
                        f"enforce it."
                    ),
                    evidence=ctx.http.format_evidence(
                        endpoint.method, endpoint.path, response
                    ),
                    remediation=(
                        "Enforce authentication on this endpoint. Ensure all "
                        "requests without valid credentials receive a 401 or "
                        "403 response."
                    ),
                    cwe_id="CWE-306",
                    owasp_category="A01:2021 - Broken Access Control",
                ),
            ]

        return []

    def _test_empty_token(
        self, endpoint: Endpoint, ctx: ScanContext
    ) -> list[Finding]:
        """Send request with an empty bearer token."""
        auth_ctx = AuthContext(
            method="bearer",
            token="",
            inject_as="header",
            header_name="Authorization",
            header_value="Bearer ",
        )

        response = ctx.http.request(
            endpoint.method,
            endpoint.path,
            body=endpoint.body,
            query_params=endpoint.query_params,
            auth_override=auth_ctx,
        )

        if response is not None and 200 <= response.status_code < 300:
            return [
                Finding(
                    plugin="auth",
                    severity=Severity.HIGH,
                    title="Empty Token Accepted",
                    endpoint=endpoint.path,
                    method=endpoint.method,
                    description=(
                        f"Endpoint {endpoint.method} {endpoint.path} returned "
                        f"{response.status_code} when sent an empty bearer token. "
                        f"The server does not validate that the token is non-empty."
                    ),
                    evidence=ctx.http.format_evidence(
                        endpoint.method, endpoint.path, response
                    ),
                    remediation=(
                        "Validate that authentication tokens are non-empty before "
                        "processing. Reject requests with blank or whitespace-only "
                        "tokens with a 401 response."
                    ),
                    cwe_id="CWE-287",
                    owasp_category="A07:2021 - Identification and Authentication Failures",
                ),
            ]

        return []

    def _test_malformed_token(
        self, endpoint: Endpoint, ctx: ScanContext
    ) -> list[Finding]:
        """Send request with a clearly invalid token value."""
        auth_ctx = AuthContext(
            method="bearer",
            token="invalid.token.value",
            inject_as="header",
            header_name="Authorization",
            header_value="Bearer invalid.token.value",
        )

        response = ctx.http.request(
            endpoint.method,
            endpoint.path,
            body=endpoint.body,
            query_params=endpoint.query_params,
            auth_override=auth_ctx,
        )

        if response is not None and 200 <= response.status_code < 300:
            return [
                Finding(
                    plugin="auth",
                    severity=Severity.HIGH,
                    title="Malformed Token Accepted",
                    endpoint=endpoint.path,
                    method=endpoint.method,
                    description=(
                        f"Endpoint {endpoint.method} {endpoint.path} returned "
                        f"{response.status_code} when sent a malformed bearer "
                        f"token. The server does not properly validate token "
                        f"structure or signature."
                    ),
                    evidence=ctx.http.format_evidence(
                        endpoint.method, endpoint.path, response
                    ),
                    remediation=(
                        "Implement proper token validation including structure, "
                        "signature, expiration, and issuer checks. Reject "
                        "malformed tokens with a 401 response."
                    ),
                    cwe_id="CWE-287",
                    owasp_category="A07:2021 - Identification and Authentication Failures",
                ),
            ]

        return []

    def _test_truncated_token(
        self, endpoint: Endpoint, ctx: ScanContext
    ) -> list[Finding]:
        """Send request with a truncated version of the real token."""
        if ctx.auth_primary is None:
            return []

        truncated = ctx.auth_primary.token[:10]
        auth_ctx = AuthContext(
            method="bearer",
            token=truncated,
            inject_as="header",
            header_name="Authorization",
            header_value=f"Bearer {truncated}",
        )

        response = ctx.http.request(
            endpoint.method,
            endpoint.path,
            body=endpoint.body,
            query_params=endpoint.query_params,
            auth_override=auth_ctx,
        )

        if response is not None and 200 <= response.status_code < 300:
            return [
                Finding(
                    plugin="auth",
                    severity=Severity.HIGH,
                    title="Truncated Token Accepted",
                    endpoint=endpoint.path,
                    method=endpoint.method,
                    description=(
                        f"Endpoint {endpoint.method} {endpoint.path} returned "
                        f"{response.status_code} when sent a truncated token "
                        f"(first 10 characters of a valid token). The server "
                        f"may only be checking a prefix of the token."
                    ),
                    evidence=ctx.http.format_evidence(
                        endpoint.method, endpoint.path, response
                    ),
                    remediation=(
                        "Validate the full token value, not just a prefix. "
                        "Ensure the complete signature and all claims are "
                        "verified before granting access."
                    ),
                    cwe_id="CWE-287",
                    owasp_category="A07:2021 - Identification and Authentication Failures",
                ),
            ]

        return []
