"""Information disclosure security tests.

Probes API endpoints for leaked server internals: stack traces, technology
fingerprints, database error strings, internal IP addresses, and exposed
debug/admin interfaces.
"""

from __future__ import annotations

import re

from src.core.models import Endpoint, Finding, ScanContext, Severity
from src.plugins.base import BasePlugin

# ---------------------------------------------------------------------------
# Regex patterns for sensitive information in error responses
# ---------------------------------------------------------------------------

_STACK_TRACE_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"Traceback \(most recent call last\)", re.IGNORECASE),
    re.compile(r"at com\.\S+", re.IGNORECASE),
    re.compile(r"at org\.\S+", re.IGNORECASE),
    re.compile(r"Error:\s+.+", re.IGNORECASE),
    re.compile(r"Exception:\s+.+", re.IGNORECASE),
]

_FILE_PATH_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"/usr/\S+"),
    re.compile(r"/home/\S+"),
    re.compile(r"/var/\S+"),
    re.compile(r"/opt/\S+"),
    re.compile(r"/etc/\S+"),
    re.compile(r"[A-Z]:\\\\?\S+"),  # Windows paths
]

_FRAMEWORK_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\bdjango\b", re.IGNORECASE),
    re.compile(r"\bflask\b", re.IGNORECASE),
    re.compile(r"\bexpress\b", re.IGNORECASE),
    re.compile(r"\bnext\.js\b", re.IGNORECASE),
    re.compile(r"\blaravel\b", re.IGNORECASE),
    re.compile(r"\bspring\b", re.IGNORECASE),
    re.compile(r"\brails\b", re.IGNORECASE),
    re.compile(r"\basp\.net\b", re.IGNORECASE),
    re.compile(r"\bfastapi\b", re.IGNORECASE),
    re.compile(r"\bsymfony\b", re.IGNORECASE),
    re.compile(r"\bsinatra\b", re.IGNORECASE),
    re.compile(r"\bkoa\b", re.IGNORECASE),
]

_DB_ERROR_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\bSQL\b"),
    re.compile(r"\bmysql\b", re.IGNORECASE),
    re.compile(r"\bpostgres(?:ql)?\b", re.IGNORECASE),
    re.compile(r"\bmongodb\b", re.IGNORECASE),
    re.compile(r"\bdynamodb\b", re.IGNORECASE),
    re.compile(r"\bsqlite\b", re.IGNORECASE),
    re.compile(r"\bmariadb\b", re.IGNORECASE),
    re.compile(r"\bORA-\d+", re.IGNORECASE),
]

_INTERNAL_IP_PATTERN: re.Pattern[str] = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3})\b"
)

# Debug / admin paths to probe against the base URL.
_DEBUG_ADMIN_PATHS: list[str] = [
    "/debug",
    "/admin",
    "/.env",
    "/api/docs",
    "/swagger",
    "/swagger-ui",
    "/graphql",
    "/_debug",
    "/trace",
    "/actuator",
]


class InfoDisclosurePlugin(BasePlugin):
    """Detects information disclosure through error responses and debug endpoints."""

    name = "info_disclosure"
    description = (
        "Sends malformed requests to trigger verbose error responses and probes "
        "for exposed debug/admin endpoints."
    )

    # -----------------------------------------------------------------------
    # Public API
    # -----------------------------------------------------------------------

    def run(self, endpoints: list[Endpoint], ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []

        for endpoint in endpoints:
            findings.extend(self._test_malformed_requests(endpoint, ctx))

        findings.extend(self._test_debug_admin_paths(ctx))

        return findings

    # -----------------------------------------------------------------------
    # Malformed-request tests
    # -----------------------------------------------------------------------

    def _test_malformed_requests(
        self, endpoint: Endpoint, ctx: ScanContext
    ) -> list[Finding]:
        findings: list[Finding] = []

        # 1. Bad JSON body -- send a plaintext string that is not valid JSON.
        findings.extend(self._send_bad_json(endpoint, ctx))

        # 2. Wrong Content-Type header on a normal request.
        findings.extend(self._send_wrong_content_type(endpoint, ctx))

        # 3. Missing required fields (empty body on POST/PUT/PATCH).
        findings.extend(self._send_empty_body(endpoint, ctx))

        return findings

    def _send_bad_json(
        self, endpoint: Endpoint, ctx: ScanContext
    ) -> list[Finding]:
        """Send a raw invalid-JSON string with a plaintext content-type."""
        ctx.logger.debug(
            "info_disclosure: bad JSON test on %s %s", endpoint.method, endpoint.path
        )
        resp = ctx.http.request(
            endpoint.method,
            endpoint.path,
            inject_auth=True,
            headers={"Content-Type": "text/plain"},
        )
        return self._analyse_response(resp, endpoint, ctx, "bad JSON body")

    def _send_wrong_content_type(
        self, endpoint: Endpoint, ctx: ScanContext
    ) -> list[Finding]:
        """Send the original body (if any) under a wrong Content-Type."""
        ctx.logger.debug(
            "info_disclosure: wrong content-type test on %s %s",
            endpoint.method,
            endpoint.path,
        )
        resp = ctx.http.request(
            endpoint.method,
            endpoint.path,
            body=endpoint.body,
            inject_auth=True,
            headers={"Content-Type": "text/plain"},
        )
        return self._analyse_response(resp, endpoint, ctx, "wrong Content-Type header")

    def _send_empty_body(
        self, endpoint: Endpoint, ctx: ScanContext
    ) -> list[Finding]:
        """Send an empty body on methods that normally require one."""
        if endpoint.method.upper() not in ("POST", "PUT", "PATCH"):
            return []

        ctx.logger.debug(
            "info_disclosure: empty body test on %s %s",
            endpoint.method,
            endpoint.path,
        )
        resp = ctx.http.request(
            endpoint.method,
            endpoint.path,
            body={},
            inject_auth=True,
        )
        return self._analyse_response(resp, endpoint, ctx, "empty request body")

    # -----------------------------------------------------------------------
    # Response analysis
    # -----------------------------------------------------------------------

    def _analyse_response(
        self,
        resp,
        endpoint: Endpoint,
        ctx: ScanContext,
        trigger: str,
    ) -> list[Finding]:
        """Inspect a single response for information-disclosure indicators."""
        if resp is None:
            return []

        findings: list[Finding] = []
        body = resp.text or ""

        findings.extend(self._check_stack_traces(body, endpoint, ctx, trigger))
        findings.extend(self._check_file_paths(body, endpoint, ctx, trigger))
        findings.extend(self._check_framework_disclosure(body, endpoint, ctx, trigger))
        findings.extend(self._check_db_errors(body, endpoint, ctx, trigger))
        findings.extend(self._check_internal_ips(body, endpoint, ctx, trigger))
        findings.extend(self._check_server_version(resp, endpoint, ctx, trigger))

        return findings

    # -- individual checks --------------------------------------------------

    def _check_stack_traces(
        self, body: str, endpoint: Endpoint, ctx: ScanContext, trigger: str
    ) -> list[Finding]:
        for pattern in _STACK_TRACE_PATTERNS:
            match = pattern.search(body)
            if match:
                return [
                    Finding(
                        plugin=self.name,
                        severity=Severity.HIGH,
                        title="Stack trace disclosed in error response",
                        endpoint=endpoint.path,
                        method=endpoint.method,
                        description=(
                            f"A {trigger} request caused the server to return a "
                            f"response containing a stack trace or exception detail."
                        ),
                        evidence=ctx.http.format_evidence(
                            endpoint.method, endpoint.path, None
                        )
                        + f"\nMatched pattern: {match.group(0)[:200]}",
                        remediation=(
                            "Configure the application to return generic error "
                            "messages in production. Disable debug mode and use a "
                            "global exception handler."
                        ),
                        cwe_id="CWE-209",
                        owasp_category="API7:2023 Server Side Request Forgery",
                    ),
                ]
        return []

    def _check_file_paths(
        self, body: str, endpoint: Endpoint, ctx: ScanContext, trigger: str
    ) -> list[Finding]:
        for pattern in _FILE_PATH_PATTERNS:
            match = pattern.search(body)
            if match:
                return [
                    Finding(
                        plugin=self.name,
                        severity=Severity.HIGH,
                        title="Internal file path disclosed in error response",
                        endpoint=endpoint.path,
                        method=endpoint.method,
                        description=(
                            f"A {trigger} request caused the server to reveal an "
                            f"internal filesystem path."
                        ),
                        evidence=ctx.http.format_evidence(
                            endpoint.method, endpoint.path, None
                        )
                        + f"\nDisclosed path: {match.group(0)[:200]}",
                        remediation=(
                            "Sanitize error output to strip internal file system "
                            "paths before returning responses to clients."
                        ),
                        cwe_id="CWE-200",
                        owasp_category="API7:2023 Server Side Request Forgery",
                    ),
                ]
        return []

    def _check_framework_disclosure(
        self, body: str, endpoint: Endpoint, ctx: ScanContext, trigger: str
    ) -> list[Finding]:
        for pattern in _FRAMEWORK_PATTERNS:
            match = pattern.search(body)
            if match:
                return [
                    Finding(
                        plugin=self.name,
                        severity=Severity.MEDIUM,
                        title="Framework/technology disclosed in error response",
                        endpoint=endpoint.path,
                        method=endpoint.method,
                        description=(
                            f"A {trigger} request caused the server to reveal the "
                            f"underlying framework or technology stack."
                        ),
                        evidence=ctx.http.format_evidence(
                            endpoint.method, endpoint.path, None
                        )
                        + f"\nDetected technology: {match.group(0)}",
                        remediation=(
                            "Remove framework-specific error pages and default "
                            "headers that disclose the technology stack."
                        ),
                        cwe_id="CWE-200",
                        owasp_category="API8:2023 Security Misconfiguration",
                    ),
                ]
        return []

    def _check_db_errors(
        self, body: str, endpoint: Endpoint, ctx: ScanContext, trigger: str
    ) -> list[Finding]:
        for pattern in _DB_ERROR_PATTERNS:
            match = pattern.search(body)
            if match:
                return [
                    Finding(
                        plugin=self.name,
                        severity=Severity.HIGH,
                        title="Database error string disclosed in response",
                        endpoint=endpoint.path,
                        method=endpoint.method,
                        description=(
                            f"A {trigger} request caused the server to return a "
                            f"response containing a database error or technology reference."
                        ),
                        evidence=ctx.http.format_evidence(
                            endpoint.method, endpoint.path, None
                        )
                        + f"\nMatched: {match.group(0)}",
                        remediation=(
                            "Catch database exceptions at the application layer and "
                            "return generic error messages. Never expose raw database "
                            "errors to API consumers."
                        ),
                        cwe_id="CWE-209",
                        owasp_category="API8:2023 Security Misconfiguration",
                    ),
                ]
        return []

    def _check_internal_ips(
        self, body: str, endpoint: Endpoint, ctx: ScanContext, trigger: str
    ) -> list[Finding]:
        match = _INTERNAL_IP_PATTERN.search(body)
        if match:
            return [
                Finding(
                    plugin=self.name,
                    severity=Severity.HIGH,
                    title="Internal IP address disclosed in response",
                    endpoint=endpoint.path,
                    method=endpoint.method,
                    description=(
                        f"A {trigger} request caused the server to leak a private "
                        f"(RFC 1918) IP address in the response body."
                    ),
                    evidence=ctx.http.format_evidence(
                        endpoint.method, endpoint.path, None
                    )
                    + f"\nDisclosed IP: {match.group(0)}",
                    remediation=(
                        "Strip internal network addresses from all outgoing "
                        "responses. Review reverse-proxy and error handling "
                        "configurations."
                    ),
                    cwe_id="CWE-200",
                    owasp_category="API8:2023 Security Misconfiguration",
                ),
            ]
        return []

    def _check_server_version(
        self, resp, endpoint: Endpoint, ctx: ScanContext, trigger: str
    ) -> list[Finding]:
        """Flag Server or X-Powered-By headers that leak version info."""
        findings: list[Finding] = []
        for header_name in ("Server", "X-Powered-By"):
            value = resp.headers.get(header_name)
            if value and re.search(r"[\d]+\.[\d]+", value):
                findings.append(
                    Finding(
                        plugin=self.name,
                        severity=Severity.LOW,
                        title=f"Server version disclosed via {header_name} header",
                        endpoint=endpoint.path,
                        method=endpoint.method,
                        description=(
                            f"The {header_name} response header contains version "
                            f"information that may aid an attacker in fingerprinting "
                            f"the server."
                        ),
                        evidence=f"{header_name}: {value}",
                        remediation=(
                            f"Remove or genericize the {header_name} header in your "
                            f"web server / reverse proxy configuration."
                        ),
                        cwe_id="CWE-200",
                        owasp_category="API8:2023 Security Misconfiguration",
                    )
                )
        return findings

    # -----------------------------------------------------------------------
    # Debug / admin path probing
    # -----------------------------------------------------------------------

    def _test_debug_admin_paths(self, ctx: ScanContext) -> list[Finding]:
        """Probe well-known debug and admin paths on the base URL."""
        findings: list[Finding] = []

        for path in _DEBUG_ADMIN_PATHS:
            ctx.logger.debug("info_disclosure: probing debug path %s", path)
            resp = ctx.http.request("GET", path, inject_auth=False)
            if resp is not None and resp.status_code == 200:
                findings.append(
                    Finding(
                        plugin=self.name,
                        severity=Severity.MEDIUM,
                        title=f"Debug/admin endpoint accessible: {path}",
                        endpoint=path,
                        method="GET",
                        description=(
                            f"The path {path} returned HTTP 200, indicating a "
                            f"debug or administrative interface may be publicly "
                            f"accessible without authentication."
                        ),
                        evidence=ctx.http.format_evidence("GET", path, resp),
                        remediation=(
                            "Disable debug endpoints in production. If admin "
                            "interfaces are required, place them behind strong "
                            "authentication and restrict access by IP/network."
                        ),
                        cwe_id="CWE-215",
                        owasp_category="API8:2023 Security Misconfiguration",
                    )
                )

        return findings
