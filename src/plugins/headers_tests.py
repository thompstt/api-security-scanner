"""Security header analysis plugin."""

from __future__ import annotations

import re

from src.core.models import Endpoint, Finding, ScanContext, Severity
from src.plugins.base import BasePlugin

REQUIRED_SECURITY_HEADERS: dict[str, dict] = {
    "Strict-Transport-Security": {
        "title": "Missing Strict-Transport-Security header",
        "description": (
            "The response does not include a Strict-Transport-Security header. "
            "Without HSTS, browsers may connect over plaintext HTTP, exposing "
            "traffic to interception and man-in-the-middle attacks."
        ),
        "remediation": (
            "Add the header: Strict-Transport-Security: max-age=31536000; includeSubDomains"
        ),
        "cwe_id": "CWE-319",
        "owasp_category": "A05:2021 Security Misconfiguration",
    },
    "X-Content-Type-Options": {
        "title": "Missing X-Content-Type-Options header",
        "description": (
            "The response does not include X-Content-Type-Options. Without this "
            "header, browsers may MIME-sniff the content type, potentially "
            "treating non-executable content as executable."
        ),
        "remediation": "Add the header: X-Content-Type-Options: nosniff",
        "cwe_id": "CWE-16",
        "owasp_category": "A05:2021 Security Misconfiguration",
    },
    "X-Frame-Options": {
        "title": "Missing X-Frame-Options header",
        "description": (
            "The response does not include X-Frame-Options. Without this header, "
            "the page may be embedded in an iframe, enabling clickjacking attacks."
        ),
        "remediation": "Add the header: X-Frame-Options: DENY or SAMEORIGIN",
        "cwe_id": "CWE-1021",
        "owasp_category": "A05:2021 Security Misconfiguration",
    },
    "Referrer-Policy": {
        "title": "Missing Referrer-Policy header",
        "description": (
            "The response does not include a Referrer-Policy header. Without it, "
            "the browser may leak sensitive URL information in the Referer header "
            "when navigating to external sites."
        ),
        "remediation": "Add the header: Referrer-Policy: strict-origin-when-cross-origin",
        "cwe_id": "CWE-200",
        "owasp_category": "A05:2021 Security Misconfiguration",
    },
    "Permissions-Policy": {
        "title": "Missing Permissions-Policy header",
        "description": (
            "The response does not include a Permissions-Policy header. This "
            "header controls which browser features (camera, microphone, "
            "geolocation, etc.) can be used by the page and embedded content."
        ),
        "remediation": (
            "Add a Permissions-Policy header restricting unnecessary browser features, "
            "e.g.: Permissions-Policy: geolocation=(), camera=(), microphone=()"
        ),
        "cwe_id": "CWE-16",
        "owasp_category": "A05:2021 Security Misconfiguration",
    },
    "Content-Security-Policy": {
        "title": "Missing Content-Security-Policy header",
        "description": (
            "The response does not include a Content-Security-Policy header. CSP "
            "mitigates cross-site scripting and data injection attacks by "
            "restricting which resources the browser is allowed to load."
        ),
        "remediation": (
            "Add a Content-Security-Policy header with a restrictive policy, "
            "e.g.: Content-Security-Policy: default-src 'self'"
        ),
        "cwe_id": "CWE-16",
        "owasp_category": "A05:2021 Security Misconfiguration",
    },
}

VERSION_PATTERN = re.compile(r"\d+\.\d+")


class HeadersPlugin(BasePlugin):

    name = "headers"
    description = "Analyzes HTTP response headers for security misconfigurations"

    def run(self, endpoints: list[Endpoint], ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []

        for endpoint in endpoints:
            response = ctx.http.request(
                endpoint.method,
                endpoint.path,
                body=endpoint.body,
                query_params=endpoint.query_params,
            )
            if response is None:
                ctx.logger.warning(
                    "No response from %s %s, skipping header checks",
                    endpoint.method,
                    endpoint.path,
                )
                continue

            evidence = ctx.http.format_evidence(endpoint.method, endpoint.path, response)
            resp_headers = response.headers

            findings.extend(
                self._check_missing_security_headers(endpoint, resp_headers, evidence)
            )
            findings.extend(
                self._check_cors(endpoint, resp_headers, evidence)
            )
            findings.extend(
                self._check_server_info_disclosure(endpoint, resp_headers, evidence)
            )

        return findings

    def _check_missing_security_headers(
        self,
        endpoint: Endpoint,
        headers: dict,
        evidence: str,
    ) -> list[Finding]:
        findings: list[Finding] = []
        for header_name, meta in REQUIRED_SECURITY_HEADERS.items():
            if header_name not in headers:
                findings.append(
                    Finding(
                        plugin="headers",
                        severity=Severity.MEDIUM,
                        title=meta["title"],
                        endpoint=endpoint.path,
                        method=endpoint.method,
                        description=meta["description"],
                        evidence=evidence,
                        remediation=meta["remediation"],
                        cwe_id=meta["cwe_id"],
                        owasp_category=meta["owasp_category"],
                    )
                )
        return findings

    def _check_cors(
        self,
        endpoint: Endpoint,
        headers: dict,
        evidence: str,
    ) -> list[Finding]:
        acao = headers.get("Access-Control-Allow-Origin")
        if acao == "*":
            return [
                Finding(
                    plugin="headers",
                    severity=Severity.HIGH,
                    title="Wildcard CORS policy",
                    endpoint=endpoint.path,
                    method=endpoint.method,
                    description=(
                        "The Access-Control-Allow-Origin header is set to '*', "
                        "allowing any origin to make cross-origin requests. This "
                        "can expose authenticated endpoints to cross-site data theft."
                    ),
                    evidence=f"{evidence}\nAccess-Control-Allow-Origin: {acao}",
                    remediation=(
                        "Restrict Access-Control-Allow-Origin to specific trusted "
                        "origins instead of using a wildcard."
                    ),
                    cwe_id="CWE-942",
                    owasp_category="A05:2021 Security Misconfiguration",
                )
            ]
        return []

    def _check_server_info_disclosure(
        self,
        endpoint: Endpoint,
        headers: dict,
        evidence: str,
    ) -> list[Finding]:
        findings: list[Finding] = []

        server = headers.get("Server", "")
        if server and VERSION_PATTERN.search(server):
            findings.append(
                Finding(
                    plugin="headers",
                    severity=Severity.LOW,
                    title="Server header discloses version information",
                    endpoint=endpoint.path,
                    method=endpoint.method,
                    description=(
                        f"The Server header exposes version details ({server}). "
                        "This information helps attackers identify known "
                        "vulnerabilities in the specific software version."
                    ),
                    evidence=f"{evidence}\nServer: {server}",
                    remediation=(
                        "Remove or genericize the Server header to avoid "
                        "disclosing software version information."
                    ),
                    cwe_id="CWE-200",
                    owasp_category="A05:2021 Security Misconfiguration",
                )
            )

        powered_by = headers.get("X-Powered-By", "")
        if powered_by and VERSION_PATTERN.search(powered_by):
            findings.append(
                Finding(
                    plugin="headers",
                    severity=Severity.LOW,
                    title="X-Powered-By header discloses version information",
                    endpoint=endpoint.path,
                    method=endpoint.method,
                    description=(
                        f"The X-Powered-By header exposes technology details ({powered_by}). "
                        "This information helps attackers fingerprint the application "
                        "stack and target known vulnerabilities."
                    ),
                    evidence=f"{evidence}\nX-Powered-By: {powered_by}",
                    remediation=(
                        "Remove the X-Powered-By header entirely. Most web "
                        "frameworks provide a configuration option to suppress it."
                    ),
                    cwe_id="CWE-200",
                    owasp_category="A05:2021 Security Misconfiguration",
                )
            )

        return findings
