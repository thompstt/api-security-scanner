"""Insecure Direct Object Reference (IDOR) testing plugin."""

from __future__ import annotations

import re
from copy import deepcopy

from src.core.models import Endpoint, Finding, ScanContext, Severity
from src.plugins.base import BasePlugin

# Case-insensitive pattern for parameter names that commonly reference objects
# belonging to a specific user or entity.
_IDOR_PARAM_PATTERN = re.compile(r"(_id|Id|user|player|owner|account)", re.IGNORECASE)


class IdorPlugin(BasePlugin):

    name = "idor"
    description = "Tests for Insecure Direct Object Reference vulnerabilities"

    # ------------------------------------------------------------------ #
    # Relevance filter
    # ------------------------------------------------------------------ #

    def is_relevant(self, endpoint: Endpoint) -> bool:
        """IDOR testing only applies to authenticated endpoints."""
        return endpoint.auth_required is True

    # ------------------------------------------------------------------ #
    # Main entry point
    # ------------------------------------------------------------------ #

    def run(self, endpoints: list[Endpoint], ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []

        if ctx.auth_secondary is None:
            findings.append(
                Finding(
                    plugin="idor",
                    severity=Severity.INFO,
                    title="IDOR testing requires a secondary auth context",
                    endpoint="*",
                    method="*",
                    description=(
                        "No secondary authentication context was provided. "
                        "Cross-user IDOR tests require credentials for a second "
                        "user so that access-control boundaries can be validated."
                    ),
                    evidence="ctx.auth_secondary is None",
                    remediation=(
                        "Provide a secondary auth configuration in the scan "
                        "config so that IDOR tests can compare responses across "
                        "user accounts."
                    ),
                    cwe_id="CWE-639",
                    owasp_category="A01:2021 - Broken Access Control",
                )
            )
            return findings

        for endpoint in endpoints:
            if not self.is_relevant(endpoint):
                continue
            findings.extend(self._test_cross_user_access(endpoint, ctx))
            findings.extend(self._test_parameter_swap(endpoint, ctx))

        return findings

    # ------------------------------------------------------------------ #
    # Test 1 — Cross-user access
    # ------------------------------------------------------------------ #

    def _test_cross_user_access(
        self, endpoint: Endpoint, ctx: ScanContext
    ) -> list[Finding]:
        """Send the same request as two different users and compare results."""
        findings: list[Finding] = []

        primary_resp = ctx.http.request(
            endpoint.method,
            endpoint.path,
            body=endpoint.body,
            query_params=endpoint.query_params,
        )
        if primary_resp is None:
            ctx.logger.warning(
                "No response from %s %s as primary user, skipping cross-user test",
                endpoint.method,
                endpoint.path,
            )
            return findings

        secondary_resp = ctx.http.request(
            endpoint.method,
            endpoint.path,
            body=endpoint.body,
            query_params=endpoint.query_params,
            auth_override=ctx.auth_secondary,
        )
        if secondary_resp is None:
            ctx.logger.warning(
                "No response from %s %s as secondary user, skipping cross-user test",
                endpoint.method,
                endpoint.path,
            )
            return findings

        primary_ok = 200 <= primary_resp.status_code < 300
        secondary_ok = 200 <= secondary_resp.status_code < 300

        if primary_ok and secondary_ok and self._bodies_match(
            primary_resp.text, secondary_resp.text
        ):
            evidence_primary = ctx.http.format_evidence(
                endpoint.method, endpoint.path, primary_resp
            )
            evidence_secondary = ctx.http.format_evidence(
                endpoint.method, endpoint.path, secondary_resp
            )
            findings.append(
                Finding(
                    plugin="idor",
                    severity=Severity.CRITICAL,
                    title="Cross-user data access detected (IDOR)",
                    endpoint=endpoint.path,
                    method=endpoint.method,
                    description=(
                        "A secondary user received the same response as the "
                        "primary user for an authenticated endpoint. This "
                        "indicates that the API does not enforce per-user "
                        "authorization and any authenticated user can access "
                        "another user's data."
                    ),
                    evidence=(
                        f"Primary user response:\n{evidence_primary}\n\n"
                        f"Secondary user response:\n{evidence_secondary}"
                    ),
                    remediation=(
                        "Implement proper authorization checks so that each "
                        "request is scoped to the authenticated user's own "
                        "resources. Verify object ownership on every data-access "
                        "operation."
                    ),
                    cwe_id="CWE-639",
                    owasp_category="A01:2021 - Broken Access Control",
                )
            )

        return findings

    # ------------------------------------------------------------------ #
    # Test 2 — Parameter swap
    # ------------------------------------------------------------------ #

    def _test_parameter_swap(
        self, endpoint: Endpoint, ctx: ScanContext
    ) -> list[Finding]:
        """Swap user-identifiable parameters and check for access."""
        findings: list[Finding] = []
        target_fields = self._collect_idor_fields(endpoint)

        if not target_fields:
            return findings

        for source, field_name, original_value in target_fields:
            tampered_value = self._swap_value(original_value)

            tampered_body = deepcopy(endpoint.body) if endpoint.body else None
            tampered_params = deepcopy(endpoint.query_params) if endpoint.query_params else None

            if source == "body" and tampered_body is not None:
                tampered_body[field_name] = tampered_value
            elif source == "query_params" and tampered_params is not None:
                tampered_params[field_name] = tampered_value

            resp = ctx.http.request(
                endpoint.method,
                endpoint.path,
                body=tampered_body,
                query_params=tampered_params,
            )
            if resp is None:
                continue

            if 200 <= resp.status_code < 300:
                evidence = ctx.http.format_evidence(
                    endpoint.method, endpoint.path, resp
                )
                findings.append(
                    Finding(
                        plugin="idor",
                        severity=Severity.HIGH,
                        title=f"Potential IDOR via parameter swap on '{field_name}'",
                        endpoint=endpoint.path,
                        method=endpoint.method,
                        description=(
                            f"Swapping the '{field_name}' parameter from "
                            f"'{original_value}' to '{tampered_value}' still "
                            f"returned a 2xx response ({resp.status_code}). The "
                            f"API may not be validating that the referenced "
                            f"resource belongs to the authenticated user."
                        ),
                        evidence=evidence,
                        remediation=(
                            f"Ensure the API validates ownership of the resource "
                            f"identified by '{field_name}' against the "
                            f"authenticated user before returning data."
                        ),
                        cwe_id="CWE-639",
                        owasp_category="A01:2021 - Broken Access Control",
                    )
                )

        return findings

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #

    @staticmethod
    def _bodies_match(body_a: str, body_b: str) -> bool:
        """Return True if two response bodies are identical or very similar.

        A simple equality check is used first.  If the bodies differ only in
        whitespace they are still considered a match.
        """
        if body_a == body_b:
            return True
        # Normalize whitespace for a fuzzy comparison
        return body_a.split() == body_b.split()

    @staticmethod
    def _swap_value(value: object) -> object:
        """Produce a different value for an IDOR parameter.

        Numeric strings and ints are incremented by 1.  Everything else gets
        ``"_other"`` appended.
        """
        if isinstance(value, int):
            return value + 1
        if isinstance(value, str) and value.isdigit():
            return str(int(value) + 1)
        return f"{value}_other"

    @staticmethod
    def _collect_idor_fields(
        endpoint: Endpoint,
    ) -> list[tuple[str, str, object]]:
        """Return a list of ``(source, field_name, value)`` tuples for fields
        that look like they reference a user-specific resource.

        Fields are discovered via:
        1. Heuristic regex on key names in ``body`` and ``query_params``.
        2. Explicit ``endpoint.idor_params`` declarations.
        """
        fields: list[tuple[str, str, object]] = []
        seen: set[tuple[str, str]] = set()

        # Heuristic scan of body and query_params
        sources: list[tuple[str, dict | None]] = [
            ("body", endpoint.body),
            ("query_params", endpoint.query_params),
        ]
        for source_name, mapping in sources:
            if not mapping:
                continue
            for key, value in mapping.items():
                if _IDOR_PARAM_PATTERN.search(key):
                    pair = (source_name, key)
                    if pair not in seen:
                        seen.add(pair)
                        fields.append((source_name, key, value))

        # Explicitly declared IDOR parameters
        if endpoint.idor_params:
            for param_name in endpoint.idor_params:
                for source_name, mapping in sources:
                    if not mapping or param_name not in mapping:
                        continue
                    pair = (source_name, param_name)
                    if pair not in seen:
                        seen.add(pair)
                        fields.append((source_name, param_name, mapping[param_name]))

        return fields
