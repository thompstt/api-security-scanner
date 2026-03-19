"""Business logic security tests.

Tests state-modifying endpoints for numeric boundary violations, type confusion,
and race conditions that may indicate business logic flaws or missing input
validation.
"""

from __future__ import annotations

import copy
from concurrent.futures import ThreadPoolExecutor

from src.core.models import Endpoint, Finding, ScanContext, Severity
from src.plugins.base import BasePlugin

_OWASP_CATEGORY = "A04:2021 - Insecure Design"
_STATE_MODIFYING_METHODS = {"POST", "PUT", "PATCH"}


class BusinessLogicTestsPlugin(BasePlugin):
    """Tests business logic invariants on state-modifying endpoints."""

    name = "business_logic"
    description = "Detect business logic flaws via boundary values, type confusion, and race conditions"

    def is_relevant(self, endpoint: Endpoint) -> bool:
        """Only test endpoints that modify state (POST, PUT, PATCH)."""
        return endpoint.method.upper() in _STATE_MODIFYING_METHODS

    def run(self, endpoints: list[Endpoint], ctx: ScanContext) -> list[Finding]:
        """Execute all business logic tests against relevant endpoints."""
        findings: list[Finding] = []

        for endpoint in endpoints:
            if not self.is_relevant(endpoint):
                continue

            ctx.logger.debug(
                "business_logic: testing %s %s", endpoint.method, endpoint.path
            )

            if endpoint.body:
                numeric_fields = _get_numeric_fields(endpoint.body)

                findings.extend(self._test_negative_values(endpoint, ctx, numeric_fields))
                findings.extend(self._test_zero_values(endpoint, ctx, numeric_fields))
                findings.extend(self._test_extreme_values(endpoint, ctx, numeric_fields))
                findings.extend(self._test_type_confusion(endpoint, ctx))

            findings.extend(self._test_race_condition(endpoint, ctx))

        return findings

    # ------------------------------------------------------------------
    # Test 1 — Negative values
    # ------------------------------------------------------------------

    def _test_negative_values(
        self,
        endpoint: Endpoint,
        ctx: ScanContext,
        numeric_fields: list[str],
    ) -> list[Finding]:
        """Send negative values for each numeric field."""
        findings: list[Finding] = []

        for field_name in numeric_fields:
            body = copy.deepcopy(endpoint.body)
            body[field_name] = -1000

            response = ctx.http.request(
                endpoint.method,
                endpoint.path,
                body=body,
                query_params=endpoint.query_params,
            )

            if response is not None and 200 <= response.status_code < 300:
                severity = (
                    Severity.HIGH
                    if "financial" in endpoint.tags
                    else Severity.MEDIUM
                )
                findings.append(
                    Finding(
                        plugin="business_logic",
                        severity=severity,
                        title=f"Negative Value Accepted for '{field_name}'",
                        endpoint=endpoint.path,
                        method=endpoint.method,
                        description=(
                            f"Endpoint {endpoint.method} {endpoint.path} accepted "
                            f"a negative value (-1000) for field '{field_name}' and "
                            f"returned {response.status_code}. This may allow "
                            f"balance manipulation, inventory underflow, or other "
                            f"business logic abuse."
                        ),
                        evidence=ctx.http.format_evidence(
                            endpoint.method, endpoint.path, response
                        ),
                        remediation=(
                            f"Validate that '{field_name}' does not accept negative "
                            f"values unless explicitly required by business rules. "
                            f"Enforce server-side range checks."
                        ),
                        cwe_id="CWE-840",
                        owasp_category=_OWASP_CATEGORY,
                    )
                )

        return findings

    # ------------------------------------------------------------------
    # Test 2 — Zero values
    # ------------------------------------------------------------------

    def _test_zero_values(
        self,
        endpoint: Endpoint,
        ctx: ScanContext,
        numeric_fields: list[str],
    ) -> list[Finding]:
        """Send zero values for each numeric field."""
        findings: list[Finding] = []

        for field_name in numeric_fields:
            body = copy.deepcopy(endpoint.body)
            body[field_name] = 0

            response = ctx.http.request(
                endpoint.method,
                endpoint.path,
                body=body,
                query_params=endpoint.query_params,
            )

            if response is not None and 200 <= response.status_code < 300:
                findings.append(
                    Finding(
                        plugin="business_logic",
                        severity=Severity.LOW,
                        title=f"Zero Value Accepted for '{field_name}'",
                        endpoint=endpoint.path,
                        method=endpoint.method,
                        description=(
                            f"Endpoint {endpoint.method} {endpoint.path} accepted "
                            f"a zero value for field '{field_name}' and returned "
                            f"{response.status_code}. Depending on business context "
                            f"this may or may not be intentional."
                        ),
                        evidence=ctx.http.format_evidence(
                            endpoint.method, endpoint.path, response
                        ),
                        remediation=(
                            f"Verify whether zero is a valid value for '{field_name}'. "
                            f"If not, add server-side validation to reject it."
                        ),
                        cwe_id="CWE-840",
                        owasp_category=_OWASP_CATEGORY,
                    )
                )

        return findings

    # ------------------------------------------------------------------
    # Test 3 — Extreme values
    # ------------------------------------------------------------------

    def _test_extreme_values(
        self,
        endpoint: Endpoint,
        ctx: ScanContext,
        numeric_fields: list[str],
    ) -> list[Finding]:
        """Send extremely large values for each numeric field."""
        findings: list[Finding] = []

        for field_name in numeric_fields:
            body = copy.deepcopy(endpoint.body)
            body[field_name] = 999999999

            response = ctx.http.request(
                endpoint.method,
                endpoint.path,
                body=body,
                query_params=endpoint.query_params,
            )

            if response is not None and 200 <= response.status_code < 300:
                findings.append(
                    Finding(
                        plugin="business_logic",
                        severity=Severity.MEDIUM,
                        title=f"Extreme Value Accepted for '{field_name}'",
                        endpoint=endpoint.path,
                        method=endpoint.method,
                        description=(
                            f"Endpoint {endpoint.method} {endpoint.path} accepted "
                            f"an extreme value (999999999) for field '{field_name}' "
                            f"and returned {response.status_code}. The server may "
                            f"lack upper-bound validation, which could lead to "
                            f"integer overflow or resource exhaustion."
                        ),
                        evidence=ctx.http.format_evidence(
                            endpoint.method, endpoint.path, response
                        ),
                        remediation=(
                            f"Enforce an upper-bound limit for '{field_name}' that "
                            f"reflects realistic business constraints. Reject values "
                            f"exceeding the maximum with a 400 or 422 response."
                        ),
                        cwe_id="CWE-20",
                        owasp_category=_OWASP_CATEGORY,
                    )
                )

        return findings

    # ------------------------------------------------------------------
    # Test 4 — Type confusion
    # ------------------------------------------------------------------

    def _test_type_confusion(
        self, endpoint: Endpoint, ctx: ScanContext
    ) -> list[Finding]:
        """Send wrong types for each field to detect missing type validation."""
        findings: list[Finding] = []

        if not endpoint.body:
            return findings

        for field_name, original_value in endpoint.body.items():
            confused_value = _get_confused_value(original_value)
            if confused_value is None:
                continue

            body = copy.deepcopy(endpoint.body)
            body[field_name] = confused_value

            response = ctx.http.request(
                endpoint.method,
                endpoint.path,
                body=body,
                query_params=endpoint.query_params,
            )

            if response is not None and 200 <= response.status_code < 300:
                findings.append(
                    Finding(
                        plugin="business_logic",
                        severity=Severity.MEDIUM,
                        title=f"Type Confusion Accepted for '{field_name}'",
                        endpoint=endpoint.path,
                        method=endpoint.method,
                        description=(
                            f"Endpoint {endpoint.method} {endpoint.path} accepted "
                            f"a value of type {type(confused_value).__name__} "
                            f"({confused_value!r}) for field '{field_name}' which "
                            f"expects {type(original_value).__name__}. The server "
                            f"returned {response.status_code} without a type "
                            f"validation error."
                        ),
                        evidence=ctx.http.format_evidence(
                            endpoint.method, endpoint.path, response
                        ),
                        remediation=(
                            f"Implement strict type checking for '{field_name}'. "
                            f"Reject requests where the field type does not match "
                            f"the expected schema with a 400 or 422 response."
                        ),
                        cwe_id="CWE-20",
                        owasp_category=_OWASP_CATEGORY,
                    )
                )

        return findings

    # ------------------------------------------------------------------
    # Test 5 — Race condition
    # ------------------------------------------------------------------

    def _test_race_condition(
        self, endpoint: Endpoint, ctx: ScanContext
    ) -> list[Finding]:
        """Send concurrent identical requests to detect race conditions."""
        race_tags = {"financial", "game-logic"}
        if not race_tags.intersection(endpoint.tags):
            return []

        concurrent_count = 10

        def _send_request() -> int | None:
            response = ctx.http.request(
                endpoint.method,
                endpoint.path,
                body=copy.deepcopy(endpoint.body) if endpoint.body else None,
                query_params=endpoint.query_params,
            )
            if response is not None:
                return response.status_code
            return None

        with ThreadPoolExecutor(max_workers=concurrent_count) as executor:
            futures = [executor.submit(_send_request) for _ in range(concurrent_count)]
            status_codes = [f.result() for f in futures]

        success_count = sum(
            1 for code in status_codes if code is not None and 200 <= code < 300
        )

        if success_count == concurrent_count:
            return [
                Finding(
                    plugin="business_logic",
                    severity=Severity.CRITICAL,
                    title="Potential Race Condition",
                    endpoint=endpoint.path,
                    method=endpoint.method,
                    description=(
                        f"All {concurrent_count} concurrent identical requests to "
                        f"{endpoint.method} {endpoint.path} returned 2xx. On a "
                        f"tagged '{', '.join(race_tags.intersection(endpoint.tags))}' "
                        f"endpoint, this suggests the server may lack proper "
                        f"concurrency controls (e.g., row-level locking, idempotency "
                        f"keys), allowing duplicate operations."
                    ),
                    evidence=(
                        f"Sent {concurrent_count} concurrent requests; "
                        f"{success_count}/{concurrent_count} returned 2xx. "
                        f"Status codes: {status_codes}"
                    ),
                    remediation=(
                        "Implement concurrency controls such as database-level "
                        "locking, idempotency keys, or optimistic concurrency checks "
                        "to prevent duplicate operations on this endpoint."
                    ),
                    cwe_id="CWE-362",
                    owasp_category=_OWASP_CATEGORY,
                )
            ]

        return []


# ----------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------


def _get_numeric_fields(body: dict) -> list[str]:
    """Return field names whose values are int or float."""
    return [key for key, value in body.items() if isinstance(value, (int, float))]


def _get_confused_value(original_value: object) -> object | None:
    """Return a value of a different type than the original for type-confusion testing.

    Returns None if no suitable confusion value can be determined.
    """
    if isinstance(original_value, (int, float)):
        return "test"
    if isinstance(original_value, str):
        return 123
    if isinstance(original_value, (list, dict)):
        return "test"

    # Scalar that is not str/int/float: send a list to confuse it
    return []
