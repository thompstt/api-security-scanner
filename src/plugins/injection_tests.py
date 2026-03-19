"""Injection testing plugin: SQL, NoSQL, and OS command injection detection."""

from __future__ import annotations

import re
import time

from src.core.models import Endpoint, Finding, ScanContext, Severity
from src.plugins.base import BasePlugin

# ---------------------------------------------------------------------------
# Payload definitions
# ---------------------------------------------------------------------------

SQL_PAYLOADS: list[str] = [
    "' OR 1=1--",
    "'; DROP TABLE users--",
    "1 UNION SELECT NULL--",
    "' AND 1=1--",
    "1; SELECT * FROM information_schema.tables--",
    "' OR ''='",
    "admin'--",
]

NOSQL_PAYLOADS: list[dict] = [
    {"$gt": ""},
    {"$ne": None},
    {"$regex": ".*"},
    {"$where": "1==1"},
]

COMMAND_PAYLOADS: list[str] = [
    "; ls",
    "| cat /etc/passwd",
    "`whoami`",
    "$(id)",
    "; sleep 5",
]

# ---------------------------------------------------------------------------
# Detection patterns
# ---------------------------------------------------------------------------

_ERROR_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"sql\s+syntax", re.IGNORECASE),
    re.compile(r"mysql", re.IGNORECASE),
    re.compile(r"postgresql", re.IGNORECASE),
    re.compile(r"sqlite", re.IGNORECASE),
    re.compile(r"ora-\d+", re.IGNORECASE),
    re.compile(r"mongodb", re.IGNORECASE),
    re.compile(r"syntax\s+error", re.IGNORECASE),
    re.compile(r"unterminated", re.IGNORECASE),
    re.compile(r"unexpected\s+token", re.IGNORECASE),
    re.compile(r"Traceback \(most recent call last\)"),
    re.compile(r"at\s+[\w.]+\([\w]+\.java:\d+\)"),
    re.compile(r"at\s+[\w.]+\s+in\s+.+:\s*line\s+\d+", re.IGNORECASE),
]

_CONFIRMED_SQL_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"(table|column|field)\s+['\"]?\w+['\"]?\s+(doesn't exist|not found)", re.IGNORECASE),
    re.compile(r"Unknown column\s+['\"]", re.IGNORECASE),
    re.compile(r"no such (table|column)", re.IGNORECASE),
    re.compile(r"ORA-\d{4,5}:", re.IGNORECASE),
    re.compile(r"pg_catalog", re.IGNORECASE),
    re.compile(r"information_schema", re.IGNORECASE),
]

# Payloads whose primary detection mechanism is response timing.
_TIME_BASED_PAYLOADS: set[str] = {"; sleep 5"}

_TIME_BASED_THRESHOLD_SECONDS = 4.0


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _classify_payload(payload: str | dict) -> tuple[str, str]:
    """Return (category_label, cwe_id) for a given payload."""
    if isinstance(payload, dict):
        return "NoSQL injection", "CWE-943"
    payload_lower = payload.lower()
    cmd_indicators = (";", "|", "`", "$(")
    if any(payload_lower.startswith(ind) or ind in payload_lower for ind in cmd_indicators):
        # Distinguish command payloads from SQL payloads that also contain
        # semicolons by checking against the known lists.
        if payload in COMMAND_PAYLOADS:
            return "Command injection", "CWE-78"
    return "SQL injection", "CWE-89"


def _matches_error_pattern(body: str) -> re.Match[str] | None:
    """Return the first generic error pattern match found in *body*."""
    for pat in _ERROR_PATTERNS:
        m = pat.search(body)
        if m:
            return m
    return None


def _matches_confirmed_sql(body: str) -> re.Match[str] | None:
    """Return the first confirmed SQL-leak pattern match found in *body*."""
    for pat in _CONFIRMED_SQL_PATTERNS:
        m = pat.search(body)
        if m:
            return m
    return None


# ---------------------------------------------------------------------------
# Plugin
# ---------------------------------------------------------------------------

class InjectionPlugin(BasePlugin):

    name = "injection"
    description = "Tests for SQL, NoSQL, and OS command injection vulnerabilities"

    def run(self, endpoints: list[Endpoint], ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        max_payloads = ctx.config.injection.max_payloads_per_param

        for endpoint in endpoints:
            ctx.logger.debug(
                "Injection testing %s %s", endpoint.method, endpoint.path,
            )

            # ------ baseline request ------
            baseline = ctx.http.request(
                endpoint.method,
                endpoint.path,
                body=endpoint.body,
                query_params=endpoint.query_params,
            )
            if baseline is None:
                ctx.logger.warning(
                    "No baseline response from %s %s, skipping injection tests",
                    endpoint.method,
                    endpoint.path,
                )
                continue

            baseline_status = baseline.status_code

            # ------ collect parameters to fuzz ------
            query_params = dict(endpoint.query_params) if endpoint.query_params else {}
            body_fields = dict(endpoint.body) if endpoint.body else {}

            # Fuzz query parameters
            for param_name, original_value in query_params.items():
                findings.extend(
                    self._fuzz_query_param(
                        endpoint, param_name, original_value, query_params,
                        baseline_status, max_payloads, ctx,
                    )
                )

            # Fuzz body fields
            for field_name, original_value in body_fields.items():
                findings.extend(
                    self._fuzz_body_field(
                        endpoint, field_name, original_value, body_fields,
                        baseline_status, max_payloads, ctx,
                    )
                )

        return findings

    # ------------------------------------------------------------------
    # Internal fuzzing helpers
    # ------------------------------------------------------------------

    def _build_all_payloads(self) -> list[str | dict]:
        """Return the combined payload list across all categories."""
        payloads: list[str | dict] = []
        payloads.extend(SQL_PAYLOADS)
        payloads.extend(NOSQL_PAYLOADS)
        payloads.extend(COMMAND_PAYLOADS)
        return payloads

    def _fuzz_query_param(
        self,
        endpoint: Endpoint,
        param_name: str,
        original_value: str,
        all_params: dict,
        baseline_status: int,
        max_payloads: int,
        ctx: ScanContext,
    ) -> list[Finding]:
        findings: list[Finding] = []

        for payload in self._build_all_payloads()[:max_payloads]:
            injected_params = dict(all_params)
            injected_params[param_name] = payload

            finding = self._send_and_analyse(
                endpoint, param_name, payload, baseline_status, ctx,
                body=endpoint.body, query_params=injected_params,
            )
            if finding is not None:
                findings.append(finding)

        return findings

    def _fuzz_body_field(
        self,
        endpoint: Endpoint,
        field_name: str,
        original_value: object,
        all_fields: dict,
        baseline_status: int,
        max_payloads: int,
        ctx: ScanContext,
    ) -> list[Finding]:
        findings: list[Finding] = []

        for payload in self._build_all_payloads()[:max_payloads]:
            injected_body = dict(all_fields)
            injected_body[field_name] = payload

            finding = self._send_and_analyse(
                endpoint, field_name, payload, baseline_status, ctx,
                body=injected_body, query_params=endpoint.query_params,
            )
            if finding is not None:
                findings.append(finding)

        return findings

    def _send_and_analyse(
        self,
        endpoint: Endpoint,
        param_name: str,
        payload: str | dict,
        baseline_status: int,
        ctx: ScanContext,
        *,
        body: dict | None,
        query_params: dict | None,
    ) -> Finding | None:
        """Send the injected request and inspect the response for indicators."""
        category, cwe_id = _classify_payload(payload)
        is_time_payload = isinstance(payload, str) and payload in _TIME_BASED_PAYLOADS

        start = time.monotonic()
        response = ctx.http.request(
            endpoint.method,
            endpoint.path,
            body=body,
            query_params=query_params,
        )
        elapsed = time.monotonic() - start

        if response is None:
            return None

        response_body = response.text
        evidence = ctx.http.format_evidence(endpoint.method, endpoint.path, response)
        payload_repr = str(payload)

        # --- Check 1: confirmed SQL information leak ---
        confirmed_match = _matches_confirmed_sql(response_body)
        if confirmed_match:
            return self._make_finding(
                endpoint=endpoint,
                severity=Severity.CRITICAL,
                category=category,
                param_name=param_name,
                payload_repr=payload_repr,
                detail=f"Confirmed injection: response contains '{confirmed_match.group()}'",
                evidence=evidence,
                cwe_id=cwe_id,
            )

        # --- Check 2: time-based injection ---
        if is_time_payload and elapsed >= _TIME_BASED_THRESHOLD_SECONDS:
            return self._make_finding(
                endpoint=endpoint,
                severity=Severity.CRITICAL,
                category=category,
                param_name=param_name,
                payload_repr=payload_repr,
                detail=(
                    f"Suspected time-based injection: response took {elapsed:.1f}s "
                    f"(threshold {_TIME_BASED_THRESHOLD_SECONDS}s)"
                ),
                evidence=evidence,
                cwe_id=cwe_id,
            )

        # --- Check 3: generic error-pattern leak ---
        error_match = _matches_error_pattern(response_body)
        if error_match:
            return self._make_finding(
                endpoint=endpoint,
                severity=Severity.HIGH,
                category=category,
                param_name=param_name,
                payload_repr=payload_repr,
                detail=f"Error pattern detected in response: '{error_match.group()}'",
                evidence=evidence,
                cwe_id=cwe_id,
            )

        # --- Check 4: status-code anomaly ---
        if response.status_code != baseline_status:
            return self._make_finding(
                endpoint=endpoint,
                severity=Severity.HIGH,
                category=category,
                param_name=param_name,
                payload_repr=payload_repr,
                detail=(
                    f"Status code changed from {baseline_status} to "
                    f"{response.status_code} after injection"
                ),
                evidence=evidence,
                cwe_id=cwe_id,
            )

        return None

    # ------------------------------------------------------------------
    # Finding factory
    # ------------------------------------------------------------------

    @staticmethod
    def _make_finding(
        *,
        endpoint: Endpoint,
        severity: Severity,
        category: str,
        param_name: str,
        payload_repr: str,
        detail: str,
        evidence: str,
        cwe_id: str,
    ) -> Finding:
        return Finding(
            plugin="injection",
            severity=severity,
            title=f"{category} detected in parameter '{param_name}'",
            endpoint=endpoint.path,
            method=endpoint.method,
            description=(
                f"{category} indicator found when injecting payload "
                f"{payload_repr!r} into parameter '{param_name}'. {detail}."
            ),
            evidence=evidence,
            remediation=(
                "Use parameterised queries or prepared statements instead of "
                "string concatenation. Validate and sanitise all user input. "
                "Apply the principle of least privilege to database and OS accounts."
            ),
            cwe_id=cwe_id,
            owasp_category="A03:2021 - Injection",
        )
