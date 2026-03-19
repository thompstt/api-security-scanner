"""Security tests for missing or inadequate rate limiting on API endpoints."""

from __future__ import annotations

import time

from src.core.models import Endpoint, Finding, ScanContext, Severity
from src.plugins.base import BasePlugin

_SENSITIVE_TAGS = {"financial", "auth"}

_TIMEOUT_SECONDS = 5

_THROTTLE_MULTIPLIER = 3.0
_SAMPLE_SIZE = 5


class RateLimitPlugin(BasePlugin):
    """Tests for missing or inadequate rate limiting on API endpoints."""

    name = "rate_limit"
    description = "Tests for missing or inadequate rate limiting on API endpoints"

    def run(self, endpoints: list[Endpoint], ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []

        burst_count = ctx.config.rate_limit.requests_per_burst
        threshold_code = ctx.config.rate_limit.threshold_status_code

        for endpoint in endpoints:
            if not self.is_relevant(endpoint):
                continue

            status_codes: list[int] = []
            response_times: list[float] = []

            # Send requests sequentially to test rate limiting behaviour.
            for _ in range(burst_count):
                start = time.monotonic()
                resp = ctx.http.request(
                    endpoint.method,
                    endpoint.path,
                    body=endpoint.body,
                    query_params=endpoint.query_params,
                    timeout=_TIMEOUT_SECONDS,
                )
                elapsed = time.monotonic() - start

                if resp is not None:
                    status_codes.append(resp.status_code)
                    response_times.append(elapsed)
                else:
                    response_times.append(elapsed)

            rate_limited = threshold_code in status_codes
            throttled = _detect_throttling(response_times)

            if rate_limited:
                # Rate limiting is working -- nothing to report.
                continue

            is_sensitive = bool(_SENSITIVE_TAGS & set(endpoint.tags))
            evidence = _build_evidence(burst_count, status_codes)

            if throttled:
                # Server appears to slow responses but never returns 429.
                findings.append(
                    Finding(
                        plugin="rate_limit",
                        severity=Severity.LOW,
                        title="Potential server-side throttling without explicit rate limit response",
                        endpoint=endpoint.path,
                        method=endpoint.method,
                        description=(
                            f"Sent {burst_count} sequential requests to "
                            f"{endpoint.method} {endpoint.path}. No "
                            f"{threshold_code} status code was returned, but "
                            "response times increased significantly, suggesting "
                            "server-side throttling is in place."
                        ),
                        evidence=evidence,
                        remediation=(
                            "Return an explicit 429 Too Many Requests status code "
                            "with a Retry-After header so clients can back off "
                            "predictably. Relying solely on latency-based throttling "
                            "does not inform the client of the limit."
                        ),
                        cwe_id="CWE-770",
                        owasp_category="A04:2021 - Insecure Design",
                    )
                )
            else:
                # No rate limiting detected at all.
                severity = Severity.HIGH if is_sensitive else Severity.MEDIUM
                findings.append(
                    Finding(
                        plugin="rate_limit",
                        severity=severity,
                        title="No rate limiting detected",
                        endpoint=endpoint.path,
                        method=endpoint.method,
                        description=(
                            f"Sent {burst_count} sequential requests to "
                            f"{endpoint.method} {endpoint.path}. No "
                            f"{threshold_code} status code was returned and "
                            "response times remained consistent, indicating "
                            "the endpoint has no rate limiting in place."
                        ),
                        evidence=evidence,
                        remediation=(
                            "Implement rate limiting on this endpoint. Return a "
                            "429 Too Many Requests status with a Retry-After "
                            "header when the limit is exceeded. Consider using a "
                            "sliding window or token-bucket algorithm and set "
                            "limits appropriate for the endpoint's sensitivity."
                        ),
                        cwe_id="CWE-770",
                        owasp_category="A04:2021 - Insecure Design",
                    )
                )

        return findings


def _detect_throttling(response_times: list[float]) -> bool:
    """Return True if the tail response times suggest throttling.

    Compares the average of the last ``_SAMPLE_SIZE`` successful response
    times to the average of the first ``_SAMPLE_SIZE``.  A ratio above
    ``_THROTTLE_MULTIPLIER`` is treated as evidence of throttling.
    """
    if len(response_times) < _SAMPLE_SIZE * 2:
        return False

    first_avg = sum(response_times[:_SAMPLE_SIZE]) / _SAMPLE_SIZE
    last_avg = sum(response_times[-_SAMPLE_SIZE:]) / _SAMPLE_SIZE

    if first_avg <= 0:
        return False

    return last_avg > first_avg * _THROTTLE_MULTIPLIER


def _build_evidence(total_requests: int, status_codes: list[int]) -> str:
    """Format a human-readable evidence string for the finding."""
    code_counts: dict[int, int] = {}
    for code in status_codes:
        code_counts[code] = code_counts.get(code, 0) + 1

    successful = len(status_codes)
    failed = total_requests - successful

    lines = [
        f"Requests sent: {total_requests}",
        f"Responses received: {successful}",
    ]
    if failed:
        lines.append(f"Failed (no response): {failed}")

    lines.append("Response codes:")
    for code in sorted(code_counts):
        lines.append(f"  {code}: {code_counts[code]}")

    return "\n".join(lines)
