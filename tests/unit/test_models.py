"""Tests for core data models."""

from __future__ import annotations

from src.core.models import AuthContext, Finding, ScanResult, Severity


class TestSeverity:
    def test_at_or_above_critical(self):
        result = Severity.at_or_above(Severity.CRITICAL)
        assert result == [Severity.CRITICAL]

    def test_at_or_above_high(self):
        result = Severity.at_or_above(Severity.HIGH)
        assert result == [Severity.CRITICAL, Severity.HIGH]

    def test_at_or_above_info(self):
        result = Severity.at_or_above(Severity.INFO)
        assert len(result) == 5

    def test_severity_values(self):
        assert Severity.CRITICAL.value == "CRITICAL"
        assert Severity.HIGH.value == "HIGH"


class TestAuthContext:
    def test_bearer_headers(self):
        ctx = AuthContext(
            method="bearer",
            token="test",
            inject_as="header",
            header_name="Authorization",
            header_value="Bearer test",
        )
        assert ctx.get_headers() == {"Authorization": "Bearer test"}

    def test_cookie_headers(self):
        ctx = AuthContext(
            method="cookie",
            token="session=abc",
            inject_as="cookie",
            header_name="Cookie",
            header_value="session=abc",
        )
        assert ctx.get_headers() == {"Cookie": "session=abc"}


class TestScanResult:
    def test_count_by_severity(self):
        result = ScanResult(
            target="https://example.com",
            timestamp="2026-01-01T00:00:00Z",
            duration_seconds=10.0,
            plugins_run=["auth"],
            endpoints_tested=3,
            findings=[
                Finding(plugin="auth", severity=Severity.CRITICAL, title="t", endpoint="/a", method="GET", description="d", evidence="e", remediation="r"),
                Finding(plugin="auth", severity=Severity.CRITICAL, title="t", endpoint="/b", method="GET", description="d", evidence="e", remediation="r"),
                Finding(plugin="auth", severity=Severity.HIGH, title="t", endpoint="/c", method="GET", description="d", evidence="e", remediation="r"),
            ],
        )
        counts = result.count_by_severity()
        assert counts["CRITICAL"] == 2
        assert counts["HIGH"] == 1
        assert counts["MEDIUM"] == 0

    def test_empty_findings(self):
        result = ScanResult(
            target="https://example.com",
            timestamp="2026-01-01T00:00:00Z",
            duration_seconds=0,
            plugins_run=[],
            endpoints_tested=0,
        )
        counts = result.count_by_severity()
        assert all(v == 0 for v in counts.values())
