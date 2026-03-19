"""Tests for security plugins using mocked HTTP responses."""

from __future__ import annotations

import pytest
import requests_mock

from src.core.http_client import HttpClient
from src.core.models import (
    AuthContext,
    Endpoint,
    InjectionConfig,
    OutputConfig,
    RateLimitConfig,
    ScanConfig,
    ScanContext,
    Severity,
)


@pytest.fixture
def _base_context():
    """Factory for building a ScanContext wired to a requests_mock adapter."""

    def _factory(
        mock: requests_mock.Mocker,
        *,
        auth: bool = True,
        secondary: bool = False,
        rate_burst: int = 5,
        max_payloads: int = 3,
    ) -> ScanContext:
        http = HttpClient(base_url="https://example.com", timeout=5, retries=1)

        auth_primary = AuthContext(
            method="bearer", token="primary-token", inject_as="header",
            header_name="Authorization", header_value="Bearer primary-token",
        ) if auth else None

        auth_secondary_ctx = AuthContext(
            method="bearer", token="secondary-token", inject_as="header",
            header_name="Authorization", header_value="Bearer secondary-token",
        ) if secondary else None

        config = ScanConfig(
            target_base_url="https://example.com",
            endpoints=[],
            plugins=["all"],
            rate_limit=RateLimitConfig(requests_per_burst=rate_burst),
            injection=InjectionConfig(max_payloads_per_param=max_payloads),
            output=OutputConfig(terminal=False),
        )

        return ScanContext(
            http=http, config=config,
            auth_primary=auth_primary,
            auth_secondary=auth_secondary_ctx,
        )

    return _factory


class TestHeadersPlugin:
    def test_missing_security_headers(self, _base_context):
        from src.plugins.headers_tests import HeadersPlugin

        with requests_mock.Mocker() as m:
            m.register_uri(requests_mock.ANY, requests_mock.ANY, text="ok", headers={})
            ctx = _base_context(m)
            plugin = HeadersPlugin()
            endpoints = [Endpoint(path="/api/test", method="GET")]
            findings = plugin.run(endpoints, ctx)
            assert len(findings) > 0
            assert all(f.plugin == "headers" for f in findings)

    def test_all_headers_present(self, _base_context):
        from src.plugins.headers_tests import HeadersPlugin

        good_headers = {
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=(), microphone=()",
            "Content-Security-Policy": "default-src 'self'",
        }

        with requests_mock.Mocker() as m:
            m.register_uri(requests_mock.ANY, requests_mock.ANY, text="ok", headers=good_headers)
            ctx = _base_context(m)
            plugin = HeadersPlugin()
            endpoints = [Endpoint(path="/api/test", method="GET")]
            findings = plugin.run(endpoints, ctx)
            missing = [f for f in findings if "Missing" in f.title]
            assert len(missing) == 0

    def test_wildcard_cors(self, _base_context):
        from src.plugins.headers_tests import HeadersPlugin

        with requests_mock.Mocker() as m:
            m.register_uri(
                requests_mock.ANY, requests_mock.ANY, text="ok",
                headers={"Access-Control-Allow-Origin": "*"},
            )
            ctx = _base_context(m)
            plugin = HeadersPlugin()
            endpoints = [Endpoint(path="/api/test", method="GET")]
            findings = plugin.run(endpoints, ctx)
            cors_findings = [f for f in findings if "CORS" in f.title.upper()]
            assert len(cors_findings) >= 1
            assert cors_findings[0].severity == Severity.HIGH


class TestAuthPlugin:
    def test_missing_auth_detected(self, _base_context):
        from src.plugins.auth_tests import AuthTestsPlugin

        with requests_mock.Mocker() as m:
            m.register_uri(
                requests_mock.ANY, "https://example.com/api/protected",
                json={"data": "secret"}, status_code=200,
            )
            ctx = _base_context(m)
            plugin = AuthTestsPlugin()
            endpoints = [Endpoint(path="/api/protected", method="GET", auth_required=True)]
            findings = plugin.run(endpoints, ctx)
            critical = [f for f in findings if f.severity == Severity.CRITICAL]
            assert len(critical) >= 1
            assert critical[0].plugin == "auth"

    def test_auth_properly_required(self, _base_context):
        from src.plugins.auth_tests import AuthTestsPlugin

        with requests_mock.Mocker() as m:
            m.register_uri(
                requests_mock.ANY, "https://example.com/api/protected",
                status_code=401,
            )
            ctx = _base_context(m)
            plugin = AuthTestsPlugin()
            endpoints = [Endpoint(path="/api/protected", method="GET", auth_required=True)]
            findings = plugin.run(endpoints, ctx)
            critical = [f for f in findings if f.severity == Severity.CRITICAL]
            assert len(critical) == 0

    def test_skips_non_auth_endpoints(self):
        from src.plugins.auth_tests import AuthTestsPlugin

        plugin = AuthTestsPlugin()
        ep = Endpoint(path="/api/public", method="GET", auth_required=False)
        assert plugin.is_relevant(ep) is False


class TestRateLimitPlugin:
    def test_no_rate_limiting_detected(self, _base_context):
        from src.plugins.rate_limit_tests import RateLimitPlugin

        with requests_mock.Mocker() as m:
            m.register_uri(requests_mock.ANY, requests_mock.ANY, text="ok", status_code=200)
            ctx = _base_context(m, rate_burst=5)
            plugin = RateLimitPlugin()
            endpoints = [Endpoint(path="/api/test", method="GET")]
            findings = plugin.run(endpoints, ctx)
            assert len(findings) >= 1
            assert any("rate limit" in f.title.lower() or "Rate Limit" in f.title for f in findings)

    def test_rate_limiting_present(self, _base_context):
        from src.plugins.rate_limit_tests import RateLimitPlugin

        responses = (
            [{"text": "ok", "status_code": 200}] * 3
            + [{"text": "too many", "status_code": 429}] * 5
        )
        with requests_mock.Mocker() as m:
            m.register_uri(requests_mock.ANY, requests_mock.ANY, responses)
            ctx = _base_context(m, rate_burst=5)
            plugin = RateLimitPlugin()
            endpoints = [Endpoint(path="/api/test", method="GET")]
            findings = plugin.run(endpoints, ctx)
            no_limit = [f for f in findings if "No Rate Limiting" in f.title or "no rate limit" in f.title.lower()]
            assert len(no_limit) == 0


class TestInjectionPlugin:
    def test_sql_error_detected(self, _base_context):
        from src.plugins.injection_tests import InjectionPlugin

        call_count = 0

        def response_callback(request, context):
            nonlocal call_count
            call_count += 1
            # First call is the baseline — return 200/ok
            if call_count == 1:
                context.status_code = 200
                return "ok"
            # Subsequent calls (injection) trigger SQL error
            context.status_code = 500
            return "SQL syntax error near ''' at line 1"

        with requests_mock.Mocker() as m:
            m.register_uri(
                requests_mock.ANY, "https://example.com/api/search",
                text=response_callback,
            )
            ctx = _base_context(m, max_payloads=3)
            plugin = InjectionPlugin()
            endpoints = [Endpoint(path="/api/search", method="GET", query_params={"q": "test"})]
            findings = plugin.run(endpoints, ctx)
            assert len(findings) >= 1
            assert any("injection" in f.title.lower() or "Injection" in f.title for f in findings)

    def test_no_injection_on_clean_response(self, _base_context):
        from src.plugins.injection_tests import InjectionPlugin

        with requests_mock.Mocker() as m:
            m.register_uri(requests_mock.ANY, requests_mock.ANY, text="ok", status_code=200)
            ctx = _base_context(m, max_payloads=3)
            plugin = InjectionPlugin()
            endpoints = [Endpoint(path="/api/test", method="GET", query_params={"q": "test"})]
            findings = plugin.run(endpoints, ctx)
            assert len(findings) == 0


class TestIdorPlugin:
    def test_idor_no_secondary_auth(self, _base_context):
        from src.plugins.idor_tests import IdorPlugin

        with requests_mock.Mocker() as m:
            ctx = _base_context(m, auth=True, secondary=False)
            plugin = IdorPlugin()
            endpoints = [Endpoint(path="/api/user", method="GET", auth_required=True)]
            findings = plugin.run(endpoints, ctx)
            assert len(findings) == 1
            assert findings[0].severity == Severity.INFO

    def test_skips_public_endpoints(self):
        from src.plugins.idor_tests import IdorPlugin

        plugin = IdorPlugin()
        ep = Endpoint(path="/api/public", method="GET", auth_required=False)
        assert plugin.is_relevant(ep) is False


class TestBusinessLogicPlugin:
    def test_negative_value_accepted(self, _base_context):
        from src.plugins.business_logic_tests import BusinessLogicTestsPlugin

        with requests_mock.Mocker() as m:
            m.register_uri(
                requests_mock.ANY, requests_mock.ANY,
                json={"status": "ok"}, status_code=200,
            )
            ctx = _base_context(m)
            plugin = BusinessLogicTestsPlugin()
            endpoints = [Endpoint(
                path="/api/withdraw", method="POST", auth_required=True,
                body={"amount": 100}, tags=["financial"],
            )]
            findings = plugin.run(endpoints, ctx)
            negative = [f for f in findings if "negative" in f.title.lower() or "Negative" in f.title]
            assert len(negative) >= 1

    def test_skips_get_endpoints(self):
        from src.plugins.business_logic_tests import BusinessLogicTestsPlugin

        plugin = BusinessLogicTestsPlugin()
        ep = Endpoint(path="/api/data", method="GET")
        assert plugin.is_relevant(ep) is False


class TestInfoDisclosurePlugin:
    def test_stack_trace_detected(self, _base_context):
        from src.plugins.info_disclosure_tests import InfoDisclosurePlugin

        error_body = "Traceback (most recent call last):\n  File '/app/server.py', line 42"

        with requests_mock.Mocker() as m:
            m.register_uri(
                requests_mock.ANY, requests_mock.ANY,
                text=error_body, status_code=500,
            )
            ctx = _base_context(m)
            plugin = InfoDisclosurePlugin()
            endpoints = [Endpoint(path="/api/test", method="POST", body={"key": "value"})]
            findings = plugin.run(endpoints, ctx)
            assert len(findings) >= 1
            high_findings = [f for f in findings if f.severity in (Severity.HIGH, Severity.CRITICAL)]
            assert len(high_findings) >= 1

    def test_clean_error_no_disclosure(self, _base_context):
        from src.plugins.info_disclosure_tests import InfoDisclosurePlugin

        with requests_mock.Mocker() as m:
            m.register_uri(
                requests_mock.ANY, requests_mock.ANY,
                json={"error": "Bad request"}, status_code=400,
            )
            ctx = _base_context(m)
            plugin = InfoDisclosurePlugin()
            endpoints = [Endpoint(path="/api/test", method="GET")]
            findings = plugin.run(endpoints, ctx)
            stack_findings = [f for f in findings if "stack" in f.title.lower() or "trace" in f.title.lower()]
            assert len(stack_findings) == 0
