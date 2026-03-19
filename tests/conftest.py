"""Shared test fixtures for API Security Scanner tests."""

from __future__ import annotations

import pytest

from src.core.models import (
    AuthConfig,
    AuthContext,
    Endpoint,
    InjectionConfig,
    OutputConfig,
    RateLimitConfig,
    ScanConfig,
    ScanContext,
)
from src.core.http_client import HttpClient


@pytest.fixture
def sample_endpoints():
    return [
        Endpoint(
            path="/api/vault/open",
            method="POST",
            auth_required=True,
            body={"tier": "bronze"},
            tags=["financial", "game-logic"],
        ),
        Endpoint(
            path="/api/health",
            method="GET",
            auth_required=False,
        ),
        Endpoint(
            path="/api/postback/adgem",
            method="GET",
            auth_required=False,
            query_params={"player_id": "test123", "amount": "100", "transaction_id": "txn_001"},
            tags=["webhook", "financial"],
            idor_params=["player_id"],
        ),
        Endpoint(
            path="/api/user/balance",
            method="GET",
            auth_required=True,
            tags=["financial", "user-data"],
        ),
        Endpoint(
            path="/api/withdraw",
            method="POST",
            auth_required=True,
            body={"method": "paypal", "amount_points": 1000, "paypal_email": "test@example.com"},
            tags=["financial"],
        ),
    ]


@pytest.fixture
def auth_primary():
    return AuthContext(
        method="bearer",
        token="test-token-primary",
        inject_as="header",
        header_name="Authorization",
        header_value="Bearer test-token-primary",
    )


@pytest.fixture
def auth_secondary():
    return AuthContext(
        method="bearer",
        token="test-token-secondary",
        inject_as="header",
        header_name="Authorization",
        header_value="Bearer test-token-secondary",
    )


@pytest.fixture
def scan_config(sample_endpoints):
    return ScanConfig(
        target_base_url="https://example.com",
        endpoints=sample_endpoints,
        plugins=["all"],
        rate_limit=RateLimitConfig(requests_per_burst=5, threshold_status_code=429),
        injection=InjectionConfig(max_payloads_per_param=3),
        output=OutputConfig(terminal=True),
    )


@pytest.fixture
def http_client():
    return HttpClient(
        base_url="https://example.com",
        timeout=5,
        retries=1,
    )


@pytest.fixture
def scan_context(http_client, scan_config, auth_primary, auth_secondary):
    return ScanContext(
        http=http_client,
        config=scan_config,
        auth_primary=auth_primary,
        auth_secondary=auth_secondary,
    )
