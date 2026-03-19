"""Core data models for the API Security Scanner."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from src.core.http_client import HttpClient


class Severity(str, Enum):
    """Finding severity levels, ordered from most to least severe."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @classmethod
    def at_or_above(cls, threshold: Severity) -> list[Severity]:
        """Return all severity levels at or above the given threshold."""
        order = [cls.CRITICAL, cls.HIGH, cls.MEDIUM, cls.LOW, cls.INFO]
        idx = order.index(threshold)
        return order[: idx + 1]


@dataclass
class Endpoint:
    """A single API endpoint to test."""

    path: str
    method: str  # GET, POST, PUT, DELETE, PATCH
    auth_required: bool = False
    body: dict | None = None
    query_params: dict | None = None
    tags: list[str] = field(default_factory=list)
    idor_params: list[str] | None = None


@dataclass
class Finding:
    """A single security finding produced by a plugin."""

    plugin: str
    severity: Severity
    title: str
    endpoint: str
    method: str
    description: str
    evidence: str
    remediation: str
    cwe_id: str | None = None
    owasp_category: str | None = None


@dataclass
class ScanResult:
    """Aggregated results from a complete scan."""

    target: str
    timestamp: str
    duration_seconds: float
    plugins_run: list[str]
    endpoints_tested: int
    findings: list[Finding] = field(default_factory=list)

    def count_by_severity(self) -> dict[str, int]:
        """Return finding counts keyed by severity level."""
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts


@dataclass
class AuthContext:
    """Resolved authentication credentials ready for injection."""

    method: str  # "bearer", "cookie", "api_key"
    token: str
    inject_as: str  # "header" or "cookie"
    header_name: str  # e.g. "Authorization"
    header_value: str  # e.g. "Bearer eyJ..."

    def get_headers(self) -> dict[str, str]:
        """Return headers dict for request injection."""
        if self.inject_as == "cookie":
            return {"Cookie": self.header_value}
        return {self.header_name: self.header_value}


@dataclass
class ScanContext:
    """Runtime context passed to every plugin during a scan."""

    http: HttpClient
    config: ScanConfig
    auth_primary: AuthContext | None = None
    auth_secondary: AuthContext | None = None
    logger: logging.Logger = field(default_factory=lambda: logging.getLogger("scanner"))


@dataclass
class RateLimitConfig:
    """Configuration for rate limit testing."""

    requests_per_burst: int = 50
    threshold_status_code: int = 429


@dataclass
class InjectionConfig:
    """Configuration for injection testing."""

    max_payloads_per_param: int = 20


@dataclass
class OutputConfig:
    """Configuration for scan output."""

    terminal: bool = True
    markdown: str | None = None
    json: str | None = None


@dataclass
class AuthConfig:
    """Raw auth configuration from YAML (before resolution to AuthContext)."""

    method: str  # "bearer", "cookie", "api_key", "login"
    token: str | None = None
    login_url: str | None = None
    login_method: str | None = None
    login_body: dict | None = None
    extract_token_from: str | None = None  # "cookie", "header", "body"
    extract_token_name: str | None = None


@dataclass
class ScanConfig:
    """Complete scan configuration parsed from YAML."""

    target_base_url: str
    endpoints: list[Endpoint]
    plugins: list[str]
    auth_primary: AuthConfig | None = None
    auth_secondary: AuthConfig | None = None
    rate_limit: RateLimitConfig = field(default_factory=RateLimitConfig)
    injection: InjectionConfig = field(default_factory=InjectionConfig)
    output: OutputConfig = field(default_factory=OutputConfig)
    request_timeout: int = 10
    retries: int = 3
    openapi_path: str | None = None
    openapi_url: str | None = None
