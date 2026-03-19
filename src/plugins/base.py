"""Abstract base class for all security test plugins."""

from __future__ import annotations

from abc import ABC, abstractmethod

from src.core.models import Endpoint, Finding, ScanContext


class BasePlugin(ABC):
    """Base class that all security test plugins must inherit from.

    Each plugin must set:
        name: str matching the config key (e.g., "auth", "headers")
        description: str with a human-readable summary

    And implement:
        run(): execute security tests and return findings
    """

    name: str = ""
    description: str = ""

    @abstractmethod
    def run(self, endpoints: list[Endpoint], ctx: ScanContext) -> list[Finding]:
        """Execute tests against the provided endpoints.

        Args:
            endpoints: filtered list of endpoints relevant to this plugin
            ctx: scan context with HTTP client, auth, config, and logger

        Returns:
            List of Finding objects for any issues discovered
        """

    def is_relevant(self, endpoint: Endpoint) -> bool:
        """Determine if this plugin should test the given endpoint.

        Override to filter which endpoints this plugin tests.
        Default: test all endpoints.
        """
        return True
