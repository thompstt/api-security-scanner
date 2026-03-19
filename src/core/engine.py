"""Scan engine: orchestrates config loading, auth, plugin discovery, and reporting."""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone

from rich.console import Console

from src.config.loader import ConfigError, load_config
from src.core.auth import AuthError, resolve_auth
from src.core.http_client import HttpClient
from src.core.models import (
    Endpoint,
    Finding,
    ScanConfig,
    ScanContext,
    ScanResult,
    Severity,
)
from src.plugins import discover_plugins
from src.reporting.terminal import TerminalReporter

logger = logging.getLogger("scanner")
console = Console()


class ScanEngine:
    """Orchestrates the full scan lifecycle."""

    def __init__(
        self,
        config_path: str,
        plugin_override: list[str] | None = None,
        fail_on: str | None = None,
        dry_run: bool = False,
        verbose: bool = False,
        quiet: bool = False,
        output_json: str | None = None,
        output_md: str | None = None,
    ):
        self.config_path = config_path
        self.plugin_override = plugin_override
        self.fail_on = fail_on
        self.dry_run = dry_run
        self.verbose = verbose
        self.quiet = quiet
        self.output_json_override = output_json
        self.output_md_override = output_md
        self.terminal = TerminalReporter(quiet=quiet)

    def run(self) -> int:
        """Execute the full scan. Returns exit code (0 or 1)."""
        # Step 1: Load config
        try:
            config = load_config(self.config_path)
        except ConfigError as e:
            self.terminal.print_error(str(e))
            return 1

        # Apply CLI overrides
        if self.plugin_override:
            config.plugins = self.plugin_override
        if self.output_json_override:
            config.output.json = self.output_json_override
        if self.output_md_override:
            config.output.markdown = self.output_md_override

        self.terminal.print_banner(config)

        # Step 2: Resolve auth
        auth_primary = None
        auth_secondary = None

        if config.auth_primary:
            try:
                auth_primary = resolve_auth(config.auth_primary, config.target_base_url)
                self.terminal.print_auth_status("primary", success=True)
            except AuthError as e:
                self.terminal.print_error(f"Primary auth failed: {e}")
                return 1

        if config.auth_secondary:
            try:
                auth_secondary = resolve_auth(config.auth_secondary, config.target_base_url)
                self.terminal.print_auth_status("secondary", success=True)
            except AuthError as e:
                self.terminal.print_warning(f"Secondary auth failed: {e}")

        # Step 3: Build HTTP client and scan context
        http = HttpClient(
            base_url=config.target_base_url,
            auth=auth_primary,
            timeout=config.request_timeout,
            retries=config.retries,
            verbose=self.verbose,
        )

        # Connectivity check
        if not self.dry_run:
            if not http.check_connectivity():
                self.terminal.print_error(
                    f"Cannot reach target: {config.target_base_url}"
                )
                return 1
            self.terminal.print_connectivity(config.target_base_url, success=True)

        ctx = ScanContext(
            http=http,
            config=config,
            auth_primary=auth_primary,
            auth_secondary=auth_secondary,
        )

        if self.verbose:
            logging.basicConfig(level=logging.DEBUG)

        # Step 4: Discover plugins
        plugins = discover_plugins(config.plugins)
        if not plugins:
            self.terminal.print_warning("No plugins matched the configured list")
            return 0

        self.terminal.print_plugin_list(plugins)

        # Step 5: Run plugins sequentially
        start_time = time.time()
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        all_findings: list[Finding] = []
        all_endpoints_tested: set[tuple[str, str]] = set()

        for idx, plugin in enumerate(plugins, 1):
            # Filter endpoints for this plugin
            relevant = [ep for ep in config.endpoints if plugin.is_relevant(ep)]
            if not relevant:
                self.terminal.print_plugin_skip(idx, len(plugins), plugin)
                continue

            self.terminal.print_plugin_start(idx, len(plugins), plugin, len(relevant))

            if self.dry_run:
                self._print_dry_run(plugin, relevant)
                continue

            try:
                findings = plugin.run(relevant, ctx)
                all_findings.extend(findings)
                for ep in relevant:
                    all_endpoints_tested.add((ep.path, ep.method))
                self.terminal.print_plugin_findings(plugin, findings)
            except Exception as e:
                logger.error("Plugin '%s' failed: %s", plugin.name, e)
                self.terminal.print_plugin_error(plugin, str(e))

        duration = time.time() - start_time

        # Step 6: Build result
        result = ScanResult(
            target=config.target_base_url,
            timestamp=timestamp,
            duration_seconds=round(duration, 2),
            plugins_run=[p.name for p in plugins],
            endpoints_tested=len(all_endpoints_tested),
            findings=all_findings,
        )

        # Step 7: Generate reports
        if not self.dry_run:
            self.terminal.print_summary(result)

            if config.output.markdown:
                from src.reporting.markdown import generate_markdown_report

                generate_markdown_report(result, config.output.markdown)
                self.terminal.print_report_saved("Markdown", config.output.markdown)

            if config.output.json:
                from src.reporting.json_export import generate_json_report

                generate_json_report(result, config.output.json)
                self.terminal.print_report_saved("JSON", config.output.json)

        # Step 8: Determine exit code
        if self.fail_on:
            threshold = Severity(self.fail_on.upper())
            triggering = Severity.at_or_above(threshold)
            if any(f.severity in triggering for f in all_findings):
                return 1

        return 0

    def _print_dry_run(self, plugin, endpoints: list[Endpoint]) -> None:
        """Print what requests would be sent without sending them."""
        for ep in endpoints:
            self.terminal.print_dry_run_endpoint(plugin, ep)
