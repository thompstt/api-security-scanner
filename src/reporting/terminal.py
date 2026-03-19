"""Rich-formatted terminal reporter for scan progress and results."""

from __future__ import annotations

from typing import TYPE_CHECKING

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from src.core.models import Finding, ScanResult, Severity

if TYPE_CHECKING:
    from src.core.models import Endpoint, ScanConfig

SEVERITY_STYLES: dict[Severity, str] = {
    Severity.CRITICAL: "red bold",
    Severity.HIGH: "dark_orange bold",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "blue",
    Severity.INFO: "dim",
}


class TerminalReporter:
    """Displays scan progress and results in the terminal using Rich."""

    def __init__(self, quiet: bool = False) -> None:
        self.quiet = quiet
        self.console = Console(quiet=quiet)

    # -- Banner & status -------------------------------------------------- #

    def print_banner(self, config: ScanConfig) -> None:
        lines = [
            f"[bold]Target:[/bold]     {config.target_base_url}",
            f"[bold]Endpoints:[/bold]  {len(config.endpoints)}",
            f"[bold]Plugins:[/bold]    {len(config.plugins)}",
        ]
        panel = Panel(
            "\n".join(lines),
            title="[bold blue]API Security Scanner v1.0.0[/bold blue]",
            border_style="blue",
            expand=False,
        )
        self.console.print(panel)

    def print_auth_status(self, label: str, success: bool) -> None:
        icon = "[green]\u2713[/green]" if success else "[red]\u2717[/red]"
        self.console.print(f"  {icon} {label.capitalize()} auth resolved")

    def print_connectivity(self, url: str, success: bool) -> None:
        icon = "[green]\u2713[/green]" if success else "[red]\u2717[/red]"
        self.console.print(f"  {icon} Connectivity to {url}")

    # -- Plugin lifecycle ------------------------------------------------- #

    def print_plugin_list(self, plugins: list) -> None:
        self.console.print()
        self.console.print("[bold]Loaded plugins:[/bold]")
        for plugin in plugins:
            self.console.print(f"  \u2022 {plugin.name}")
        self.console.print()

    def print_plugin_start(
        self, idx: int, total: int, plugin, endpoint_count: int
    ) -> None:
        self.console.print(
            f"[bold][{idx}/{total}][/bold] Running {plugin.name} tests "
            f"on {endpoint_count} endpoints\u2026"
        )

    def print_plugin_skip(self, idx: int, total: int, plugin) -> None:
        self.console.print(
            f"[dim][{idx}/{total}] Skipping {plugin.name} \u2014 "
            f"no relevant endpoints[/dim]"
        )

    def print_plugin_findings(self, plugin, findings: list[Finding]) -> None:
        if not findings:
            self.console.print("        [dim]No findings.[/dim]")
            return
        for finding in findings:
            style = SEVERITY_STYLES.get(finding.severity, "")
            badge = Text(f"[{finding.severity.value}]", style=style)
            self.console.print(
                "        ", badge, f" {finding.title} on {finding.endpoint}"
            )

    def print_plugin_error(self, plugin, error: str) -> None:
        self.console.print(
            f"        [red bold]ERROR[/red bold] {plugin.name} crashed: {error}"
        )

    def print_dry_run_endpoint(self, plugin, endpoint: Endpoint) -> None:
        self.console.print(
            f"        [dim][DRY RUN][/dim] {plugin.name} would test "
            f"{endpoint.method} {endpoint.path}"
        )

    # -- Summary ---------------------------------------------------------- #

    def print_summary(self, result: ScanResult) -> None:
        self.console.print()

        counts = result.count_by_severity()

        table = Table(title="Scan Summary", expand=False, show_lines=False)
        table.add_column("Metric", style="bold")
        table.add_column("Value", justify="right")

        table.add_row("Target", result.target)
        table.add_row("Duration", f"{result.duration_seconds:.2f}s")
        table.add_row("Endpoints tested", str(result.endpoints_tested))
        table.add_row("Plugins run", str(len(result.plugins_run)))
        table.add_row("", "")

        for severity in Severity:
            style = SEVERITY_STYLES.get(severity, "")
            count = counts.get(severity.value, 0)
            table.add_row(severity.value, Text(str(count), style=style))

        table.add_row("", "")
        table.add_row("[bold]Total findings[/bold]", str(len(result.findings)))

        self.console.print(table)

        # Overall risk assessment
        if result.findings:
            worst = min(
                result.findings,
                key=lambda f: list(Severity).index(f.severity),
            )
            style = SEVERITY_STYLES.get(worst.severity, "")
            risk = Text(worst.severity.value, style=style)
            self.console.print("\n  Risk assessment: ", risk, "\n")
        else:
            self.console.print("\n  Risk assessment: [green bold]PASS[/green bold]\n")

    # -- Misc ------------------------------------------------------------- #

    def print_report_saved(self, format_name: str, path: str) -> None:
        self.console.print(f"  [green]\u2713[/green] {format_name} report saved to {path}")

    def print_error(self, msg: str) -> None:
        self.console.print(f"[red bold]Error:[/red bold] {msg}")

    def print_warning(self, msg: str) -> None:
        self.console.print(f"[yellow]Warning:[/yellow] {msg}")
