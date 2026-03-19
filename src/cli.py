"""CLI entry point using Click."""

from __future__ import annotations

import click

from src.plugins import discover_plugins


@click.group()
@click.version_option(version="1.0.0", prog_name="api-scanner")
def cli():
    """API Security Scanner — scan REST APIs for security vulnerabilities."""


@cli.command()
@click.option("--config", required=True, type=click.Path(exists=True), help="Path to YAML config file")
@click.option("--plugins", default=None, help="Comma-separated list of plugins to run (overrides config)")
@click.option("--fail-on", default=None, type=click.Choice(["critical", "high", "medium", "low", "info"], case_sensitive=False), help="Exit with code 1 if findings at or above this severity")
@click.option("--dry-run", is_flag=True, help="Show what would be tested without sending requests")
@click.option("--verbose", is_flag=True, help="Show full request/response details")
@click.option("--quiet", is_flag=True, help="Suppress terminal output (still writes report files)")
@click.option("--output-json", default=None, type=click.Path(), help="Path for JSON report (overrides config)")
@click.option("--output-md", default=None, type=click.Path(), help="Path for Markdown report (overrides config)")
def scan(config, plugins, fail_on, dry_run, verbose, quiet, output_json, output_md):
    """Run a security scan against configured API endpoints."""
    from src.core.engine import ScanEngine

    plugin_list = plugins.split(",") if plugins else None

    engine = ScanEngine(
        config_path=config,
        plugin_override=plugin_list,
        fail_on=fail_on,
        dry_run=dry_run,
        verbose=verbose,
        quiet=quiet,
        output_json=output_json,
        output_md=output_md,
    )

    exit_code = engine.run()
    raise SystemExit(exit_code)


@cli.command()
@click.option("--output", default="scan-config.yaml", type=click.Path(), help="Output path for generated config")
@click.option("--from-openapi", default=None, type=click.Path(exists=True), help="Generate config from OpenAPI spec")
def init(output, from_openapi):
    """Generate a starter config file."""
    from src.config.loader import generate_starter_config

    generate_starter_config(output, from_openapi=from_openapi)
    click.echo(f"Config generated: {output}")


@cli.command(name="plugins")
def list_plugins():
    """List all available security test plugins."""
    from rich.console import Console
    from rich.table import Table

    plugins = discover_plugins(["all"])
    console = Console()

    table = Table(title="Available Plugins", show_lines=True)
    table.add_column("Name", style="cyan", no_wrap=True)
    table.add_column("Description", style="white")

    for plugin in sorted(plugins, key=lambda p: p.name):
        table.add_row(plugin.name, plugin.description)

    console.print(table)


if __name__ == "__main__":
    cli()
