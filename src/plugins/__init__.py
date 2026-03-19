"""Plugin auto-discovery: scans this directory for BasePlugin subclasses."""

from __future__ import annotations

import importlib
import inspect
import pkgutil
from pathlib import Path

from src.plugins.base import BasePlugin


def discover_plugins(enabled: list[str] | None = None) -> list[BasePlugin]:
    """Discover and instantiate all plugin classes in this package.

    Args:
        enabled: list of plugin names to load (e.g., ["auth", "headers"]).
                 If ["all"] or None, loads all discovered plugins.

    Returns:
        List of instantiated plugin objects, filtered by enabled list.
    """
    load_all = enabled is None or enabled == ["all"]
    plugins: list[BasePlugin] = []
    package_dir = Path(__file__).parent

    for module_info in pkgutil.iter_modules([str(package_dir)]):
        if module_info.name in ("base",):
            continue

        module = importlib.import_module(f"src.plugins.{module_info.name}")

        for _, obj in inspect.getmembers(module, inspect.isclass):
            if (
                issubclass(obj, BasePlugin)
                and obj is not BasePlugin
                and hasattr(obj, "name")
                and obj.name
            ):
                if load_all or obj.name in enabled:
                    plugins.append(obj())

    return plugins
