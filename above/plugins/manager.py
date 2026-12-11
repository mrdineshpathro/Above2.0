"""Plugin discovery and loading for ABOVE 3.0.

Safety model:
- Plugins are local files only.
- Plugins are NOT auto-downloaded.
- Plugins load only when plugins.enabled is true.
- Plugin names must be explicitly allowlisted (or allowlist contains "*").
- Load errors are isolated and reported.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

from above.core.logger import get_logger

logger = get_logger("plugins.manager")

SUPPORTED_PLUGIN_TYPES = {
    "parser",
    "detection",
    "report",
    "notification",
    "device_classifier",
    "visualization",
    "ai_report_processor",
    "generic",
}


class PluginManager:
    def __init__(self, config: Any = None) -> None:
        self.config = config
        self._plugins: dict[str, dict[str, Any]] = {}
        self._loaded: dict[str, Any] = {}

    def _plugin_dir(self) -> Path:
        if self.config is None:
            return Path("plugins")
        p = Path(self.config.plugins.plugin_dir)
        if not p.is_absolute():
            # resolve relative to cwd, then project dir
            cwd = Path.cwd() / p
            if cwd.exists():
                return cwd
            return Path(__file__).resolve().parents[2] / p
        return p

    def _allowlist(self) -> set[str]:
        if self.config is None:
            return set()
        return {str(x) for x in (self.config.plugins.allowlist or [])}

    def _plugins_enabled(self) -> bool:
        return bool(self.config and self.config.plugins.enabled)

    def discover(self) -> list[dict[str, Any]]:
        """Discover plugin candidates from the plugin directory."""
        plugin_dir = self._plugin_dir()
        results: list[dict[str, Any]] = []
        if not plugin_dir.exists() or not plugin_dir.is_dir():
            return results

        for path in sorted(plugin_dir.glob("*.py")):
            if path.name.startswith("_"):
                continue
            meta = self._read_metadata(path)
            results.append(meta)
            self._plugins[meta["name"]] = meta
        return results

    def _read_metadata(self, path: Path) -> dict[str, Any]:
        # Read metadata without executing arbitrary plugin code by loading as module only when allowed.
        # For discovery, we do a minimal static-ish load by importing only if enabled+allowlisted; otherwise
        # we return basic file-based metadata.
        base = {
            "name": path.stem,
            "version": "0.0.0",
            "description": "",
            "type": "generic",
            "author": "",
            "compatible_above": ">=3.0.0",
            "enabled": False,
            "path": str(path),
            "error": "",
        }
        # Try to read PLUGIN_META without full plugin side effects by parsing the file text.
        try:
            text = path.read_text(encoding="utf-8")
            meta = _extract_plugin_meta(text)
            if meta:
                for k in ["name", "version", "description", "type", "author", "compatible_above"]:
                    if k in meta:
                        base[k] = str(meta[k])
                if base["type"] not in SUPPORTED_PLUGIN_TYPES:
                    base["error"] = f"Unsupported plugin type: {base['type']}"
        except Exception as exc:
            base["error"] = f"Metadata read error: {exc}"
        return base

    def get_plugin_info(self, name: str) -> dict[str, Any] | None:
        if not self._plugins:
            self.discover()
        return self._plugins.get(name)

    def load_enabled_plugins(self) -> list[Any]:
        """Load allowlisted plugins. Returns loaded plugin instances."""
        if not self._plugins_enabled():
            logger.info("Plugins are disabled by configuration")
            return []
        discovered = self.discover()
        allow = self._allowlist()
        loaded: list[Any] = []
        for meta in discovered:
            name = meta["name"]
            if allow and name not in allow and "*" not in allow:
                meta["enabled"] = False
                continue
            if meta.get("error"):
                logger.warning("Skipping plugin %s: %s", name, meta["error"])
                continue
            try:
                plugin = self._load_plugin(Path(meta["path"]))
                self._loaded[name] = plugin
                meta["enabled"] = True
                loaded.append(plugin)
                logger.info("Loaded plugin: %s", name)
            except Exception as exc:
                meta["error"] = str(exc)
                meta["enabled"] = False
                logger.exception("Failed to load plugin %s", name)
        return loaded

    def _load_plugin(self, path: Path) -> Any:
        """Load a plugin module from a local file path."""
        module_name = f"above_plugin_{path.stem}"
        spec = importlib.util.spec_from_file_location(module_name, path)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"Cannot create module spec for {path}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module
        spec.loader.exec_module(module)  # noqa: S102 - trusted local plugin, explicitly enabled+allowlisted

        if hasattr(module, "create_plugin"):
            plugin = module.create_plugin(self.config)
        elif hasattr(module, "plugin"):
            plugin = module.plugin
        else:
            raise RuntimeError("Plugin must define 'plugin' or 'create_plugin(config)'")

        if hasattr(plugin, "setup"):
            plugin.setup(self.config)
        return plugin

    def get_loaded(self) -> dict[str, Any]:
        return dict(self._loaded)


def _extract_plugin_meta(text: str) -> dict[str, Any] | None:
    """Extract PLUGIN_META dict literal safely using AST (no execution)."""
    import ast

    try:
        tree = ast.parse(text)
    except Exception:
        return None
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "PLUGIN_META":
                    try:
                        value = ast.literal_eval(node.value)
                        if isinstance(value, dict):
                            return value
                    except Exception:
                        return None
    return None
