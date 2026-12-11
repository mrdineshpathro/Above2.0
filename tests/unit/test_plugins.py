from __future__ import annotations

from pathlib import Path

from above.core.config import AboveConfig
from above.plugins.manager import PluginManager


def test_plugin_discovery(tmp_path: Path):
    plugin = tmp_path / "myplugin.py"
    plugin.write_text(
        '''PLUGIN_META = {"name": "myplugin", "version": "1.0.0", "description": "test", "type": "generic"}\nplugin = object()\n''',
        encoding="utf-8",
    )
    cfg = AboveConfig()
    cfg.plugins.plugin_dir = str(tmp_path)
    cfg.plugins.enabled = False
    mgr = PluginManager(cfg)
    plugins = mgr.discover()
    assert len(plugins) == 1
    assert plugins[0]["name"] == "myplugin"


def test_plugin_load_requires_allowlist(tmp_path: Path):
    plugin = tmp_path / "myplugin.py"
    plugin.write_text(
        '''PLUGIN_META = {"name": "myplugin", "version": "1.0.0", "description": "test", "type": "generic"}\nclass P:\n    def setup(self, config=None):\n        pass\nplugin = P()\n''',
        encoding="utf-8",
    )
    cfg = AboveConfig()
    cfg.plugins.plugin_dir = str(tmp_path)
    cfg.plugins.enabled = True
    cfg.plugins.allowlist = ["myplugin"]
    mgr = PluginManager(cfg)
    loaded = mgr.load_enabled_plugins()
    assert len(loaded) == 1
