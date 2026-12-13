"""Plugin manifest gating, API version and allowlist."""

import hashlib
from pathlib import Path

from vuln_scanner.config.models import PluginsConfig
from vuln_scanner.plugins import load_plugins

PLUGIN = """
from vuln_scanner.tools.abstract import AbstractTool
from vuln_scanner.tools.models import Finding, ScanInput

PLUGIN_API_VERSION = 1

class SafePlugin(AbstractTool):
    name: str = "safe_plugin"
    category: str = "test"

    def build_command(self, target: str, scan_input: ScanInput) -> list[str]:
        return ["true"]

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        return []
"""


def _write_plugin(tmp_path: Path, stem="safe_plugin", *, manifest=True, version=1, content=PLUGIN):
    path = tmp_path / f"{stem}.py"
    path.write_text(content)
    if manifest:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        (tmp_path / f"{stem}.manifest.json").write_text(f'{{"api_version": {version}, "sha256": "{digest}"}}')
    return path


def test_manifest_required_loads_valid_plugin(tmp_path):
    _write_plugin(
        tmp_path, content=PLUGIN.replace("SafePlugin", "ManifestPlugin").replace("safe_plugin", "manifest_plugin")
    )
    registry = {}
    registered = load_plugins(PluginsConfig(manifest_required=True, dirs=[tmp_path]), registry)
    assert registered == 1
    assert "ManifestPlugin" in registry


def test_manifest_required_skips_missing_manifest(tmp_path):
    _write_plugin(tmp_path, manifest=False, content=PLUGIN.replace("SafePlugin", "NoManifestPlugin"))
    registry = {}
    registered = load_plugins(PluginsConfig(manifest_required=True, dirs=[tmp_path]), registry)
    assert registered == 0


def test_manifest_hash_mismatch_is_skipped(tmp_path):
    path = _write_plugin(tmp_path, content=PLUGIN.replace("SafePlugin", "BadHashPlugin"))
    path.write_text(path.read_text() + "\n# tampered\n")
    registry = {}
    assert load_plugins(PluginsConfig(manifest_required=True, dirs=[tmp_path]), registry) == 0


def test_api_version_mismatch_is_skipped(tmp_path):
    _write_plugin(
        tmp_path,
        version=99,
        content=PLUGIN.replace("SafePlugin", "ApiMismatchPlugin"),
    )
    registry = {}
    assert load_plugins(PluginsConfig(manifest_required=True, dirs=[tmp_path]), registry) == 0


def test_allowlist_blocks_other_plugins(tmp_path):
    _write_plugin(tmp_path, stem="allowed", content=PLUGIN.replace("SafePlugin", "AllowedPlugin"))
    _write_plugin(tmp_path, stem="blocked", content=PLUGIN.replace("SafePlugin", "BlockedPlugin"))
    registry = {}
    load_plugins(PluginsConfig(dirs=[tmp_path], allow=["allowed"]), registry)
    assert "AllowedPlugin" in registry
    assert "BlockedPlugin" not in registry
