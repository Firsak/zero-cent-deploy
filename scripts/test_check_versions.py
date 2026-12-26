"""Tests of scripts/check-versions.py on small repository trees (no network, no git).

    python3 -m unittest discover -s scripts -p 'test_*.py'
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "check-versions.py"
REPO = SCRIPT.parent.parent

spec = importlib.util.spec_from_file_location("check_versions", SCRIPT)
check_versions = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_versions)


def write_tree(root: Path, cargo="1.2.3-rc.1", lock=None, plugin=None, market=None, shim=None):
    """A minimal repository: two workspace crates, the lock, the plugin manifests and the shim."""
    lock = cargo if lock is None else lock
    shim = cargo if shim is None else shim
    plugin = shim if plugin is None else plugin
    (root / "crates/a").mkdir(parents=True)
    (root / "crates/b").mkdir(parents=True)
    (root / ".claude-plugin").mkdir()
    (root / "bin").mkdir()
    (root / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["crates/a", "crates/b"]\n\n'
        f'[workspace.package]\nversion = "{cargo}"\n'
    )
    (root / "crates/a/Cargo.toml").write_text('[package]\nname = "zcd-a"\nversion.workspace = true\n')
    (root / "crates/b/Cargo.toml").write_text('[package]\nname = "zcd-b"\nversion.workspace = true\n')
    (root / "Cargo.lock").write_text(
        "version = 4\n\n"
        f'[[package]]\nname = "zcd-a"\nversion = "{lock}"\n\n'
        f'[[package]]\nname = "zcd-b"\nversion = "{cargo}"\n\n'
        '[[package]]\nname = "serde"\nversion = "1.0.0"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
    )
    (root / ".claude-plugin/plugin.json").write_text(
        json.dumps({"name": "zero-cent-deploy", "version": plugin})
    )
    entry = {"name": "zero-cent-deploy", "source": "./"}
    if market is not None:
        entry["version"] = market
    (root / ".claude-plugin/marketplace.json").write_text(
        json.dumps({"name": "zero-cent-deploy", "plugins": [entry]})
    )
    (root / "bin/zcd").write_text(f'#!/bin/sh\nZCD_VERSION="{shim}"\n')


def run(root: Path, *flags: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(root), *flags],
        capture_output=True,
        text=True,
        check=False,
    )


class CheckVersions(unittest.TestCase):
    def tree(self, **versions) -> Path:
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        write_tree(root, **versions)
        return root

    def assertFails(self, result, *words):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        for word in words:
            self.assertIn(word, result.stdout)

    def test_agreeing_versions_pass(self):
        result = run(self.tree(market="1.2.3-rc.1"), "--exact")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("versions agree: 1.2.3-rc.1", result.stdout)

    def test_plugin_json_mismatch_fails(self):
        self.assertFails(run(self.tree(plugin="1.2.3-rc.2")), "plugin.json", "1.2.3-rc.2")

    def test_plugin_version_raised_before_the_pin_fails(self):
        root = self.tree(plugin="1.2.3-rc.1", shim="1.2.2")
        self.assertFails(run(root), "plugin.json", "1.2.3-rc.1", "pins 1.2.2")

    def test_marketplace_entry_mismatch_fails(self):
        self.assertFails(run(self.tree(market="1.2.2")), "marketplace.json")

    def test_stale_lock_fails(self):
        self.assertFails(run(self.tree(lock="1.2.3-rc.0")), "Cargo.lock", "zcd-a")

    def test_crate_with_its_own_version_fails(self):
        root = self.tree()
        (root / "crates/b/Cargo.toml").write_text('[package]\nname = "zcd-b"\nversion = "9.9.9"\n')
        self.assertFails(run(root), "crates/b/Cargo.toml")

    def test_shim_behind_passes_with_a_note_but_not_exact(self):
        root = self.tree(shim="1.2.3-alpha.1")
        result = run(root)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("note: bin/zcd and plugin.json are still at 1.2.3-alpha.1", result.stdout)
        self.assertFails(run(root, "--exact"), "bin/zcd", "pin-shim")

    def test_pre_release_pin_under_a_full_version_fails(self):
        self.assertFails(run(self.tree(cargo="1.3.0", shim="1.3.0-rc.1")), "bin/zcd", "pre-release")

    def test_shim_ahead_fails(self):
        self.assertFails(run(self.tree(shim="1.2.3")), "bin/zcd", "newer than 1.2.3-rc.1")

    def test_invalid_versions_fail(self):
        self.assertFails(run(self.tree(cargo="1.2", plugin="1.2", shim="1.2", lock="1.2")), "Cargo.toml")
        self.assertFails(run(self.tree(shim="v1.2.3-rc.1")), "bin/zcd")

    def test_missing_shim_pin_fails(self):
        root = self.tree()
        (root / "bin/zcd").write_text("#!/bin/sh\n")
        self.assertFails(run(root), "ZCD_VERSION")

    def test_semver_precedence(self):
        ordered = [
            "0.1.0-alpha.1",
            "0.1.0-alpha.2",
            "0.1.0-alpha.10",
            "0.1.0-alpha.beta",
            "0.1.0-rc.1",
            "0.1.0",
            "0.1.1",
            "0.10.0",
            "1.0.0",
        ]
        self.assertEqual(sorted(reversed(ordered), key=check_versions.precedence), ordered)

    def test_this_repository_passes(self):
        result = run(REPO)
        self.assertEqual(result.returncode, 0, result.stdout)


if __name__ == "__main__":
    unittest.main()
