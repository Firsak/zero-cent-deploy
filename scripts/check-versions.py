#!/usr/bin/env python3
"""Fails when the release versions of the repository disagree.

One version is released at a time, and every place that names it must agree:

* `version` of `[workspace.package]` in Cargo.toml (the version of every crate, and the one a
  release tag `v<version>` must carry, or dist refuses the tag);
* each workspace crate: `version.workspace = true`, or the same version;
* Cargo.lock, for each workspace crate (a stale lock fails `cargo deny --locked` and every
  `--locked` build);
* `ZCD_VERSION` of the shim bin/zcd: the zcd release the plugin downloads and runs;
* `version` of .claude-plugin/plugin.json (Claude Code offers a plugin update when it changes);
* `version` of the plugin's entry in .claude-plugin/marketplace.json, when the entry has one.

The shim can only pin a release that exists, with the sha256 of its archives, so it moves
after the release: the release workflow builds the tagged commit, then pin-shim.yml opens a
pull request that pins the shim. Until that is merged, the shim pins an older version than
Cargo.toml and this check passes with a note. A shim ahead of Cargo.toml always fails, and so
does one that pins a pre-release under a full version: the default branch would hand it to
every user. With --exact the shim must match as well (run it once the pin pull request is
merged).

plugin.json always has the version the shim pins, never the one of Cargo.toml while the two
differ: Claude Code updates a plugin only when its version changes, so whoever got the new version
before the pin would keep the old zcd until the next release.

Usage: scripts/check-versions.py [--exact] [--root DIR]
Prints one line per problem and exits 1 when there is any.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path

# SemVer 2.0 without build metadata (Cargo and dist accept it; zcd never uses build metadata).
SEMVER = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?$"
)
SHIM_VERSION = re.compile(r'^ZCD_VERSION="([^"]*)"$', re.MULTILINE)


def precedence(version: str) -> tuple:
    """A sort key that orders versions by SemVer precedence (1.0.0-alpha < 1.0.0-rc.1 < 1.0.0)."""
    match = SEMVER.match(version)
    if match is None:
        raise ValueError(f"`{version}` is not a SemVer version")
    core = tuple(int(part) for part in match.group(1, 2, 3))
    pre = match.group(4)
    if pre is None:
        # A release ranks above each of its pre-releases.
        return core, (1,)
    # Numeric identifiers rank below alphanumeric ones and compare as numbers; a shorter list
    # of otherwise equal identifiers ranks lower.
    ids = tuple((0, int(part), "") if part.isdigit() else (1, 0, part) for part in pre.split("."))
    return core, (0, ids)


def problems(root: Path, exact: bool) -> tuple[str | None, list[str], list[str]]:
    """Returns (version of Cargo.toml, problems, notes) for the repository at `root`."""
    found: list[str] = []
    notes: list[str] = []

    def read(relative: str) -> str | None:
        try:
            return (root / relative).read_text(encoding="utf-8")
        except OSError as err:
            found.append(f"{relative}: cannot read it ({err.strerror or err})")
            return None

    manifest_text = read("Cargo.toml")
    if manifest_text is None:
        return None, found, notes
    try:
        manifest = tomllib.loads(manifest_text)
    except tomllib.TOMLDecodeError as err:
        return None, [f"Cargo.toml: not valid TOML ({err})"], notes
    version = manifest.get("workspace", {}).get("package", {}).get("version")
    if not isinstance(version, str):
        return None, ["Cargo.toml: no `version` in [workspace.package]"], notes
    if SEMVER.match(version) is None:
        return None, [f"Cargo.toml: version `{version}` is not <major>.<minor>.<patch>[-pre]"], notes

    # Workspace crates: their names (for Cargo.lock) and their own version fields.
    crates: list[str] = []
    for member in manifest.get("workspace", {}).get("members", []):
        relative = f"{member}/Cargo.toml"
        text = read(relative)
        if text is None:
            continue
        try:
            package = tomllib.loads(text).get("package", {})
        except tomllib.TOMLDecodeError as err:
            found.append(f"{relative}: not valid TOML ({err})")
            continue
        name = package.get("name")
        if isinstance(name, str):
            crates.append(name)
        own = package.get("version")
        if own != {"workspace": True} and own != version:
            found.append(f"{relative}: version {own!r}, expected `version.workspace = true`")

    lock_text = read("Cargo.lock")
    if lock_text is not None:
        try:
            locked = {
                entry.get("name"): entry.get("version")
                for entry in tomllib.loads(lock_text).get("package", [])
                if entry.get("source") is None
            }
        except tomllib.TOMLDecodeError as err:
            found.append(f"Cargo.lock: not valid TOML ({err})")
            locked = {}
        for name in crates:
            if name not in locked:
                found.append(f"Cargo.lock: no entry for workspace crate {name} (run `cargo check`)")
            elif locked[name] != version:
                found.append(
                    f"Cargo.lock: {name} is {locked[name]}, Cargo.toml says {version}"
                    " (run `cargo check` to refresh the lock)"
                )

    # The version the plugin runs: the shim's pin. Without a readable one (reported below) the
    # manifests are not compared.
    shim_text = read("bin/zcd")
    pins = SHIM_VERSION.findall(shim_text) if shim_text is not None else []
    pinned = pins[0] if len(pins) == 1 else None

    plugin_name = None
    plugin_text = read(".claude-plugin/plugin.json")
    if plugin_text is not None:
        try:
            plugin = json.loads(plugin_text)
        except json.JSONDecodeError as err:
            plugin = {}
            found.append(f".claude-plugin/plugin.json: not valid JSON ({err})")
        plugin_name = plugin.get("name")
        if pinned is not None and plugin.get("version") != pinned:
            found.append(
                f".claude-plugin/plugin.json: version {plugin.get('version')!r}, bin/zcd pins"
                f" {pinned} (they change together, in the pin-shim pull request)"
            )

    market_text = read(".claude-plugin/marketplace.json")
    if market_text is not None:
        try:
            market = json.loads(market_text)
        except json.JSONDecodeError as err:
            market = {}
            found.append(f".claude-plugin/marketplace.json: not valid JSON ({err})")
        for entry in market.get("plugins", []):
            if entry.get("name") != plugin_name or "version" not in entry or pinned is None:
                continue
            if entry["version"] != pinned:
                found.append(
                    f".claude-plugin/marketplace.json: plugin {plugin_name} has version"
                    f" {entry['version']!r}, bin/zcd pins {pinned}"
                )

    if shim_text is not None:
        if len(pins) != 1:
            found.append(f'bin/zcd: expected one ZCD_VERSION="<version>" line, found {len(pins)}')
        elif SEMVER.match(pins[0]) is None:
            found.append(f"bin/zcd: ZCD_VERSION `{pins[0]}` is not a SemVer version")
        elif pins[0] != version:
            if precedence(pins[0]) > precedence(version):
                found.append(
                    f"bin/zcd: pins {pins[0]}, newer than {version} of Cargo.toml"
                    " (the shim can only pin a released version)"
                )
            elif "-" in pins[0] and "-" not in version:
                found.append(
                    f"bin/zcd: pins the pre-release {pins[0]}, but Cargo.toml is at {version}"
                    " (keep the last full release pinned until this one is out)"
                )
            elif exact:
                found.append(
                    f"bin/zcd: pins {pins[0]}, Cargo.toml says {version}"
                    f" (merge the pin-shim pull request of release v{version})"
                )
            else:
                notes.append(
                    f"bin/zcd and plugin.json are still at {pins[0]}: release v{version}, then"
                    " merge the pull request pin-shim.yml opens"
                )
    return version, found, notes


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Check that the release versions agree.")
    parser.add_argument("--exact", action="store_true", help="the shim must pin this version too")
    parser.add_argument("--root", type=Path, default=Path("."), help="repository root")
    args = parser.parse_args(argv)
    version, found, notes = problems(args.root, args.exact)
    for problem in found:
        print(problem)
    if found:
        return 1
    for note in notes:
        print(f"note: {note}")
    print(f"versions agree: {version}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
