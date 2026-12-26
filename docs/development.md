# Development

How the repository is laid out, and how to build, test and release zcd.

**On this page:** [Repository layout](#repository-layout) · [Checks](#checks) ·
[Plugin shim and local builds](#plugin-shim-and-local-builds) · [zcd for CI (dist bucket)](#zcd-for-ci-dist-bucket) ·
[Releases](#releases)

## Repository layout

| Path | What |
|---|---|
| `crates/` | Rust workspace: `zcd-core` (domain, no I/O), `zcd-gcp`, `zcd-ext`, `zcd-testkit`, `zcd-dashboard`, `zcd-cli` |
| `killswitch/` | Python 3.12 budget kill switch (Cloud Run, Pub/Sub push) |
| `skills/` | Claude Code skill that drives `zcd` |
| `hooks/` | Plugin hooks: one asks for approval before destructive `zcd` commands, one says when a newer plugin version is out |
| `bin/` | `zcd` shim: downloads and verifies the pinned release; `zcd-launcher` installs a `zcd` for the user's own terminal |
| `templates/` | Files `zcd` renders into projects (nginx overlays and similar) |
| `recipes/`, `examples/` | Deploy recipes and sample projects |
| `e2e/` | End-to-end scripts (the live ones need a real Google Cloud project; never run in CI) |

## Checks

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

cd killswitch && python3.12 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt && .venv/bin/pytest
```

`bash scripts/check.sh` runs all local checks. Tests never talk to Google Cloud: Python tests run with
`--disable-socket`, and CI fails if a test log mentions `googleapis.com`. CI also runs the Rust tests and
`sh tests/plugin/run.sh` on GitHub's macOS runners (Apple Silicon and Intel), which have no Docker. That
job is its own workflow, `macos.yml`: in a fork with limited CI minutes (a macOS minute costs about ten
Linux ones) run it alone, by hand, with `gh workflow run macos.yml --ref <branch>` (add
`-f runner=macos-15` for Apple Silicon only).

| Command | What it checks | Where it runs |
|---|---|---|
| `sh tests/plugin/run.sh` | Shell parts (shim `bin/zcd` on Linux and macOS, `bin/zcd-launcher`, consent hook, update notice, release pin script, e2e guard), offline with stubs | `scripts/check.sh` and CI (Linux and macOS) |
| `bash scripts/check-macos.sh` | Without a Mac: clippy for both macOS targets (cross-compiled with `cargo-zigbuild`, nothing linked or run) and the shell tests with bash 3.2 as `/bin/sh`, the sh a Mac ships (Docker) | `scripts/check.sh`; skipped loudly when `cargo-zigbuild`, zig or Docker is missing |
| `claude plugin validate .` | The plugin and marketplace manifests, the hook and the skill | `scripts/check.sh`, when Claude Code is installed |
| `sh tests/plugin/headless.sh` | Sends three requests through `claude -p` with a fake `zcd` and checks the commands they turn into | By hand only, not in CI |

> [!NOTE]
> `sh tests/plugin/headless.sh` needs a Claude Code login and spends tokens (about 0.15 USD), so it is not
> part of CI.

## Plugin shim and local builds

The shim `bin/zcd` runs the pinned release: public GitHub Releases, then `gh release download`, then the
GitHub API with `ZCD_GITHUB_TOKEN`, each checked against the pinned sha256. To run your own build instead:

```sh
cargo install --locked --path crates/zcd-cli --root "$HOME/.local/zcd-dev"
export ZCD_BIN="$HOME/.local/zcd-dev/bin/zcd"
```

## zcd for CI (dist bucket)

CI downloads `gs://zcd-dist-<project-number>/zcd/<version>/zcd-x86_64-unknown-linux-musl`, the static
musl build, and `zcd init` uploads it:

- **zcd is that musl build** (the plugin shim on Linux x86_64): it uploads itself.
- **Any other build** (macOS, a glibc build) uploads the file that `ZCD_DIST_BINARY` names. The plugin
  shim on a Mac sets it to the musl build of the same release, which it downloads and verifies like the one
  it runs. zcd refuses the file unless it is a regular file of at most 100 MiB, an x86_64 ELF binary, and
  contains this zcd's version as the musl build prints it in `zcd --version`; if a `zcd.sha256` lies next
  to it, its sha256 must match. The `zcd init` plan names the file.
- **Neither:** a warning, and the upload is skipped.

From a source checkout, build the musl binary in Docker. On Linux, run `zcd init` with it:

```sh
docker run --rm --user "$(id -u):$(id -g)" -e CARGO_HOME=/tmp/cargo -e CARGO_TARGET_DIR=/src/target/musl \
  -e RUSTUP_TOOLCHAIN=1.99.1-x86_64-unknown-linux-musl -v "$PWD":/src -w /src rust:1.99-alpine \
  cargo build --release --locked -p zcd-cli
ZCD_BIN="$PWD/target/musl/release/zcd" zcd init
```

On a Mac, add `--platform linux/amd64` after `docker run` (on Apple Silicon the build runs under emulation
and takes a while), then keep running your macOS build and name the musl one:

```sh
export ZCD_DIST_BINARY="$PWD/target/musl/release/zcd"   # for zcd init and its zcd apply
zcd init
```

## Releases

A version tag (`v<version>`, matching `version` in `Cargo.toml`) runs the dist-generated `release.yml`:
Linux gnu and musl archives, macOS archives for Apple Silicon and Intel (built on GitHub's macOS runners),
and `sha256.sum` in GitHub Releases. Afterwards `pin-shim.yml` opens a pull request that pins `bin/zcd` to
the new release: the version and the sha256 of each archive the shim downloads (musl and both macOS builds).
It refuses a release that lacks one of them. The same pull request raises `version` in
`.claude-plugin/plugin.json`; do not raise it by hand. Claude Code updates a plugin only when that version
changes, so whoever got it before the pin would keep the old zcd. The tagged commit therefore still carries
the previous plugin version and pin: install the plugin from the default branch, not from a tag. A
pre-release tag (`v0.2.0-rc.1`) gets no pull request: the default branch keeps the last full release, and
the pre-release is pinned by hand on its own branch with `.github/scripts/pin-shim.sh`.

`python3 scripts/check-versions.py` (in CI) checks that `Cargo.toml` and `Cargo.lock` agree, and that
`plugin.json` has the version the shim pins. These two may lag behind `Cargo.toml` until the pin pull request
is merged; `--exact` checks that they caught up.

> [!WARNING]
> Do not tag with `claude plugin tag`: its `<plugin>--v<version>` tag also starts `release.yml`, and dist
> refuses it.
