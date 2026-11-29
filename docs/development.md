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
| `hooks/` | Plugin hook that asks for approval before destructive `zcd` commands |
| `bin/` | `zcd` shim: downloads and verifies the pinned release |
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
`--disable-socket`, and CI fails if a test log mentions `googleapis.com`.

| Command | What it checks | Where it runs |
|---|---|---|
| `sh tests/plugin/run.sh` | Shell parts (shim `bin/zcd`, consent hook, release pin script, e2e guard), offline with stubs | `scripts/check.sh` and CI |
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

CI downloads `gs://zcd-dist-<project-number>/zcd/<version>/zcd-x86_64-unknown-linux-musl`. `zcd init` uploads
it only when zcd itself is that static musl build; any other build prints a warning and skips the upload. The
shim runs the musl release on Linux x86_64, so `zcd init` through the plugin uploads it. From a source
checkout, build the musl binary in Docker and run `zcd init` with it:

```sh
docker run --rm --user "$(id -u):$(id -g)" -e CARGO_HOME=/tmp/cargo -e CARGO_TARGET_DIR=/src/target/musl \
  -e RUSTUP_TOOLCHAIN=1.99.1-x86_64-unknown-linux-musl -v "$PWD":/src -w /src rust:1.99-alpine \
  cargo build --release --locked -p zcd-cli
ZCD_BIN="$PWD/target/musl/release/zcd" zcd init
```

## Releases

A version tag (`v<version>`, matching `version` in `Cargo.toml` and `.claude-plugin/plugin.json`) runs the
dist-generated `release.yml`: Linux gnu and musl archives and `sha256.sum` in GitHub Releases. Afterwards
`pin-shim.yml` opens a pull request that pins `bin/zcd` to the new release.

`python3 scripts/check-versions.py` (in CI) checks that `Cargo.toml`, `Cargo.lock`, `plugin.json` and the
shim agree. The shim may lag behind until the pin pull request is merged; `--exact` checks that it caught up.

> [!WARNING]
> Do not tag with `claude plugin tag`: its `<plugin>--v<version>` tag also starts `release.yml`, and dist
> refuses it.
