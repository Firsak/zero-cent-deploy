# Troubleshooting

Common errors, what causes them and how to fix them. `zcd doctor` checks the local setup (with
`--project <id>` also the billing side) and prints the command that fixes each problem it finds.

## Exit codes

| Exit code | Meaning | What to do |
|---|---|---|
| 20 | The kill switch tripped | See `zcd killswitch status` and `zcd revive` |
| 21 | The kill switch's state is missing or damaged | `zcd doctor --repair-state --project <id>` accepts a rebuilt one |
| 22 | The app moved to a paid project of its own (`zcd graduate`): deploys to the old project are refused | Commit and push the `zcd.toml` and workflow change of the `ci` stage, then deploy from it |
| 23 | The app is in maintenance mode while its data moves | Wait for the `switch` stage of the move, then deploy again |

## "GOOGLE_APPLICATION_CREDENTIALS is set and refused"

The variable, often exported in a shell profile for another project, would make zcd act as someone else's
key, so zcd refuses and never opens the file. Start without it
(`env -u GOOGLE_APPLICATION_CREDENTIALS claude`, or the same before `zcd`) or remove it from your profile.
Set `ZCD_ALLOW_CREDENTIALS_ENV=1` only if that key really is the identity zcd should use.

The same variable makes `gcloud auth application-default login` stop at a question without a terminal: run
that with `env -u GOOGLE_APPLICATION_CREDENTIALS` too.

## The ADC quota project names another project

`gcloud auth application-default login` records your current gcloud project. zcd ignores it and sends its
own project as quota project on every call; `zcd doctor --project <id>` shows both. Nothing to change:
`gcloud auth application-default set-quota-project` would move the quota of your other tools that use
ADC onto the zcd project.

## "docker has no credential helper or login for `<region>`-docker.pkg.dev"

`zcd deploy` checks this before the build. Run `gcloud auth configure-docker <region>-docker.pkg.dev`
(`us-central1` too, for `zcd init`). If your client keeps its logins elsewhere (podman and the like), set
`ZCD_SKIP_REGISTRY_CHECK=1`.

## On a Mac

- **"this shim pins no zcd … build for aarch64-apple-darwin"** (or `x86_64-apple-darwin`): the plugin pins a
  release from before the macOS builds. Update the plugin (`claude plugin marketplace update zero-cent-deploy`, then
  `claude plugin update zero-cent-deploy@zero-cent-deploy` and a restart of Claude Code),
  or build zcd yourself and set `ZCD_BIN` ([Development](development.md#plugin-shim-and-local-builds)).
- **The `zcd init` plan warns that the upload of the zcd binary for CI is skipped:** zcd had no Linux musl
  build to upload. Through the plugin the shim downloads it; it says so when that failed, and the next run
  tries again. Without the plugin, set `ZCD_DIST_BINARY`
  ([zcd for CI](development.md#zcd-for-ci-dist-bucket)).
- **"ZCD_DIST_BINARY=… must name the x86_64-unknown-linux-musl build of zcd …":** the file is not the musl
  build of this zcd version, or it changed after the shim installed it (the error says which). For the
  shim's own copy, remove the folder that holds the file the error names (in the shim's cache,
  `…/zcd/<version>/x86_64-unknown-linux-musl/`); the next run downloads and verifies it again.
- **Image builds take long on Apple Silicon:** Cloud Run needs `linux/amd64` images, which Docker builds
  under emulation there. Docker Desktop's Rosetta option speeds it up.

## A CI deploy is refused after upgrading zcd

The app's workflow was written by an older zcd: run `zcd init` (it uploads the new zcd for CI), then
`zcd ci` in the app's repository, apply its plan and commit the updated workflow. `zcd audit` reports a pin
that lags (`dist-mismatch`).

## CI refuses to deploy the preview

It still runs as `zcd-run`: run `zcd deploy --preview` once on your machine (and `zcd init` first if it
asks); CI deploys it again afterwards.

## 403 right after `zcd init` or `zcd ci`

Google takes a few minutes to apply new IAM grants (seen for Artifact Registry on the first CI push); run it
again after a few minutes.
