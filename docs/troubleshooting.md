# Troubleshooting

Common errors, what causes them and how to fix them. `zcd doctor` checks the local setup (with
`--project <id>` also the billing side) and prints the command that fixes each problem it finds.

## Exit codes

| Exit code | Meaning | What to do |
|---|---|---|
| 20 | The kill switch tripped | See `zcd killswitch status` and `zcd revive` |
| 21 | The kill switch's state is missing or damaged | `zcd doctor --repair-state --project <id>` accepts a rebuilt one |

## "GOOGLE_APPLICATION_CREDENTIALS is set and refused"

The variable, often exported in a shell profile for another project, would make zcd act as someone else's
key, so zcd refuses and never opens the file. Start without it
(`env -u GOOGLE_APPLICATION_CREDENTIALS claude`, or the same before `zcd`) or remove it from your profile.
Set `ZCD_ALLOW_CREDENTIALS_ENV=1` only if that key really is the identity zcd should use.

The same variable makes `gcloud auth application-default login` stop at a question without a terminal: run
that with `env -u GOOGLE_APPLICATION_CREDENTIALS` too.

## The ADC quota project names another project

`gcloud auth application-default login` records your current gcloud project. zcd ignores it and sends its
own project as quota project on every call; `zcd doctor --project <id>` shows both. Aligning them is
optional:

```sh
gcloud auth application-default set-quota-project <id>
```

## "docker has no credential helper or login for `<region>`-docker.pkg.dev"

`zcd deploy` checks this before the build. Run `gcloud auth configure-docker <region>-docker.pkg.dev`
(`us-central1` too, for `zcd init`). If your client keeps its logins elsewhere (podman and the like), set
`ZCD_SKIP_REGISTRY_CHECK=1`.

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
