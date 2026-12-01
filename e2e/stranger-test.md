# Stranger test

A person who has never seen this project installs and uses zcd from the public README only, on a
fresh Google account. We record every place they get stuck. This is a manual protocol: it calls real
Google Cloud, it is never run by CI, and the tester must not be helped.

Rules for the tester: follow [README.md](../README.md) and the pages it links to, and nothing else (no chat with the authors, no
web search for zcd, no reading of the source). Using Google's own documentation for Google's own
consoles is allowed, but write it down: it means the README missed something.

## 1. Setup

- [ ] A new Google account that has never used Google Cloud.
- [ ] A new Cloud Billing account on the free trial, made by the tester in the console.
- [ ] A clean Linux x86_64 VM (write down the OS and version) with only `gcloud`, `docker` with
      buildx, `curl`, `xz` and Claude Code installed (the plugin shim downloads with curl and unpacks
      a `.tar.xz`). No `gh` unless the README asks for it. No checkout of this repository, no private
      files, no `GOOGLE_APPLICATION_CREDENTIALS` in the shell.
- [ ] The tester has the public README URL and the repository URL, nothing else.
- [ ] An observer (or a screen recording) starts a timer and a log of the session.

## 2. Manual steps the README may ask for

Anything the tester does by hand that is not on this list counts as a failure of the README.

| # | Allowed manual step | README section |
|---|---|---|
| 1 | Install gcloud, docker with buildx, curl and xz (and gh only if the README says it is needed) | Prerequisites |
| 2 | `gcloud auth login` and `gcloud auth application-default login` | Prerequisites |
| 3 | `gcloud auth configure-docker us-central1-docker.pkg.dev,<region>-docker.pkg.dev` (the command `zcd doctor` prints) | Prerequisites, docs/troubleshooting.md |
| 4 | Create a billing account with a payment method in the Google Cloud console | docs/manual-steps.md, step 2 |
| 5 | Add the plugin: `/plugin marketplace add` and `/plugin install` | Claude Code plugin |
| 6 | Approve each plan (`zcd apply <plan-id>`) when Claude Code asks | Plans and consent |
| 7 | Raise the project-link quota with Google, only if `zcd init` fails with "Cloud billing quota exceeded" | docs/manual-steps.md, step 3 |
| 8 | Accept the Firebase terms in the console, only if Google asks for it despite the README saying no console step is needed (this would be a README bug) | docs/manual-steps.md |

Not needed in this test, so asking for them is a failure: DNS records, a custom domain, a GitHub
token, `zcd ci`, workflow files, the hard stop, Cloudflare or Neon keys.

## 3. The run

Tick each step, then fill the record table (section 4) for it.

- [ ] **Step 1: Prerequisites.** Install what the README lists and sign in. Run `zcd doctor` after step 3.
- [ ] **Step 2: Plugin.** In Claude Code: `/plugin marketplace add Firsak/zero-cent-deploy`, then
      `/plugin install zero-cent-deploy@zero-cent-deploy`. No authorization may be needed.
- [ ] **Step 3: First run.** `zcd --version` downloads the pinned release, checks its sha256 and prints the
      version. Run it a second time: it must use the cache (no download). Check
      `${XDG_DATA_HOME:-~/.local/share}/zcd/<version>/x86_64-unknown-linux-musl/` holds `zcd` and
      `zcd.sha256`.
- [ ] **Step 4: Doctor.** `zcd doctor`. Every problem it reports must come with a fix command that works.
- [ ] **Step 5: Init.** `zcd init` (or ask the skill), then `zcd apply <plan-id>`. Note the project id
      (`zcd-home-<6 hex digits>`) and how the tester found it. Run `zcd init` again: it must report
      0 changes.
- [ ] **Step 6: Get the example.** Clone the repository and copy `examples/static` into a new git
      repository (the tester decides how, from the README only). In `zcd.toml`, set `project` to the
      id from step 5 and `[route].domain` to `<project>.web.app`, as the example's README says.
- [ ] **Step 7: Deploy through the skill.** In Claude Code, in that repository, say "deploy this repo".
      Record every plan the skill shows and every approval.
- [ ] **Step 8: Deploy through the CLI.** Repeat the deploy by hand to prove the CLI path:
      `zcd deploy`, `zcd apply <plan-id>`, `zcd deploy`, `zcd apply <plan-id>`, `zcd route`,
      `zcd apply <plan-id>`. (If step 7 already finished, use a second copy with a different `name`
      and a different `[route].path`, for example `example-static-2` and `/example-static-2`, or run
      `zcd down` first and start step 8 from scratch.)
- [ ] **Step 9: Check the URL.**
      `curl -sS -o /dev/null -w '%{http_code}\n' "https://<project>.web.app/example-static/"`
      prints 200; for a second copy from step 8, check its `[route].path` the same way. Also open it
      in a browser.
- [ ] **Step 10: Audit.** `zcd audit` exits 0 with no warnings. Also run `zcd ls` and
      `zcd killswitch status --project <project>`.
- [ ] **Step 11: Budget and kill switch exist.** With the tester's own gcloud:
      `gcloud billing budgets list --billing-account <id> --billing-project <project>` shows a budget
      for the project, `gcloud run services list --project <project>` shows the kill switch service
      `zcd-killswitch`, and `gcloud pubsub topics list --project <project>` shows a budget topic.
- [ ] **Step 12: Down.** `zcd down example-static`, then `zcd apply <plan-id>` (or
      `zcd down example-static --confirm=example-static`). The same for the second copy, if step 8
      made one.
- [ ] **Step 13: Nothing is left of the app.** `zcd ls` lists no `example-static`; the URL from step 9 no
      longer returns 200; `gcloud run services list --project <project>` shows only
      `zcd-killswitch`; `zcd audit` has no finding about the removed app. The shared project, its
      budget and the kill switch stay on purpose until section 7.
- [ ] **Step 14: After 48 hours.** Open the billing report of the billing account (Reports, grouped by
      project) and record the total cost.

## 4. What to record

For every step 1 to 14, one row (the step number goes in the first column):

| Step | Time spent | What the tester did | Covered by README? (yes / partly / no, with the section) | Errors, verbatim | Screenshot |
|---|---|---|---|---|---|
| 1 | | | | | |

Also record:

- [ ] Total wall time from the first README line to the 200 in step 9: ____
- [ ] Number of manual steps outside section 2, each with the moment the tester needed it: ____
- [ ] Every outside source the tester used (search, forum, Google docs, asking a person): ____
- [ ] Every command the tester typed that the README does not contain: ____
- [ ] Total cost after 48 hours from the billing report: ____ EUR
- [ ] Anything that looked unsafe or surprising (a prompt the tester did not understand): ____

## 5. Pass criteria

All must hold:

- [ ] The URL in step 9 returns 200.
- [ ] Every manual step is in the allowed list of section 2.
- [ ] No step needed knowledge from outside the README.
- [ ] The budget and the kill switch exist (step 11) and the second `zcd init` made 0 changes.
- [ ] After `zcd down` nothing of the app is left (step 13).
- [ ] Total cost after 48 hours is 0 EUR (the free trial credit must not be consumed).

Each "stuck" row in the table becomes a README issue, even when the run passes.

## 6. Known limits (already stated in docs/risks-and-limits.md)

- Sections 1 to 7 are the Linux x86_64 run; section 8 repeats it on a Mac. Windows (WSL2) is not covered.
- A billing account links to only a few projects (default 5); a new account is far from it.
- The hard stop is off by default, so this test does not unlink billing.
- Google's billing data lags by up to 10 to 12 hours, so cost must be read after 48 hours.
- `zcd down` removes the app, not the shared project.

## 7. Cleanup

- [ ] Only if the run used them (section 2 says it should not): remove the custom-domain DNS records
      before the project goes, revoke the GitHub token of scheduled rebuilds at GitHub, and delete a
      Neon project, as docs/removing-and-cost.md says.
- [ ] Delete the project: `gcloud projects delete <project>` (Google keeps it for 30 days, then
      removes it). Confirm with `gcloud projects list --filter=lifecycleState:DELETE_REQUESTED`.
- [ ] Delete the budget `zcd budget <project>` (Billing, Budgets & alerts): it belongs to the billing
      account and survives the project's deletion.
- [ ] Optional: close the trial billing account in the console (Billing, Account management, Close
      billing account), or just delete the test Google account.
- [ ] Remove the VM and the shim's cache `${XDG_DATA_HOME:-~/.local/share}/zcd/`.
- [ ] Hand the filled table to the maintainers.

## 8. macOS variant

The same protocol on a Mac, by a tester with a Mac (GitHub's macOS runners have no Docker, so CI cannot
deploy from a Mac). Record the Mac model, chip (Apple Silicon or Intel) and macOS version. Differences:

- [ ] **Setup (section 1):** a Mac user account with only `gcloud`, Docker Desktop (or another runtime with
      buildx and amd64 emulation) and Claude Code installed. No `xz`, `gh` or Homebrew packages unless the
      README asks for them.
- [ ] **Step 3:** after `zcd --version` (it names the build, for example `(aarch64-apple-darwin)`), the
      cache holds `<version>/aarch64-apple-darwin/` (or `x86_64-apple-darwin/` on Intel) and
      `<version>/x86_64-unknown-linux-musl/`, each with `zcd` and `zcd.sha256`. Repeat the check from a
      terminal under Rosetta on Apple Silicon (`arch -x86_64 zsh`): still the arm64 build.
- [ ] **Step 5:** the `zcd init` plan names the musl file from `ZCD_DIST_BINARY` as the zcd binary for CI.
      After the apply, `gcloud storage cat gs://zcd-dist-<project-number>/zcd/<version>/zcd-x86_64-unknown-linux-musl.sha256 --project <project>`
      shows the same sha256 as the cache's `x86_64-unknown-linux-musl/zcd.sha256`.
- [ ] **Step 7:** record how long each image build takes (on Apple Silicon it runs under emulation), and
      whether the README prepared the tester for it.
- [ ] Everything else, the record table and the pass criteria are the same.

