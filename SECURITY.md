# Security policy

Zero Cent Deploy changes billing, IAM and public access in your Google Cloud projects, so a bug in it can
cost money or expose an app. Reports of such bugs are very welcome.

## Supported versions

zcd is pre-1.0. Only the latest release gets security fixes; there are no backports. The plugin shim
(`bin/zcd`) runs the release it pins, so update the plugin to get a fix.

| Version | Supported |
|---|---|
| latest release | yes |
| anything older | no |

## Reporting a vulnerability

Please report privately, through a GitHub security advisory:
<https://github.com/Firsak/zero-cent-deploy/security/advisories/new> (repository page, **Security**,
**Report a vulnerability**). Do not open a public issue or pull request for a vulnerability.

Include what you can:

- the zcd version (`zcd --version`) and the command or workflow involved;
- what an attacker needs (a fork, write access to a repository, a token, a position on the network)
  and what they gain (money spent, access, a disabled protection, a leaked secret);
- steps to reproduce, ideally against a test project without real data.

Never send real credentials, keys or tokens in a report, not even revoked ones; describe them instead.

zcd is maintained by one person. You should get an answer within a week. Fixes are released as soon as they
are ready, and the advisory is published with the fixed version, with credit to you unless you prefer
otherwise.

## Scope

In scope: the `zcd` CLI, the kill switch (`killswitch/`), the Claude Code plugin (skill, consent hook,
shim), the files zcd generates (Dockerfiles, `.dockerignore`, nginx configs, the GitHub Actions workflow)
and this repository's own CI and release workflows.

Out of scope: vulnerabilities in Google Cloud, GitHub, Cloudflare or Neon themselves (report those to the
vendor), and in your own application code.

## If a credential leaked

Revoke it first, then report. For Google Cloud: zcd never creates service-account keys, so a key you find was
made outside zcd; delete it (`zcd audit` lists user-managed keys). GitHub tokens that zcd stores for scheduled
rebuilds are fine-grained tokens of one repository: revoke the token on GitHub and run
`zcd ci --set-github-token` with a new one.

How zcd can lose you money or access, and what it does about each case:
[docs/security/threat-model.md](docs/security/threat-model.md).
