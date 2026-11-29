//! Parsing of git remote URLs into a GitHub `owner/repo` (WIF attribute conditions, workflow
//! generation) and detection of SSH host aliases such as `git@github-personal:Firsak/repo.git`.
//!
//! Accepted forms:
//! * `https://github.com/<owner>/<repo>[.git][/]` (credentials in the URL are accepted and never
//!   echoed in errors);
//! * `git@github.com:<owner>/<repo>[.git]` (scp-like SSH);
//! * `ssh://git@github.com[:port]/<owner>/<repo>[.git]`, also `ssh.github.com` (SSH over 443);
//! * the same SSH forms with an `~/.ssh/config` host alias of github.com instead of the host.
//!
//! Alias detection is a pure heuristic (zcd-core does no I/O, so it does not read
//! `~/.ssh/config`): an SSH host is an alias when it is `github`, or starts with `github-`,
//! `github_`, `github.com-` or `github.com_` and contains no further dot. Any other host is
//! rejected as not GitHub, so `github.example.com` (GitHub Enterprise) is refused too.

/// Transport of a remote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Https,
    Ssh,
}

/// A parsed GitHub remote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitRemote {
    pub owner: String,
    /// Repository name without `.git`.
    pub repo: String,
    /// Host as written in the remote (`github.com`, `ssh.github.com` or the alias).
    pub host: String,
    /// `true` when `host` is an SSH config alias of github.com, e.g. `github-personal`.
    pub ssh_alias: bool,
    pub transport: Transport,
}

impl GitRemote {
    /// `owner/repo`, the value of GitHub's OIDC `repository` claim.
    pub fn slug(&self) -> String {
        format!("{}/{}", self.owner, self.repo)
    }
}

/// Why a remote was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GitRemoteError {
    #[error("the git remote URL is empty")]
    Empty,
    #[error(
        "remote host `{host}` is not GitHub: zcd supports github.com over HTTPS or SSH, and SSH aliases of github.com such as `github-<name>`"
    )]
    NotGitHub { host: String },
    #[error(
        "remote `{remote}` uses the unsupported scheme `{scheme}`; use https://github.com/<owner>/<repo>.git or git@github.com:<owner>/<repo>.git"
    )]
    UnsupportedScheme { remote: String, scheme: String },
    #[error("remote `{remote}` is not a GitHub repository URL: {reason}")]
    Malformed {
        remote: String,
        reason: &'static str,
    },
    #[error(
        "`{owner}` is not a GitHub owner name (letters, digits and single '-', at most 39 characters)"
    )]
    InvalidOwner { owner: String },
    #[error(
        "`{repo}` is not a GitHub repository name (letters, digits, '.', '-', '_', at most 100 characters)"
    )]
    InvalidRepo { repo: String },
}

/// Parses a git remote URL (`git remote get-url origin`).
pub fn parse(remote: &str) -> Result<GitRemote, GitRemoteError> {
    let remote = remote.trim();
    if remote.is_empty() {
        return Err(GitRemoteError::Empty);
    }
    if let Some((scheme, rest)) = remote.split_once("://") {
        let transport = match scheme.to_ascii_lowercase().as_str() {
            "https" => Transport::Https,
            "ssh" => Transport::Ssh,
            _ => {
                return Err(GitRemoteError::UnsupportedScheme {
                    remote: redact(remote),
                    scheme: scheme.to_owned(),
                });
            }
        };
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        // Drop `user[:password]@`, then `:port`.
        let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        let host = match host_port.rsplit_once(':') {
            Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
                host
            }
            Some(_) => {
                return Err(malformed(remote, "the port after ':' must be a number"));
            }
            None => host_port,
        };
        finish(remote, host, path, transport)
    } else {
        // scp-like `[user@]host:path`. A ':' after a '/' (or none at all) means a local path.
        let Some((user_host, path)) = remote.split_once(':') else {
            return Err(malformed(
                remote,
                "expected `git@github.com:<owner>/<repo>.git`",
            ));
        };
        if user_host.contains('/') {
            return Err(malformed(remote, "this looks like a local path"));
        }
        let host = user_host.rsplit_once('@').map_or(user_host, |(_, h)| h);
        finish(remote, host, path, Transport::Ssh)
    }
}

fn finish(
    remote: &str,
    host: &str,
    path: &str,
    transport: Transport,
) -> Result<GitRemote, GitRemoteError> {
    if host.is_empty() {
        return Err(malformed(remote, "the host is missing"));
    }
    let ssh_alias = match (classify_host(host), transport) {
        (HostKind::GitHub, _) => false,
        (HostKind::Alias, Transport::Ssh) => true,
        // SSH config aliases do not exist for HTTPS.
        (HostKind::Alias, Transport::Https) | (HostKind::Other, _) => {
            return Err(GitRemoteError::NotGitHub {
                host: host.to_owned(),
            });
        }
    };
    let path = path.trim_start_matches('/').trim_end_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path);
    let mut segments = path.split('/');
    let (Some(owner), Some(repo), None) = (segments.next(), segments.next(), segments.next())
    else {
        return Err(malformed(
            remote,
            "expected exactly <owner>/<repo> after the host",
        ));
    };
    if !is_valid_owner(owner) {
        return Err(GitRemoteError::InvalidOwner {
            owner: owner.to_owned(),
        });
    }
    if !is_valid_repo(repo) {
        return Err(GitRemoteError::InvalidRepo {
            repo: repo.to_owned(),
        });
    }
    Ok(GitRemote {
        owner: owner.to_owned(),
        repo: repo.to_owned(),
        host: host.to_owned(),
        ssh_alias,
        transport,
    })
}

enum HostKind {
    GitHub,
    Alias,
    Other,
}

fn classify_host(host: &str) -> HostKind {
    let host = host.to_ascii_lowercase();
    if host == "github.com" || host == "www.github.com" || host == "ssh.github.com" {
        return HostKind::GitHub;
    }
    if host == "github" {
        return HostKind::Alias;
    }
    let suffix = ["github.com-", "github.com_", "github-", "github_"]
        .iter()
        .find_map(|prefix| host.strip_prefix(prefix));
    match suffix {
        Some(rest) if !rest.is_empty() && !rest.contains('.') => HostKind::Alias,
        _ => HostKind::Other,
    }
}

/// GitHub user/org names: alphanumerics and single hyphens, no leading/trailing hyphen, ≤ 39.
fn is_valid_owner(owner: &str) -> bool {
    !owner.is_empty()
        && owner.len() <= 39
        && !owner.starts_with('-')
        && !owner.ends_with('-')
        && !owner.contains("--")
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// GitHub repository names: `[A-Za-z0-9._-]`, ≤ 100, not `.` or `..`.
fn is_valid_repo(repo: &str) -> bool {
    !repo.is_empty()
        && repo.len() <= 100
        && repo != "."
        && repo != ".."
        && repo
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

fn malformed(remote: &str, reason: &'static str) -> GitRemoteError {
    GitRemoteError::Malformed {
        remote: redact(remote),
        reason,
    }
}

/// Replaces the userinfo of URL-style remotes (`user:token@`, or a bare token used as the user
/// name) with `***`, so credentials never reach error messages. The SSH user `git` is kept.
fn redact(remote: &str) -> String {
    let Some((scheme, rest)) = remote.split_once("://") else {
        return remote.to_owned();
    };
    let (authority, path) = rest
        .split_once('/')
        .map_or((rest, None), |(a, p)| (a, Some(p)));
    let authority = match authority.rsplit_once('@') {
        Some((userinfo, host)) if userinfo != "git" => format!("***@{host}"),
        _ => authority.to_owned(),
    };
    match path {
        Some(path) => format!("{scheme}://{authority}/{path}"),
        None => format!("{scheme}://{authority}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(remote: &str) -> GitRemote {
        parse(remote).unwrap_or_else(|err| panic!("{remote}: {err}"))
    }

    #[test]
    fn https_with_and_without_git_suffix() {
        for remote in [
            "https://github.com/o/r",
            "https://github.com/o/r.git",
            "https://github.com/o/r/",
            "HTTPS://GitHub.com/o/r.git",
        ] {
            let parsed = ok(remote);
            assert_eq!((parsed.owner.as_str(), parsed.repo.as_str()), ("o", "r"));
            assert_eq!(parsed.transport, Transport::Https);
            assert!(!parsed.ssh_alias, "{remote}");
        }
        assert_eq!(
            ok("https://github.com/Firsak/zero-cent-deploy.git").slug(),
            "Firsak/zero-cent-deploy"
        );
    }

    #[test]
    fn https_with_credentials_parses_and_never_leaks_them() {
        let parsed = ok("https://x-access-token:ghp_SECRET@github.com/o/r.git");
        assert_eq!(parsed.slug(), "o/r");
        let err = parse("https://x-access-token:ghp_SECRET@github.com/o").expect_err("no repo");
        assert!(!err.to_string().contains("ghp_SECRET"), "{err}");
        assert_eq!(
            err.to_string(),
            "remote `https://***@github.com/o` is not a GitHub repository URL: expected exactly <owner>/<repo> after the host"
        );
    }

    #[test]
    fn scp_like_ssh() {
        let parsed = ok("git@github.com:o/r.git");
        assert_eq!(
            parsed,
            GitRemote {
                owner: "o".into(),
                repo: "r".into(),
                host: "github.com".into(),
                ssh_alias: false,
                transport: Transport::Ssh,
            }
        );
        assert_eq!(ok("git@github.com:o/r").repo, "r");
    }

    #[test]
    fn ssh_url() {
        let parsed = ok("ssh://git@github.com/o/r.git");
        assert_eq!(parsed.slug(), "o/r");
        assert_eq!(parsed.transport, Transport::Ssh);
        assert!(!parsed.ssh_alias);
        let over_443 = ok("ssh://git@ssh.github.com:443/o/r.git");
        assert_eq!(
            (over_443.host.as_str(), over_443.ssh_alias),
            ("ssh.github.com", false)
        );
    }

    #[test]
    fn ssh_host_alias() {
        let parsed = ok("git@github-personal:Firsak/my-blog.git");
        assert_eq!(
            parsed,
            GitRemote {
                owner: "Firsak".into(),
                repo: "my-blog".into(),
                host: "github-personal".into(),
                ssh_alias: true,
                transport: Transport::Ssh,
            }
        );
        for remote in [
            "ssh://git@github-personal/Firsak/my-blog.git",
            "git@github.com-work:Firsak/my-blog.git",
            "git@github:Firsak/my-blog.git",
        ] {
            let parsed = ok(remote);
            assert!(parsed.ssh_alias, "{remote}");
            assert_eq!(parsed.slug(), "Firsak/my-blog");
        }
    }

    #[test]
    fn rejects_non_github_hosts() {
        for (remote, host) in [
            ("https://gitlab.com/o/r.git", "gitlab.com"),
            ("git@bitbucket.org:o/r.git", "bitbucket.org"),
            ("ssh://git@github.example.com/o/r.git", "github.example.com"),
            (
                "git@github-enterprise.corp.com:o/r.git",
                "github-enterprise.corp.com",
            ),
            // Aliases exist only in SSH config, never in HTTPS URLs.
            ("https://github-personal/o/r.git", "github-personal"),
        ] {
            assert_eq!(
                parse(remote),
                Err(GitRemoteError::NotGitHub { host: host.into() }),
                "{remote}"
            );
        }
        assert_eq!(
            parse("https://gitlab.com/o/r.git")
                .expect_err("gitlab")
                .to_string(),
            "remote host `gitlab.com` is not GitHub: zcd supports github.com over HTTPS or SSH, and SSH aliases of github.com such as `github-<name>`"
        );
    }

    #[test]
    fn rejects_malformed_remotes() {
        assert_eq!(parse("  "), Err(GitRemoteError::Empty));
        assert!(matches!(
            parse("git://github.com/o/r.git"),
            Err(GitRemoteError::UnsupportedScheme { .. })
        ));
        for remote in [
            "https://github.com/o",
            "https://github.com/o/r/tree/main",
            "git@github.com:o",
            "../local/repo",
            "/srv/git/repo.git",
            "ssh://git@github.com:abc/o/r.git",
        ] {
            assert!(
                matches!(parse(remote), Err(GitRemoteError::Malformed { .. })),
                "{remote}: {:?}",
                parse(remote)
            );
        }
        assert!(matches!(
            parse("git@github.com:-bad/r.git"),
            Err(GitRemoteError::InvalidOwner { .. })
        ));
        assert!(matches!(
            parse("git@github.com:o/bad name.git"),
            Err(GitRemoteError::InvalidRepo { .. })
        ));
    }
}
