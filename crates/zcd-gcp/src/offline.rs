//! `ZCD_OFFLINE=1`: refuse every request to a host that is not this machine.
//!
//! The check runs on the URL before a token is fetched, before DNS and before a socket is opened,
//! so a test or a sandboxed run cannot reach Google even by accident. Token sources that make
//! their own HTTP calls (`google-cloud-auth`, `gcloud`) check the same policy themselves.

use std::ffi::OsStr;

use reqwest::Url;
use url::Host;
use zcd_core::ports::PortError;

/// Environment variable that switches zcd to offline mode.
pub const OFFLINE_ENV: &str = "ZCD_OFFLINE";

/// Whether zcd may talk to non-local hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NetworkPolicy {
    /// Normal operation.
    #[default]
    Online,
    /// `ZCD_OFFLINE` is set: only loopback hosts are allowed.
    Offline,
}

impl NetworkPolicy {
    /// Reads [`OFFLINE_ENV`] from the process environment.
    pub fn from_env() -> Self {
        Self::from_env_value(std::env::var_os(OFFLINE_ENV).as_deref())
    }

    /// Interprets a value of [`OFFLINE_ENV`]. Unset, empty and `0` mean online; anything else
    /// (`1`, `true`, `yes`, a typo) means offline, so a misspelt value fails closed.
    pub fn from_env_value(value: Option<&OsStr>) -> Self {
        match value {
            None => Self::Online,
            Some(value) if value.is_empty() || value == "0" => Self::Online,
            Some(_) => Self::Offline,
        }
    }

    /// `true` in offline mode.
    pub fn is_offline(self) -> bool {
        self == Self::Offline
    }

    /// Fails with [`PortError::Offline`] if the policy forbids requests to `url`.
    pub fn check(self, url: &Url) -> Result<(), PortError> {
        if self.is_offline() && !is_local(url) {
            return Err(PortError::Offline {
                host: url.host_str().unwrap_or("<no host>").to_owned(),
            });
        }
        Ok(())
    }

    /// Fails with [`PortError::Offline`] if the policy forbids talking to the named remote
    /// `host` (used by token sources whose HTTP calls zcd does not make itself).
    pub fn check_remote(self, host: &str) -> Result<(), PortError> {
        if self.is_offline() {
            return Err(PortError::Offline {
                host: host.to_owned(),
            });
        }
        Ok(())
    }
}

/// `true` if `url` points at this machine: `localhost` or a loopback IP literal.
pub fn is_local(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> Url {
        Url::parse(s).expect("test URL")
    }

    #[test]
    fn env_value_fails_closed() {
        assert_eq!(NetworkPolicy::from_env_value(None), NetworkPolicy::Online);
        assert_eq!(
            NetworkPolicy::from_env_value(Some(OsStr::new(""))),
            NetworkPolicy::Online
        );
        assert_eq!(
            NetworkPolicy::from_env_value(Some(OsStr::new("0"))),
            NetworkPolicy::Online
        );
        for value in ["1", "true", "yes", "on", "offline"] {
            assert_eq!(
                NetworkPolicy::from_env_value(Some(OsStr::new(value))),
                NetworkPolicy::Offline,
                "{value}"
            );
        }
    }

    #[test]
    fn offline_allows_only_loopback_hosts() {
        let offline = NetworkPolicy::Offline;
        for local in [
            "http://127.0.0.1:8080/v2/x",
            "http://127.1.2.3/",
            "http://localhost:1234/",
            "http://LOCALHOST/",
            "http://[::1]:9000/",
        ] {
            assert_eq!(offline.check(&url(local)), Ok(()), "{local}");
        }
        for remote in [
            "https://run.googleapis.com/v2/projects",
            "https://firebasehosting.googleapis.com/v1beta1/sites",
            "http://10.0.0.1/",
            "http://localhost.example.com/",
            "http://[2001:db8::1]/",
        ] {
            assert!(
                matches!(offline.check(&url(remote)), Err(PortError::Offline { .. })),
                "{remote}"
            );
        }
        assert_eq!(
            offline.check(&url("https://run.googleapis.com/v2/x")),
            Err(PortError::Offline {
                host: "run.googleapis.com".into()
            })
        );
        assert_eq!(
            NetworkPolicy::Online.check(&url("https://run.googleapis.com/")),
            Ok(())
        );
    }

    #[test]
    fn remote_hosts_of_token_sources_are_refused_offline() {
        assert!(matches!(
            NetworkPolicy::Offline.check_remote("oauth2.googleapis.com"),
            Err(PortError::Offline { .. })
        ));
        assert_eq!(
            NetworkPolicy::Online.check_remote("oauth2.googleapis.com"),
            Ok(())
        );
    }
}
