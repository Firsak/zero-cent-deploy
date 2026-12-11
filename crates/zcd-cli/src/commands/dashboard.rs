//! `zcd dashboard`: the local read-only dashboard (`zcd_dashboard`) over the Google adapters.
//!
//! * Listens on `127.0.0.1` on a free port, prints the URL and serves until Ctrl-C. The URL
//!   carries a token drawn for this run (32 bytes from the operating system's random source); this line is the only
//!   place it is printed. Requests without it, or without the cookie it turns into, get 403.
//! * The user's credentials, exactly as every other command: the token chain over ADC, with the
//!   same `GOOGLE_APPLICATION_CREDENTIALS` policy; no service-account key of its own.
//! * One HTTP client per zcd project, with that project as the quota project, so the projects
//!   of a page are read at once; the project search runs without one. Clients and adapters are
//!   kept for the next page.
//! * Neon only with a key (`NEON_API_KEY`, else the one `zcd neon login` stored); Firestore
//!   databases always, with the apps that use them.

use std::collections::BTreeMap;
use std::io::{self, Write as _};
use std::sync::{Arc, Mutex, PoisonError};

use zcd_core::audit::{AuditPorts, LocalFacts};
use zcd_core::ports::{FirestoreApi, NeonApi, PortError, ProjectId, TokenSource};
use zcd_dashboard::{AccessToken, Backend, Reads};
use zcd_ext::{NeonKey, NeonRest};
use zcd_gcp::auth::{CREDENTIALS_ENV, GITHUB_ACTIONS_ENV};
use zcd_gcp::{GcpClient, NetworkPolicy};

use crate::commands::audit::Apis;
use crate::commands::init::{bootstrap_client, local_dist_sha256};

/// What the audit knows of this machine: no repository (the dashboard audits every project),
/// only the zcd binary and the credentials variable, as `zcd audit` reads them.
pub fn machine_facts() -> LocalFacts {
    let dist = local_dist_sha256();
    LocalFacts {
        zcd_version: env!("CARGO_PKG_VERSION").to_owned(),
        zcd_sha256: dist.clone().ok().flatten(),
        zcd_dist_error: dist.err(),
        credentials_env: std::env::var_os(CREDENTIALS_ENV)
            .map(|value| value.to_string_lossy().into_owned()),
        github_actions: std::env::var_os(GITHUB_ACTIONS_ENV).is_some_and(|value| value == "true"),
        ..LocalFacts::default()
    }
}

/// The Google adapters behind the dashboard.
pub struct GoogleBackend {
    tokens: Arc<dyn TokenSource>,
    network: NetworkPolicy,
    /// Adapters over the client without a quota project.
    search: Arc<Apis>,
    /// Adapters per project, each over a client with that project as its quota project.
    projects: Mutex<BTreeMap<ProjectId, Arc<Apis>>>,
    neon: Option<Arc<NeonRest>>,
    local: LocalFacts,
}

impl GoogleBackend {
    /// Adapters over `tokens`; `search` is the client without a quota project.
    pub fn new(
        tokens: Arc<dyn TokenSource>,
        search: &Arc<GcpClient>,
        network: NetworkPolicy,
        neon_key: Option<NeonKey>,
        local: LocalFacts,
    ) -> Result<Self, PortError> {
        Ok(Self {
            tokens,
            network,
            search: Arc::new(Apis::unbound(search, network)?),
            projects: Mutex::new(BTreeMap::new()),
            neon: neon_key
                .map(|key| NeonRest::production(key, network).map(Arc::new))
                .transpose()?,
            local,
        })
    }

    fn reads(&self, apis: Arc<Apis>) -> Box<dyn Reads> {
        Box::new(GoogleReads {
            apis,
            neon: self.neon.clone(),
        })
    }
}

impl Backend for GoogleBackend {
    fn search(&self) -> Result<Box<dyn Reads>, String> {
        Ok(self.reads(Arc::clone(&self.search)))
    }

    fn project(&self, project: &ProjectId) -> Result<Box<dyn Reads>, String> {
        let mut projects = self.projects.lock().unwrap_or_else(PoisonError::into_inner);
        let apis = match projects.get(project) {
            Some(apis) => Arc::clone(apis),
            None => {
                let built = GcpClient::builder(Arc::clone(&self.tokens), project.clone())
                    .network(self.network)
                    .build()
                    .and_then(|client| Apis::new(&Arc::new(client), project, self.network))
                    .map_err(|err| format!("cannot set up the adapters: {err}"))?;
                let apis = Arc::new(built);
                projects.insert(project.clone(), Arc::clone(&apis));
                apis
            }
        };
        drop(projects);
        Ok(self.reads(apis))
    }

    fn local_facts(&self) -> LocalFacts {
        self.local.clone()
    }
}

struct GoogleReads {
    apis: Arc<Apis>,
    neon: Option<Arc<NeonRest>>,
}

impl Reads for GoogleReads {
    fn ports(&self) -> AuditPorts<'_> {
        self.apis.ports()
    }

    fn firestore(&self) -> Option<&dyn FirestoreApi> {
        Some(self.apis.firestore())
    }

    fn neon(&self) -> Option<&dyn NeonApi> {
        self.neon.as_deref().map(|neon| neon as &dyn NeonApi)
    }
}

/// `zcd dashboard`: serves until Ctrl-C.
pub async fn run(network: NetworkPolicy) -> Result<(), String> {
    let (tokens, search) = bootstrap_client(network).map_err(|err| err.to_string())?;
    let backend = GoogleBackend::new(
        tokens,
        &search,
        network,
        crate::commands::neon::listing_key(network, None).await,
        machine_facts(),
    )
    .map_err(|err| err.to_string())?;
    let listener = zcd_dashboard::bind_local()
        .await
        .map_err(|err| format!("cannot listen on 127.0.0.1: {err}"))?;
    let port = listener
        .local_addr()
        .map_err(|err| format!("cannot read the listening port: {err}"))?
        .port();
    let token = AccessToken::generate().map_err(|err| {
        format!("no random bytes for the dashboard's token from the operating system: {err}")
    })?;
    let mut stdout = io::stdout();
    let _ = writeln!(
        stdout,
        "zcd dashboard: {} (read-only; a page served by this zcd on this computer: open the URL \
         in a browser here, it carries this run's token; Ctrl-C stops it)",
        zcd_dashboard::url(port, &token)
    );
    let _ = stdout.flush();
    zcd_dashboard::serve(listener, Arc::new(backend), token, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
    .map_err(|err| format!("the dashboard stopped: {err}"))
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use zcd_testkit::{FAKE_TOKEN, StaticTokenSource};

    use super::*;

    fn offline_backend() -> GoogleBackend {
        let network = NetworkPolicy::Offline;
        let tokens: Arc<dyn TokenSource> = Arc::new(StaticTokenSource::new(FAKE_TOKEN));
        let search = Arc::new(
            GcpClient::bootstrap_builder(Arc::clone(&tokens))
                .network(network)
                .build()
                .expect("client"),
        );
        GoogleBackend::new(tokens, &search, network, None, machine_facts()).expect("backend")
    }

    #[test]
    fn the_real_backend_lists_firestore_and_neon_only_with_a_key() {
        let backend = offline_backend();
        let search = backend.search().expect("reads");
        assert!(search.firestore().is_some());
        assert!(search.neon().is_none());
        let project = ProjectId::parse("zcd-home-4f2a1c").expect("id");
        let first = backend.project(&project).expect("reads");
        assert!(first.neon().is_none());
        assert_eq!(backend.projects.lock().expect("lock").len(), 1);
        backend.project(&project).expect("reads again");
        assert_eq!(backend.projects.lock().expect("lock").len(), 1, "kept");
        assert_eq!(backend.local_facts().zcd_version, env!("CARGO_PKG_VERSION"));
    }

    /// One HTTP/1.1 GET over a socket with the run's cookie; the whole answer.
    async fn request(port: u16, path: &str, token: &AccessToken) -> io::Result<String> {
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {}={}\r\n\
             Connection: close\r\n\r\n",
            zcd_dashboard::COOKIE,
            token.expose()
        );
        stream.write_all(request.as_bytes()).await?;
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await?;
        Ok(answer)
    }

    /// [`request`] to the running server, which must answer.
    async fn get(port: u16, path: &str, token: &AccessToken) -> String {
        request(port, path, token).await.expect("an answer")
    }

    #[tokio::test]
    async fn the_server_starts_on_loopback_serves_offline_and_stops() {
        let listener = zcd_dashboard::bind_local().await.expect("bind");
        let port = listener.local_addr().expect("address").port();
        let token = AccessToken::generate().expect("random");
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(zcd_dashboard::serve(
            listener,
            Arc::new(offline_backend()),
            token.clone(),
            async {
                let _ = stopped.await;
            },
        ));
        // Another run's token is refused.
        let other = AccessToken::generate().expect("random");
        assert!(
            get(port, "/", &other)
                .await
                .starts_with("HTTP/1.1 403 Forbidden\r\n")
        );
        // The shell reads nothing.
        let answer = get(port, "/", &token).await;
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "status line");
        assert!(answer.contains("data-panel=\"/panel/overview/spend\""));
        assert!(answer.contains("cache-control: no-store\r\n"));
        // ZCD_OFFLINE refuses every Google request: the panel still renders, with the reason.
        let answer = get(port, "/panel/overview/spend", &token).await;
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "status line");
        assert!(
            answer.contains("blocked by ZCD_OFFLINE=1"),
            "the reason is shown"
        );
        stop.send(()).expect("stop");
        tokio::time::timeout(std::time::Duration::from_secs(30), server)
            .await
            .expect("the server stops within 30 s")
            .expect("join")
            .expect("served");
        // Nothing serves the dashboard any more: the request is refused, reset or closed
        // without an answer (or times out). Asserting that the connect is refused would race: a
        // child process that another test of this binary starts at this moment holds a copy of
        // the listening socket until it runs its program, so the kernel may still complete the
        // handshake and reset the connection later.
        let after = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            request(port, "/", &token),
        )
        .await;
        if let Ok(Ok(answer)) = &after {
            assert!(
                !answer.starts_with("HTTP/1.1 200"),
                "still served: {answer}"
            );
            assert!(!answer.contains("data-panel="), "still served: {answer}");
        }
    }
}
