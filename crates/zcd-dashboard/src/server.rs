//! The HTTP server: the four screen shells and the panel fragments, GET only, behind a `Host`
//! allowlist, the fetch-metadata check and the run's token, with security headers on every
//! response.

use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, LazyLock};

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

use crate::backend::Backend;
use crate::html::{SCRIPT, Screen};
use crate::load::Reader;
use crate::screens::{self, PanelId};
use crate::token::{AccessToken, COOKIE, QUERY};

static CSP: LazyLock<String> = LazyLock::new(|| {
    let hash = STANDARD.encode(Sha256::digest(SCRIPT.as_bytes()));
    format!(
        "default-src 'none'; script-src 'sha256-{hash}'; connect-src 'self'; \
         style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; \
         frame-ancestors 'none'"
    )
});

/// The `Content-Security-Policy` of every response: the inline script by its sha256, fetches
/// to the dashboard itself, inline styles and `data:` images; nothing else (no other script,
/// no frame, no form, no other origin).
pub fn content_security_policy() -> &'static str {
    &CSP
}

#[derive(Clone)]
struct AppState {
    reader: Arc<Reader>,
    /// `127.0.0.1:<port>` and `localhost:<port>`.
    hosts: Arc<[String; 2]>,
    /// The secret of this run: in the printed URL once, then in the cookie.
    token: Arc<AccessToken>,
}

/// The dashboard's URL for a listener on `port`, with the run's token: the one place the token
/// is shown.
pub fn url(port: u16, token: &AccessToken) -> String {
    format!("http://127.0.0.1:{port}/?{QUERY}={}", token.expose())
}

/// A listener on `127.0.0.1` with a free port the system picks.
pub async fn bind_local() -> io::Result<TcpListener> {
    TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await
}

/// The dashboard of one listener: the shared reads and the routes.
pub struct Dashboard {
    state: AppState,
}

impl Dashboard {
    /// The dashboard for a listener on `port` (the `Host` allowlist names it) that answers only
    /// requests with `token`. Nothing is read until [`Dashboard::prefetch`] or the first request.
    pub fn new(backend: Arc<dyn Backend>, port: u16, token: AccessToken) -> Self {
        Self {
            state: AppState {
                reader: Reader::new(backend),
                hosts: Arc::new([format!("127.0.0.1:{port}"), format!("localhost:{port}")]),
                token: Arc::new(token),
            },
        }
    }

    /// Starts reading everything once in the background (the project list, the inventory,
    /// every project's audit, the Cloud Monitoring values), so the first page shows data at
    /// once. Nothing else reads without a request.
    pub fn prefetch(&self) -> tokio::task::JoinHandle<()> {
        let reader = Arc::clone(&self.state.reader);
        tokio::spawn(async move { reader.prefetch().await })
    }

    /// The routes.
    pub fn router(&self) -> Router {
        let mut router = Router::new();
        for screen in Screen::ALL {
            router = router.route(
                screen.path(),
                get(move |State(state): State<AppState>| async move {
                    let backend = state.reader.backend();
                    Html(screens::shell(screen, backend.now(), &backend.time_zone()))
                }),
            );
        }
        for panel in PanelId::ALL {
            router = router.route(
                panel.path(),
                get(
                    move |State(state): State<AppState>, headers: HeaderMap| async move {
                        let fragment = screens::fragment(&state.reader, panel).await;
                        // A browser that opens the link itself (no JavaScript) gets a whole page.
                        let document = headers
                            .get("sec-fetch-dest")
                            .is_some_and(|value| value.as_bytes() == b"document");
                        if document {
                            let backend = state.reader.backend();
                            Html(screens::standalone(
                                panel,
                                backend.now(),
                                &backend.time_zone(),
                                &fragment,
                            ))
                        } else {
                            Html(fragment)
                        }
                    },
                ),
            );
        }
        router
            .fallback(not_found)
            .layer(middleware::from_fn_with_state(self.state.clone(), protect))
            .with_state(self.state.clone())
    }
}

/// The routes, for a listener on `port` and `token`, without the prefetch.
pub fn router(backend: Arc<dyn Backend>, port: u16, token: AccessToken) -> Router {
    Dashboard::new(backend, port, token).router()
}

/// Serves the dashboard on `listener` (which must be on a loopback address) to requests with
/// `token` until `shutdown` completes. The prefetch starts as soon as the listener is checked.
pub async fn serve(
    listener: TcpListener,
    backend: Arc<dyn Backend>,
    token: AccessToken,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    let address = listener.local_addr()?;
    if !address.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("the dashboard listens only on 127.0.0.1, not on {address}"),
        ));
    }
    let dashboard = Dashboard::new(backend, address.port(), token);
    let prefetch = dashboard.prefetch();
    let served = axum::serve(listener, dashboard.router())
        .with_graceful_shutdown(shutdown)
        .await;
    // Reads still running end with the process; nothing waits for them.
    prefetch.abort();
    served
}

/// Exactly one `Host` header from the allowlist, and an absolute request target (if any) with
/// the same authority.
fn host_allowed(hosts: &[String; 2], request: &Request) -> bool {
    let mut values = request.headers().get_all(header::HOST).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return false;
    };
    let allowed = |host: &str| {
        hosts
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(host))
    };
    let Ok(host) = value.to_str() else {
        return false;
    };
    allowed(host)
        && request
            .uri()
            .authority()
            .is_none_or(|authority| allowed(authority.as_str()))
}

fn secure(headers: &mut HeaderMap) {
    let pairs: [(HeaderName, &'static str); 6] = [
        (header::CACHE_CONTROL, "no-store"),
        (header::CONTENT_SECURITY_POLICY, content_security_policy()),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (
            HeaderName::from_static("cross-origin-resource-policy"),
            "same-origin",
        ),
    ];
    for (name, value) in pairs {
        headers.insert(name, HeaderValue::from_static(value));
    }
}

/// `Sec-Fetch-Site` is absent (an older client) or says the request comes from the dashboard's
/// own pages (`same-origin`) or from the person (`none`: the address bar, a bookmark, the link in
/// the terminal). Another site, or another port of this machine (`same-site`), is refused.
fn fetch_site_allowed(request: &Request) -> bool {
    request
        .headers()
        .get_all("sec-fetch-site")
        .iter()
        .all(|value| matches!(value.as_bytes(), b"same-origin" | b"none"))
}

/// What the run's token says about a request.
enum Access {
    /// The cookie carries the token.
    Granted,
    /// The query carries the token: set the cookie and send the browser to `location`, the
    /// same path and query without the token.
    Redeem { location: String },
    /// No token, or a wrong one.
    Denied,
}

/// Checks the `token` query parameter first (a wrong one is refused even with a good cookie),
/// then the cookie.
fn access(token: &AccessToken, request: &Request) -> Access {
    let uri = request.uri();
    if let Some(query) = uri.query() {
        let (tokens, rest): (Vec<&str>, Vec<&str>) = query
            .split('&')
            .filter(|pair| !pair.is_empty())
            .partition(|pair| pair.split_once('=').map_or(*pair, |(name, _)| name) == QUERY);
        if !tokens.is_empty() {
            let redeemed = tokens.len() == 1
                && tokens[0]
                    .split_once('=')
                    .is_some_and(|(_, value)| token.matches(value.as_bytes()));
            if !redeemed {
                return Access::Denied;
            }
            // Never `//host` or `/\host`: a browser reads those as another site.
            let path = uri.path();
            let mut location = if path.starts_with("//") || path.starts_with("/\\") {
                "/".to_owned()
            } else {
                path.to_owned()
            };
            if !rest.is_empty() {
                location.push('?');
                location.push_str(&rest.join("&"));
            }
            return Access::Redeem { location };
        }
    }
    let cookie = request
        .headers()
        .get_all(header::COOKIE)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b';'))
        .filter_map(|pair| {
            let pair = pair.trim_ascii();
            let at = pair.iter().position(|byte| *byte == b'=')?;
            (&pair[..at] == COOKIE.as_bytes()).then(|| &pair[at + 1..])
        })
        .any(|value| token.matches(value));
    if cookie {
        Access::Granted
    } else {
        Access::Denied
    }
}

/// `303 See Other` to `location` with the run's cookie: `HttpOnly` (no script reads it),
/// `SameSite=Strict` (no other site's page sends it), the whole dashboard (`Path=/`), for as
/// long as the browser runs.
fn redeem(token: &AccessToken, location: &str) -> Response {
    let mut response = StatusCode::SEE_OTHER.into_response();
    let cookie = format!(
        "{COOKIE}={}; HttpOnly; SameSite=Strict; Path=/",
        token.expose()
    );
    if let (Ok(cookie), Ok(location)) = (
        HeaderValue::from_str(&cookie),
        HeaderValue::from_str(location),
    ) {
        response.headers_mut().insert(header::SET_COOKIE, cookie);
        response.headers_mut().insert(header::LOCATION, location);
        response
    } else {
        (StatusCode::BAD_REQUEST, "bad request\n").into_response()
    }
}

/// The allowlist, the methods, the fetch metadata and the token, before every route; the
/// headers after it.
async fn protect(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let mut response = if !host_allowed(&state.hosts, &request) {
        (
            StatusCode::FORBIDDEN,
            "forbidden: open the dashboard at the 127.0.0.1 URL zcd printed\n",
        )
            .into_response()
    } else if request.method() != Method::GET && request.method() != Method::HEAD {
        let mut response = (
            StatusCode::METHOD_NOT_ALLOWED,
            "method not allowed: the dashboard only reads\n",
        )
            .into_response();
        response
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        response
    } else if !fetch_site_allowed(&request) {
        (
            StatusCode::FORBIDDEN,
            "forbidden: the dashboard answers only its own pages and links you open yourself\n",
        )
            .into_response()
    } else {
        match access(&state.token, &request) {
            Access::Granted => next.run(request).await,
            Access::Redeem { location } => redeem(&state.token, &location),
            Access::Denied => (
                StatusCode::FORBIDDEN,
                "forbidden: open the dashboard at the URL `zcd dashboard` printed; it carries \
                 this run's token\n",
            )
                .into_response(),
        }
    };
    secure(response.headers_mut());
    response
}

async fn not_found() -> (StatusCode, &'static str) {
    (
        StatusCode::NOT_FOUND,
        "not found: the dashboard has /, /services, /data, /warnings and their panels\n",
    )
}
