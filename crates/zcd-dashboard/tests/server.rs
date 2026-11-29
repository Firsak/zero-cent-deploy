//! The HTTP surface of the shells and the panel fragments: GET and HEAD only, the `Host`
//! allowlist, the fetch-metadata check, the run's token (query once, then the cookie), the
//! security headers (and the CSP hash of the inline script) on every response, and a real
//! listener on 127.0.0.1 that starts and stops.

mod common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::{FakeBackend, HOST, PORT, SHELLS, World, app, cookie, get, panels, send, text, token};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zcd_dashboard::{
    AccessToken, COOKIE, TOKEN_BYTES, bind_local, content_security_policy, serve, url,
};

/// Every route: the shells and the panels.
fn routes() -> Vec<&'static str> {
    SHELLS.iter().copied().chain(panels()).collect()
}

fn assert_secure(response: &Response<Body>) {
    let header = |name: &str| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    };
    assert_eq!(header("cache-control"), "no-store");
    assert_eq!(header("content-security-policy"), content_security_policy());
    assert_eq!(header("x-content-type-options"), "nosniff");
    assert_eq!(header("referrer-policy"), "no-referrer");
    assert_eq!(header("x-frame-options"), "DENY");
}

#[test]
fn the_csp_allows_one_script_by_hash_and_no_inline_or_eval() {
    let csp = content_security_policy();
    assert!(
        csp.starts_with("default-src 'none'; script-src 'sha256-"),
        "{csp}"
    );
    assert!(csp.contains("; connect-src 'self';"), "{csp}");
    assert!(
        csp.contains("; style-src 'unsafe-inline'; img-src data:;"),
        "{csp}"
    );
    let script = csp
        .split("; ")
        .find(|directive| directive.starts_with("script-src"))
        .expect("script-src");
    assert!(!script.contains("unsafe"), "{script}");
}

#[tokio::test]
async fn the_csp_hash_is_the_inline_script_byte_for_byte() {
    let app = app(FakeBackend::new(World::sample()));
    for shell in SHELLS {
        let response = send(&app, get(shell)).await;
        let csp = response.headers()["content-security-policy"]
            .to_str()
            .expect("ascii")
            .to_owned();
        let body = text(response).await;
        let start = body.find("<script>").expect("script") + "<script>".len();
        let end = body[start..].find("</script>").expect("end") + start;
        let script = &body[start..end];
        let hash = STANDARD.encode(Sha256::digest(script.as_bytes()));
        assert!(
            csp.contains(&format!("script-src 'sha256-{hash}';")),
            "{shell}: {csp}"
        );
        // The script builds no HTML of its own: fragments go in as the server sent them.
        assert!(script.contains("slot.innerHTML = html;"));
        assert!(script.contains("line.textContent = "));
    }
}

#[tokio::test]
async fn every_route_is_a_get_with_html_and_the_security_headers() {
    let app = app(FakeBackend::new(World::sample()));
    for route in routes() {
        let response = send(&app, get(route)).await;
        assert_eq!(response.status(), 200, "{route}");
        assert_secure(&response);
        assert_eq!(
            response.headers()["content-type"],
            "text/html; charset=utf-8",
            "{route}"
        );
        // `localhost` with the port is the same dashboard.
        let request = Request::get(route)
            .header("host", format!("LocalHost:{PORT}"))
            .header("cookie", cookie())
            .body(Body::empty())
            .expect("request");
        assert_eq!(send(&app, request).await.status(), 200, "{route}");
        // HEAD answers like GET, without a body.
        let request = Request::head(route)
            .header("host", HOST)
            .header("cookie", cookie())
            .body(Body::empty())
            .expect("request");
        let response = send(&app, request).await;
        assert_eq!(response.status(), 200, "{route}");
        assert_secure(&response);
        assert!(text(response).await.is_empty());
    }
}

#[tokio::test]
async fn other_methods_get_405_and_nothing_is_called() {
    let backend = FakeBackend::new(World::sample());
    let world = Arc::clone(&backend.world);
    let app = app(backend);
    for route in routes()
        .into_iter()
        .chain(["/nope", "/services/x", "/panel/x/y"])
    {
        for method in [
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::PATCH,
            Method::OPTIONS,
            Method::TRACE,
        ] {
            let request = Request::builder()
                .method(method.clone())
                .uri(route)
                .header("host", HOST)
                .body(Body::from("x=1"))
                .expect("request");
            let response = send(&app, request).await;
            assert_eq!(response.status(), 405, "{method} {route}");
            assert_eq!(response.headers()["allow"], "GET, HEAD");
            assert_secure(&response);
        }
    }
    assert!(
        world.inventory.projects.calls().is_empty(),
        "no read at all"
    );
    assert!(world.inventory.run.calls().is_empty());
}

#[tokio::test]
async fn a_foreign_host_gets_403() {
    let app = app(FakeBackend::new(World::sample()));
    let foreign = [
        Some("evil.example".to_owned()),
        Some(format!("evil.example:{PORT}")),
        Some("127.0.0.1".to_owned()),
        Some(format!("127.0.0.1:{}", PORT + 1)),
        Some(format!("0.0.0.0:{PORT}")),
        Some(format!("[::1]:{PORT}")),
        Some(format!("127.0.0.1:{PORT}.evil.example")),
        None,
    ];
    for route in routes() {
        for host in &foreign {
            let mut request = Request::get(route);
            if let Some(host) = host {
                request = request.header("host", host);
            }
            let response = send(&app, request.body(Body::empty()).expect("request")).await;
            assert_eq!(response.status(), 403, "{host:?} {route}");
            assert_secure(&response);
        }
        // Two Host headers, or an absolute target naming another host.
        let request = Request::get(route)
            .header("host", HOST)
            .header("host", "evil.example")
            .body(Body::empty())
            .expect("request");
        assert_eq!(send(&app, request).await.status(), 403, "{route}");
        let request = Request::get(format!("http://evil.example{route}"))
            .header("host", HOST)
            .body(Body::empty())
            .expect("request");
        assert_eq!(send(&app, request).await.status(), 403, "{route}");
        // A foreign host is refused before the method is looked at.
        let request = Request::post(route)
            .header("host", "evil.example")
            .body(Body::empty())
            .expect("request");
        assert_eq!(send(&app, request).await.status(), 403, "{route}");
    }
}

#[tokio::test]
async fn unknown_paths_are_404_with_the_headers() {
    let app = app(FakeBackend::new(World::sample()));
    let response = send(&app, get("/admin")).await;
    assert_eq!(response.status(), 404);
    assert_secure(&response);
}

/// A GET of `route` with the allowed `Host` and the given extra headers.
fn get_with(route: &str, headers: &[(&str, &str)]) -> Request<Body> {
    let mut request = Request::get(route).header("host", HOST);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    request.body(Body::empty()).expect("request")
}

/// Every header value and the body, for "the token is not in this answer".
async fn whole(response: Response<Body>) -> String {
    let mut out = String::new();
    for (name, value) in response.headers() {
        out.push_str(&format!("{name}: {}\n", value.to_str().unwrap_or_default()));
    }
    out + &text(response).await
}

#[tokio::test]
async fn without_the_token_every_route_is_403_and_reads_nothing() {
    let backend = FakeBackend::new(World::sample());
    let world = Arc::clone(&backend.world);
    let app = app(backend);
    let secret = token();
    let wrong = AccessToken::from_bytes([0x43; TOKEN_BYTES]);
    let wrong_cookie = format!("{COOKIE}={}", wrong.expose());
    let other_name = format!("zcd_other={}", secret.expose());
    let prefix = format!("{COOKIE}={}", &secret.expose()[..63]);
    for route in routes().into_iter().chain(["/admin", "/panel/x/y"]) {
        for headers in [
            vec![],
            vec![("cookie", wrong_cookie.as_str())],
            vec![("cookie", other_name.as_str())],
            vec![("cookie", prefix.as_str())],
            vec![("cookie", "zcd_dashboard=")],
        ] {
            let response = send(&app, get_with(route, &headers)).await;
            assert_eq!(response.status(), 403, "{route} {headers:?}");
            assert_secure(&response);
            assert!(response.headers().get("set-cookie").is_none());
            let answer = whole(response).await;
            assert!(answer.contains("open the dashboard at the URL `zcd dashboard` printed"));
            assert!(!answer.contains(secret.expose()), "{answer}");
        }
    }
    assert_eq!(world.calls(), 0, "no read at all");
}

#[tokio::test]
async fn the_cookie_is_accepted_among_other_cookies() {
    let app = app(FakeBackend::new(World::sample()));
    let several = format!("theme=dark; {}; zcd_other=1", cookie());
    let response = send(&app, get_with("/", &[("cookie", several.as_str())])).await;
    assert_eq!(response.status(), 200);
    // Two Cookie headers (HTTP/2 style): the right one counts.
    let request = Request::get("/")
        .header("host", HOST)
        .header("cookie", "theme=dark")
        .header("cookie", cookie())
        .body(Body::empty())
        .expect("request");
    assert_eq!(send(&app, request).await.status(), 200);
}

#[tokio::test]
async fn the_token_sets_the_cookie_and_redirects_without_it() {
    let backend = FakeBackend::new(World::sample());
    let world = Arc::clone(&backend.world);
    let app = app(backend);
    let secret = token();
    let set_cookie = format!(
        "{COOKIE}={}; HttpOnly; SameSite=Strict; Path=/",
        secret.expose()
    );
    for (target, location) in [
        (format!("/?token={}", secret.expose()), "/".to_owned()),
        (
            format!("/services?token={}", secret.expose()),
            "/services".to_owned(),
        ),
        (
            format!("/panel/data/vms?a=1&token={}&b=2", secret.expose()),
            "/panel/data/vms?a=1&b=2".to_owned(),
        ),
        // A path a browser would read as another site goes to the overview instead.
        (
            format!("//evil.example?token={}", secret.expose()),
            "/".to_owned(),
        ),
    ] {
        for method in [Method::GET, Method::HEAD] {
            let request = Request::builder()
                .method(method.clone())
                .uri(&target)
                .header("host", HOST)
                .header("sec-fetch-site", "none")
                .body(Body::empty())
                .expect("request");
            let response = send(&app, request).await;
            assert_eq!(response.status(), 303, "{method} {target}");
            assert_secure(&response);
            assert_eq!(response.headers()["set-cookie"], set_cookie.as_str());
            assert_eq!(response.headers()["location"], location.as_str());
            assert!(text(response).await.is_empty());
        }
    }
    assert_eq!(world.calls(), 0, "the redirect reads nothing");
    // The browser follows the redirect with the cookie: the page itself.
    let response = send(
        &app,
        get_with("/services", &[("cookie", cookie().as_str())]),
    )
    .await;
    assert_eq!(response.status(), 200);
    assert!(response.headers().get("set-cookie").is_none());
}

#[tokio::test]
async fn a_wrong_or_repeated_token_is_403_even_with_the_cookie() {
    let app = app(FakeBackend::new(World::sample()));
    let secret = token();
    let wrong = AccessToken::from_bytes([0x43; TOKEN_BYTES]);
    for target in [
        format!("/?token={}", wrong.expose()),
        "/?token=".to_owned(),
        "/?token".to_owned(),
        format!("/?token={}0", secret.expose()),
        format!("/?token={}", &secret.expose()[..63]),
        format!("/?token={0}&token={0}", secret.expose()),
        format!("/?token={}&token={}", secret.expose(), wrong.expose()),
    ] {
        for headers in [vec![], vec![("cookie", cookie())]] {
            let headers: Vec<(&str, &str)> = headers
                .iter()
                .map(|(name, value)| (*name, value.as_str()))
                .collect();
            let response = send(&app, get_with(&target, &headers)).await;
            assert_eq!(response.status(), 403, "{target} {headers:?}");
            assert!(response.headers().get("set-cookie").is_none());
            assert!(!whole(response).await.contains(secret.expose()));
        }
    }
}

#[tokio::test]
async fn requests_from_another_site_or_port_are_403() {
    let backend = FakeBackend::new(World::sample());
    let world = Arc::clone(&backend.world);
    let app = app(backend);
    let with_token = format!("/?token={}", token().expose());
    for route in routes().into_iter().chain([with_token.as_str()]) {
        for site in ["cross-site", "same-site", "bogus", ""] {
            let response = send(
                &app,
                get_with(
                    route,
                    &[("cookie", cookie().as_str()), ("sec-fetch-site", site)],
                ),
            )
            .await;
            assert_eq!(response.status(), 403, "{site} {route}");
            assert_secure(&response);
            assert!(response.headers().get("set-cookie").is_none());
        }
        // Two values, one of them foreign.
        let request = Request::get(route)
            .header("host", HOST)
            .header("cookie", cookie())
            .header("sec-fetch-site", "same-origin")
            .header("sec-fetch-site", "cross-site")
            .body(Body::empty())
            .expect("request");
        assert_eq!(send(&app, request).await.status(), 403, "{route}");
    }
    assert_eq!(world.calls(), 0, "nothing read for a refused request");
    // The dashboard's own fetches and the person's own navigation pass.
    for site in ["same-origin", "none"] {
        for route in routes() {
            let response = send(
                &app,
                get_with(
                    route,
                    &[("cookie", cookie().as_str()), ("sec-fetch-site", site)],
                ),
            )
            .await;
            assert_eq!(response.status(), 200, "{site} {route}");
        }
    }
}

#[tokio::test]
async fn no_answer_but_the_redirect_contains_the_token() {
    let app = app(FakeBackend::new(World::sample()));
    let secret = token();
    for route in routes().into_iter().chain(["/admin"]) {
        let answer = whole(send(&app, get(route)).await).await;
        assert!(!answer.contains(secret.expose()), "{route}");
    }
    // The shells' script fetches its panels from the same origin with credentials, so the
    // cookie goes with every fetch.
    let body = text(send(&app, get("/")).await).await;
    assert!(body.contains(r#"credentials: "same-origin""#));
}

/// One HTTP/1.1 request over a socket; the whole answer as text.
async fn raw(port: u16, request: &str) -> String {
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    stream.write_all(request.as_bytes()).await.expect("write");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.expect("read");
    answer
}

#[tokio::test]
async fn the_server_listens_on_loopback_and_stops_on_shutdown() {
    let listener = bind_local().await.expect("bind");
    let address = listener.local_addr().expect("address");
    assert!(address.ip().is_loopback());
    let port = address.port();
    assert_ne!(port, 0);
    let secret = AccessToken::from_bytes([9; TOKEN_BYTES]);
    assert_eq!(
        url(port, &secret),
        format!("http://127.0.0.1:{port}/?token={}", secret.expose())
    );
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve(
        listener,
        Arc::new(FakeBackend::new(World::sample())),
        secret.clone(),
        async {
            let _ = stopped.await;
        },
    ));
    // The printed URL: the cookie and a redirect to the overview.
    let opened = format!("/?token={}", secret.expose());
    let answer = raw(
        port,
        &format!("GET {opened} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(answer.starts_with("HTTP/1.1 303 See Other\r\n"), "{answer}");
    assert!(answer.contains("\r\nlocation: /\r\n"), "{answer}");
    let set_cookie = format!(
        "\r\nset-cookie: {COOKIE}={}; HttpOnly; SameSite=Strict; Path=/\r\n",
        secret.expose()
    );
    assert!(answer.contains(&set_cookie), "{answer}");
    // Without the cookie: 403.
    let answer = raw(
        port,
        &format!("GET /data HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(answer.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{answer}");
    let request = |path: &str| {
        format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {COOKIE}={}\r\n\
             Connection: close\r\n\r\n",
            secret.expose()
        )
    };
    let answer = raw(port, &request("/data")).await;
    assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
    assert!(answer.contains("data-panel=\"/panel/data/vms\""));
    let answer = raw(port, &request("/panel/data/vms")).await;
    assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
    assert!(answer.contains("<td>pg-micro</td>"));
    let answer = raw(
        port,
        "GET / HTTP/1.1\r\nHost: attacker.example\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(answer.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{answer}");
    stop.send(()).expect("stop");
    server.await.expect("join").expect("served");
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_err(),
        "the port is closed"
    );
}

#[tokio::test]
async fn a_listener_on_another_interface_is_refused() {
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", 0))
        .await
        .expect("bind");
    let err = serve(
        listener,
        Arc::new(FakeBackend::new(World::sample())),
        token(),
        async {},
    )
    .await
    .expect_err("refused");
    assert!(err.to_string().contains("only on 127.0.0.1"), "{err}");
}
