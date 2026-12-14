//! The maintenance filter: its nginx config and entrypoint script (snapshots; the script runs
//! under `sh` with stand-ins for `envsubst` and `nginx`), the image sources and tag, the filter
//! container and the app's revision with and without it, the own page's secret, and the choices
//! when the filter is left out or does not start. `e2e/maintenance-filter.sh` runs the same
//! files in docker against a toy app.

use std::collections::BTreeSet;
use std::time::UNIX_EPOCH;

use zcd_core::manifest::MAINTENANCE_PAGE_MAX_BYTES;
use zcd_core::ports::{
    ArApi, DockerImage, EnvValue, EnvVar, FILTER_CONTAINER, FILTER_CPU, FILTER_MEMORY, Ingress,
    Labels, NewService, Principal, ProjectId, RepositoryName, RevisionTemplate, RunApi,
    SecretValue, SecretVersionName, SecretVersionState, ServiceName, ServiceScalingWrite,
};
use zcd_core::reconcile::graduate::filter::{
    ALTERNATE_FILTER_PORT, BUILT_IN_PAGE, DEFAULT_FILTER_PORT, ENV_ALLOW, ENV_APP_PORT,
    ENV_FILTER_PORT, ENV_MAINTENANCE, FILTER_BASE_IMAGE, FILTER_CONF_TEMPLATE, FILTER_DOCKERFILE,
    FILTER_ENTRYPOINT_SCRIPT, FILTER_PACKAGE, Fallback, FilterError, FilterOff, FilterSources,
    PAGE_MOUNT_DIR, PAGE_SECRET, PAGE_SHA256_ANNOTATION, PAGE_VERSION_ANNOTATION, PageSecretState,
    after_failed_revision, allow_env, choose, ensure_filter_image, ensure_page_secret,
    filter_image, filter_port, filter_sidecar, page_secret, page_secret_state, page_value,
    page_volume, pinned_image, with_filter, without_filter,
};
use zcd_core::reconcile::graduate::progress::Maintenance;
use zcd_testkit::{FakeAr, FakeImageBuilder, FakeRun, FakeSecrets, SecretsCall, block_on};

const APP_IMAGE: &str = "europe-west1-docker.pkg.dev/zcd-blog-4f2a1c/zcd-apps/blog@sha256:\
                         aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const FILTER_IMAGE: &str = "us-central1-docker.pkg.dev/zcd-blog-4f2a1c/zcd-system/maintenance@sha256:\
                            dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

fn project() -> ProjectId {
    ProjectId::parse("zcd-blog-4f2a1c").expect("project")
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

fn app_template(port: u16) -> RevisionTemplate {
    RevisionTemplate {
        revision: Some("blog-r1".into()),
        image: APP_IMAGE.into(),
        port,
        memory: "512Mi".into(),
        cpu: 1,
        min_instances: 0,
        max_instances: 3,
        concurrency: None,
        request_timeout: None,
        service_account: "zcd-run-blog@zcd-blog-4f2a1c.iam.gserviceaccount.com".into(),
        env: vec![EnvVar {
            name: "APP_MODE".into(),
            value: EnvValue::Literal("prod".into()),
        }],
        labels: Labels::new(),
        vpc_egress: None,
        cloudsql_instances: Vec::new(),
        sidecars: Vec::new(),
    }
}

fn env_value<'a>(env: &'a [EnvVar], name: &str) -> Option<&'a str> {
    env.iter()
        .find(|var| var.name == name)
        .map(|var| match &var.value {
            EnvValue::Literal(value) => value.as_str(),
            _ => "<secret>",
        })
}

// --- the config and the entrypoint script ---

#[test]
fn config_snapshot() {
    insta::assert_snapshot!("maintenance_filter_conf", FILTER_CONF_TEMPLATE);
}

/// Everything the config must do, each as its directive.
#[test]
fn config_carries_every_rule_of_the_filter() {
    for directive in [
        "worker_processes 1;",
        "events { worker_connections 4096; }",
        "listen ${ZCD_FILTER_PORT};",
        "proxy_pass http://127.0.0.1:${ZCD_APP_PORT};",
        "proxy_http_version 1.1;",
        "proxy_set_header Host $host;",
        "proxy_set_header Upgrade $http_upgrade;",
        "proxy_set_header Connection $connection_upgrade;",
        "map $http_upgrade $connection_upgrade { default upgrade; \"\" close; }",
        "proxy_request_buffering off;",
        "proxy_buffering off;",
        "proxy_buffer_size 64k;",
        "proxy_buffers 8 64k;",
        "proxy_read_timeout 3600s;",
        "proxy_send_timeout 3600s;",
        "client_max_body_size 0;",
        "underscores_in_headers on;",
        "large_client_header_buffers 8 64k;",
        "map \"$request_method $uri\" $zcd_allowed {",
        "\"~^(GET|HEAD|OPTIONS) \"  1;",
        "include /tmp/zcd/allow.map;",
        // An allowed write whose raw path nginx normalizes differently than the app may read it.
        "map \"$request_uri \" $zcd_raw_plain {",
        r#""~*^[^? ]*(%2f|%5c|%2e|\\\\|;)"  0;"#,
        r#""~^[^? ]*/\.\.?[/? ]"            0;"#,
        "map \"$request_method $zcd_allowed$zcd_raw_plain\" $zcd_pass {",
        "\"POST 11\"                1;",
        "\"DELETE 11\"              1;",
        "map $http_accept $zcd_page { default json; \"~*text/html\" html; }",
        "error_page 503 @maint;",
        "if ($zcd_pass = 0) { return 503; }",
        "proxy_method GET;",
        "proxy_pass http://unix:/tmp/zcd/page.sock:/$zcd_page;",
        "add_header Retry-After 300 always;",
        "location @e502 { add_header Cache-Control no-store always; return 502",
        "location @e504 { add_header Cache-Control no-store always; return 504",
        "listen unix:/tmp/zcd/page.sock;",
        "alias /zcd/page/page.html;",
        "return 200 '{\"error\":\"maintenance\"}';",
    ] {
        assert!(
            FILTER_CONF_TEMPLATE.contains(directive),
            "missing: {directive}"
        );
    }
    // The 503 keeps its status (`error_page` without `=`) and is never cached.
    assert!(!FILTER_CONF_TEMPLATE.contains("error_page 503 ="));
    assert_eq!(
        FILTER_CONF_TEMPLATE
            .matches("add_header Cache-Control no-store always;")
            .count(),
        3
    );
    // The app's own 5xx pass as they are.
    assert!(!FILTER_CONF_TEMPLATE.contains("proxy_intercept_errors on"));
}

/// envsubst gets an explicit list of exactly the two port variables, the only `${…}` of the
/// config; nginx's own variables (`$uri`, `$host`, `$http_*`) are never in it.
#[test]
fn envsubst_touches_only_the_two_port_variables() {
    let call = FILTER_ENTRYPOINT_SCRIPT
        .lines()
        .find(|line| line.trim_start().starts_with("envsubst "))
        .expect("an envsubst call");
    assert_eq!(
        call.trim(),
        "envsubst '${ZCD_FILTER_PORT} ${ZCD_APP_PORT}' <\"$template\" >\"$out/nginx.conf\""
    );
    let placeholders: BTreeSet<&str> = FILTER_CONF_TEMPLATE
        .match_indices("${")
        .map(|(at, _)| {
            let rest = &FILTER_CONF_TEMPLATE[at..];
            &rest[..=rest.find('}').expect("closed")]
        })
        .collect();
    assert_eq!(
        placeholders,
        BTreeSet::from(["${ZCD_APP_PORT}", "${ZCD_FILTER_PORT}"])
    );
    // Every other `$` names an nginx variable in lower case, which the list does not name.
    let nginx_variables: BTreeSet<String> = FILTER_CONF_TEMPLATE
        .match_indices('$')
        .filter(|(at, _)| !FILTER_CONF_TEMPLATE[*at..].starts_with("${"))
        .map(|(at, _)| {
            FILTER_CONF_TEMPLATE[at + 1..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect()
        })
        .collect();
    assert!(
        nginx_variables
            .iter()
            .all(|name| !name.is_empty() && name.chars().all(|c| !c.is_ascii_uppercase())),
        "{nginx_variables:?}"
    );
    for name in [
        "uri",
        "host",
        "http_upgrade",
        "http_accept",
        "request_method",
    ] {
        assert!(nginx_variables.contains(name), "{name}");
    }
}

#[test]
fn dockerfile_pins_the_base_and_matches_the_script_paths() {
    let from = FILTER_DOCKERFILE
        .lines()
        .find(|line| line.starts_with("FROM "))
        .expect("FROM");
    assert_eq!(from, format!("FROM {FILTER_BASE_IMAGE}"));
    let (_, digest) = FILTER_BASE_IMAGE.split_once("@sha256:").expect("pinned");
    assert!(digest.len() == 64 && digest.chars().all(|c| c.is_ascii_hexdigit()));
    for line in [
        "COPY zcd-maintenance.conf /etc/zcd/zcd-maintenance.conf",
        "COPY --chmod=0755 41-zcd-maintenance.sh /docker-entrypoint.d/41-zcd-maintenance.sh",
        "COPY --chmod=0644 zcd-maintenance.html /zcd/page/page.html",
        r#"CMD ["nginx", "-c", "/tmp/zcd/nginx.conf", "-g", "daemon off;"]"#,
    ] {
        assert!(FILTER_DOCKERFILE.lines().any(|l| l == line), "{line}");
    }
    // The script's defaults are where the image puts the template and nginx reads the result.
    assert!(FILTER_ENTRYPOINT_SCRIPT.contains("out=${1:-/tmp/zcd}"));
    assert!(FILTER_ENTRYPOINT_SCRIPT.contains("template=${2:-/etc/zcd/zcd-maintenance.conf}"));
    assert!(FILTER_ENTRYPOINT_SCRIPT.contains("nginx -t -q -c \"$out/nginx.conf\""));
    assert!(BUILT_IN_PAGE.contains("<html lang=\"en\">"));
    assert!(BUILT_IN_PAGE.contains("Maintenance in progress"));
}

/// The entrypoint script as the image runs it, with stand-ins for `envsubst` and `nginx` that
/// record their arguments.
#[cfg(unix)]
#[allow(clippy::disallowed_methods, clippy::disallowed_types)]
mod script {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::{Command, Output};

    use super::*;

    pub(super) struct Run {
        pub output: Output,
        pub allow_map: Option<String>,
        pub envsubst_args: Option<String>,
        pub nginx_args: Option<String>,
        pub conf: Option<String>,
    }

    fn stub(dir: &Path, name: &str, body: &str) {
        let path = dir.join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("stub");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    pub(super) fn run(env: &[(&str, &str)]) -> Run {
        let dir = tempfile::tempdir().expect("tempdir");
        let bin = dir.path().join("bin");
        let out = dir.path().join("out");
        fs::create_dir(&bin).expect("bin");
        stub(
            &bin,
            "envsubst",
            "printf '%s\\n' \"$1\" >\"$STUB_LOG/envsubst.args\"\ncat",
        );
        stub(
            &bin,
            "nginx",
            "printf '%s\\n' \"$*\" >\"$STUB_LOG/nginx.args\"",
        );
        let script = dir.path().join("41-zcd-maintenance.sh");
        fs::write(&script, FILTER_ENTRYPOINT_SCRIPT).expect("script");
        let template = dir.path().join("zcd-maintenance.conf");
        fs::write(&template, FILTER_CONF_TEMPLATE).expect("template");
        let path = format!(
            "{}:{}",
            bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let mut command = Command::new("sh");
        command
            .arg(&script)
            .arg(&out)
            .arg(&template)
            .env_clear()
            .env("PATH", path)
            .env("STUB_LOG", dir.path());
        for (name, value) in env {
            command.env(name, value);
        }
        let output = command.output().expect("sh");
        let read = |path: &Path| fs::read_to_string(path).ok();
        Run {
            output,
            allow_map: read(&out.join("allow.map")),
            envsubst_args: read(&dir.path().join("envsubst.args")),
            nginx_args: read(&dir.path().join("nginx.args")),
            conf: read(&out.join("nginx.conf")),
        }
    }
}

#[cfg(unix)]
#[test]
fn entrypoint_writes_the_allow_map_and_checks_the_config() {
    let allow = allow_env(&strings(&[
        "POST /api/search",
        "POST /api/query/*",
        "PUT /v1.0/items/*",
        "DELETE /*",
        "PATCH /",
    ]))
    .expect("valid");
    let run = script::run(&[
        (ENV_FILTER_PORT, "8080"),
        (ENV_APP_PORT, "3000"),
        (ENV_ALLOW, &allow),
    ]);
    assert!(run.output.status.success(), "{:?}", run.output);
    insta::assert_snapshot!(
        "maintenance_filter_allow_map",
        run.allow_map.expect("allow.map")
    );
    assert_eq!(
        run.envsubst_args.as_deref(),
        Some("${ZCD_FILTER_PORT} ${ZCD_APP_PORT}\n")
    );
    assert!(
        run.nginx_args
            .as_deref()
            .is_some_and(|args| args.starts_with("-t -q -c ") && args.ends_with("/nginx.conf\n")),
        "{:?}",
        run.nginx_args
    );
    assert_eq!(run.conf.as_deref(), Some(FILTER_CONF_TEMPLATE));

    // No list: an empty map, nothing but reads pass.
    let run = script::run(&[(ENV_FILTER_PORT, "8081"), (ENV_APP_PORT, "8080")]);
    assert!(run.output.status.success(), "{:?}", run.output);
    assert_eq!(run.allow_map.as_deref(), Some(""));
}

/// Anything but a method and a safe path stops the start, before a config exists; so do ports
/// that are not numbers or are equal.
#[cfg(unix)]
#[test]
fn entrypoint_refuses_what_must_not_reach_nginx() {
    for allow in [
        "POST /a;b",
        "POST /$host",
        "POST /a\"b",
        "POST /a b",
        "GET /x",
        "post /x",
        "POST x",
        "POST /a*",
        "POST /ok,POST /a\\b",
        "POST /ok\nPOST /{x}",
    ] {
        let run = script::run(&[
            (ENV_FILTER_PORT, "8080"),
            (ENV_APP_PORT, "3000"),
            (ENV_ALLOW, allow),
        ]);
        assert!(!run.output.status.success(), "{allow:?} was accepted");
        assert!(run.conf.is_none() && run.allow_map.is_none(), "{allow:?}");
        assert!(
            String::from_utf8_lossy(&run.output.stderr).contains("is not a method and a path"),
            "{allow:?}: {:?}",
            run.output
        );
    }
    for (filter, app) in [
        ("", "3000"),
        ("8080", ""),
        ("80a", "3000"),
        ("8080", "70000"),
    ] {
        let run = script::run(&[(ENV_FILTER_PORT, filter), (ENV_APP_PORT, app)]);
        assert!(!run.output.status.success(), "{filter:?} {app:?}");
        assert!(run.conf.is_none());
    }
    let run = script::run(&[(ENV_FILTER_PORT, "8080"), (ENV_APP_PORT, "8080")]);
    assert!(!run.output.status.success());
    assert!(String::from_utf8_lossy(&run.output.stderr).contains("must differ"));
}

// --- the image ---

#[test]
fn sources_have_a_content_tag() {
    let sources = FilterSources::embedded().expect("sources");
    let paths: Vec<&str> = sources
        .context()
        .files()
        .iter()
        .map(|file| file.path.as_str())
        .collect();
    assert_eq!(
        paths,
        [
            "Dockerfile",
            "zcd-maintenance.conf",
            "41-zcd-maintenance.sh",
            "zcd-maintenance.html"
        ]
    );
    let tag = sources.tag();
    let hex = tag.strip_prefix("src-").expect("src- prefix");
    assert!(hex.len() == 12 && hex.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(FilterSources::embedded().expect("again").tag(), tag);
    assert_eq!(sources.context().platform(), "linux/amd64");
}

fn system_repository() -> RepositoryName {
    RepositoryName {
        project: project(),
        location: "us-central1".into(),
        repository: "zcd-system".into(),
    }
}

#[test]
fn filter_image_is_built_once_then_reused() {
    let ar = std::sync::Arc::new(FakeAr::new());
    ar.push_image(
        &system_repository(),
        DockerImage {
            package: "killswitch".into(),
            digest: format!("sha256:{}", "1".repeat(64)),
            tags: vec!["src-000000000000".into()],
            size_bytes: 1,
            uploaded_at: UNIX_EPOCH,
        },
    );
    let builder = FakeImageBuilder::pushing_to(ar.clone());
    let sources = FilterSources::embedded().expect("sources");
    let first = block_on(ensure_filter_image(
        ar.as_ref(),
        &builder,
        &system_repository(),
        &sources,
    ))
    .expect("first");
    let second = block_on(ensure_filter_image(
        ar.as_ref(),
        &builder,
        &system_repository(),
        &sources,
    ))
    .expect("second");
    assert!(first.built && !second.built);
    assert_eq!(first.digest, second.digest);
    assert_eq!(builder.calls().len(), 1);
    assert_eq!(first.image, filter_image(&system_repository(), &sources));
    assert_eq!(first.image.package, FILTER_PACKAGE);
    assert_eq!(
        pinned_image(&first),
        format!(
            "us-central1-docker.pkg.dev/zcd-blog-4f2a1c/zcd-system/maintenance@{}",
            first.digest
        )
    );
    let tagged =
        block_on(ar.tag_digest(&system_repository(), FILTER_PACKAGE, &sources.tag())).expect("tag");
    assert_eq!(tagged, Some(first.digest));
}

// --- ports, the container and the revision ---

#[test]
fn filter_port_never_takes_the_app_port() {
    for app_port in 1..=u16::MAX {
        let port = filter_port(app_port);
        assert_ne!(port, app_port);
        let expected = if app_port == DEFAULT_FILTER_PORT {
            ALTERNATE_FILTER_PORT
        } else {
            DEFAULT_FILTER_PORT
        };
        assert_eq!(port, expected);
    }
}

#[test]
fn filter_container_takes_the_requests_after_the_app() {
    let allow = strings(&["POST /api/search", "POST /api/query/*"]);
    let page = page_volume(&project(), "3");
    let sidecar = filter_sidecar(FILTER_IMAGE, 3000, &allow, Some(page.clone())).expect("sidecar");
    assert_eq!(sidecar.name, FILTER_CONTAINER);
    assert_eq!(sidecar.image, FILTER_IMAGE);
    assert_eq!(sidecar.port, Some(8080));
    assert_eq!(sidecar.cpu, FILTER_CPU);
    assert_eq!(sidecar.memory, FILTER_MEMORY);
    assert!(sidecar.depends_on_app);
    assert_eq!(sidecar.secret_volume, Some(page.clone()));
    assert_eq!(env_value(&sidecar.env, ENV_FILTER_PORT), Some("8080"));
    assert_eq!(env_value(&sidecar.env, ENV_APP_PORT), Some("3000"));
    assert_eq!(
        env_value(&sidecar.env, ENV_ALLOW),
        Some("POST /api/search,POST /api/query/*")
    );
    assert_eq!(page.mount_dir, PAGE_MOUNT_DIR);
    assert_eq!(page.file, "page.html");
    assert_eq!(page.secret, page_secret(&project()));
    assert_eq!(page.secret.secret, PAGE_SECRET);

    // An app on 8080 moves the filter to 8081; no list, no list variable.
    let sidecar = filter_sidecar(FILTER_IMAGE, 8080, &[], None).expect("sidecar");
    assert_eq!(sidecar.port, Some(8081));
    assert_eq!(env_value(&sidecar.env, ENV_FILTER_PORT), Some("8081"));
    assert_eq!(env_value(&sidecar.env, ENV_ALLOW), None);
    assert_eq!(sidecar.secret_volume, None);
}

#[test]
fn allow_entries_are_checked_again() {
    assert_eq!(
        allow_env(&strings(&["POST /api/search", "DELETE /items/*"])).expect("valid"),
        "POST /api/search,DELETE /items/*"
    );
    assert_eq!(allow_env(&[]).expect("empty"), "");
    for entry in ["POST /api/$host", "GET /x", "POST /a/../b", "POST /a,b"] {
        let err = filter_sidecar(FILTER_IMAGE, 3000, &strings(&["POST /ok", entry]), None)
            .expect_err(entry);
        assert!(
            matches!(&err, FilterError::Allow { index: 1, entry: e, .. } if e == entry),
            "{entry}: {err}"
        );
        assert!(
            err.to_string()
                .starts_with(&format!("graduate.maintenance_allow[1]: `{entry}` ")),
            "{err}"
        );
    }
}

#[test]
fn revision_with_and_without_the_filter() {
    for app_port in [80, 3000, 8080, 8081] {
        let app = app_template(app_port);
        let sidecar = filter_sidecar(FILTER_IMAGE, app_port, &[], None).expect("sidecar");
        let filtered = with_filter(&app, sidecar.clone()).expect("with");
        filtered.check_sidecars().expect("valid sidecars");
        assert_eq!(filtered.sidecars, vec![sidecar.clone()]);
        assert_eq!(filtered.port, app_port);
        assert_eq!(filtered.image, APP_IMAGE);
        assert_eq!(env_value(&filtered.env, ENV_MAINTENANCE), Some("1"));
        // The adapter adds the app's PORT, because the filter takes the requests.
        assert_eq!(
            env_value(&filtered.app_env(), "PORT"),
            Some(app_port.to_string().as_str())
        );
        // Twice is the same as once.
        let again = with_filter(&filtered, sidecar).expect("again");
        assert_eq!(again, filtered);

        let plain = without_filter(&filtered);
        assert_eq!(plain, app);
        assert_eq!(env_value(&plain.app_env(), "PORT"), None);
        assert_eq!(env_value(&plain.env, ENV_MAINTENANCE), None);
    }

    let mut clash = filter_sidecar(FILTER_IMAGE, 3000, &[], None).expect("sidecar");
    clash.port = Some(3000);
    assert!(matches!(
        with_filter(&app_template(3000), clash),
        Err(FilterError::SamePort { port: 3000 })
    ));
}

#[test]
fn the_fake_run_takes_the_filtered_revision() {
    let run = FakeRun::new();
    let name = ServiceName {
        project: project(),
        region: "europe-west1".into(),
        service: "blog".into(),
    };
    let app = app_template(3000);
    block_on(run.create_service(
        &name,
        &NewService {
            template: app.clone(),
            ingress: Ingress::All,
            labels: Labels::new(),
        },
    ))
    .expect("create");
    let page = page_volume(&project(), "1");
    let filtered = with_filter(
        &app,
        filter_sidecar(FILTER_IMAGE, 3000, &[], Some(page)).expect("sidecar"),
    )
    .expect("with");
    let service = block_on(run.update_template(&name, &filtered, &[], ServiceScalingWrite::Reset))
        .expect("update");
    assert_eq!(service.image.as_deref(), Some(APP_IMAGE));
    assert_eq!(service.sidecars, vec![FILTER_CONTAINER.to_owned()]);
    assert!(service.unexpected_containers.is_empty());
    let service = block_on(run.update_template(
        &name,
        &without_filter(&filtered),
        &[],
        ServiceScalingWrite::Reset,
    ))
    .expect("update");
    assert!(service.sidecars.is_empty());
}

// --- the own page ---

#[test]
fn page_must_be_utf8_and_at_most_64_kib() {
    assert!(page_value("maintenance.html", b"<h1>Back soon</h1>").is_ok());
    assert!(page_value("maintenance.html", &vec![b'a'; MAINTENANCE_PAGE_MAX_BYTES]).is_ok());
    let err = page_value(
        "maintenance.html",
        &vec![b'a'; MAINTENANCE_PAGE_MAX_BYTES + 1],
    )
    .expect_err("too large");
    assert_eq!(
        err.to_string(),
        "graduate.maintenance_page `maintenance.html` is 65537 bytes, more than the 65536 bytes \
         (64 KiB) Secret Manager stores"
    );
    let err = page_value("page.html", &[0xff, 0xfe]).expect_err("not UTF-8");
    assert_eq!(
        err.to_string(),
        "graduate.maintenance_page `page.html` is not UTF-8 text"
    );
}

fn runtime_sa() -> Principal {
    Principal("serviceAccount:zcd-run-blog@zcd-blog-4f2a1c.iam.gserviceaccount.com".into())
}

fn added_versions(secrets: &FakeSecrets) -> usize {
    secrets
        .calls()
        .iter()
        .filter(|call| matches!(call, SecretsCall::AddVersion { .. }))
        .count()
}

#[test]
fn page_secret_is_written_once_per_page() {
    let secrets = FakeSecrets::new();
    let page = SecretValue::new(b"<h1>Back soon</h1>".to_vec());
    assert_eq!(
        block_on(page_secret_state(&secrets, &project(), &page)).expect("state"),
        PageSecretState::Missing
    );
    let volume = block_on(ensure_page_secret(
        &secrets,
        &project(),
        "blog",
        &page,
        &runtime_sa(),
    ))
    .expect("ensure");
    assert_eq!(volume, page_volume(&project(), "1"));
    let name = page_secret(&project());
    assert_eq!(secrets.accessors(&name), vec![runtime_sa()]);
    let annotations = secrets.annotations(&name).expect("annotations");
    assert_eq!(
        annotations.get(PAGE_VERSION_ANNOTATION).map(String::as_str),
        Some("1")
    );
    assert_eq!(
        annotations.get(PAGE_SHA256_ANNOTATION).map(String::len),
        Some(64)
    );
    assert!(secrets.calls().iter().any(|call| matches!(
        call,
        SecretsCall::CreateSecret { labels, .. }
            if labels.get("zcd-project").map(String::as_str) == Some("blog")
    )));

    // The same page again: no new version.
    assert_eq!(
        block_on(page_secret_state(&secrets, &project(), &page)).expect("state"),
        PageSecretState::Current {
            version: "1".into()
        }
    );
    let again = block_on(ensure_page_secret(
        &secrets,
        &project(),
        "blog",
        &page,
        &runtime_sa(),
    ))
    .expect("again");
    assert_eq!(again, volume);
    assert_eq!(added_versions(&secrets), 1);

    // Another page: a new version, the secret is not created again.
    let other = SecretValue::new(b"<h1>Other</h1>".to_vec());
    assert_eq!(
        block_on(page_secret_state(&secrets, &project(), &other)).expect("state"),
        PageSecretState::Outdated
    );
    let volume = block_on(ensure_page_secret(
        &secrets,
        &project(),
        "blog",
        &other,
        &runtime_sa(),
    ))
    .expect("other");
    assert_eq!(volume.version, "2");
    assert_eq!(added_versions(&secrets), 2);
    assert_eq!(
        secrets
            .calls()
            .iter()
            .filter(|call| matches!(call, SecretsCall::CreateSecret { .. }))
            .count(),
        1
    );

    // A recorded version that is no longer enabled is outdated: the page is written again.
    secrets.set_state(
        &SecretVersionName {
            secret: name.clone(),
            version: "2".into(),
        },
        SecretVersionState::Disabled,
    );
    assert_eq!(
        block_on(page_secret_state(&secrets, &project(), &other)).expect("state"),
        PageSecretState::Outdated
    );
    let volume = block_on(ensure_page_secret(
        &secrets,
        &project(),
        "blog",
        &other,
        &runtime_sa(),
    ))
    .expect("rewrite");
    assert_eq!(volume.version, "3");
    let stored = secrets
        .payload(&SecretVersionName {
            secret: name,
            version: "3".into(),
        })
        .expect("payload");
    assert_eq!(stored.expose(), b"<h1>Other</h1>");
    // zcd never reads the page back.
    assert!(
        !secrets
            .calls()
            .iter()
            .any(|call| matches!(call, SecretsCall::AccessVersion(_)))
    );
}

// --- leaving the filter out ---

#[test]
fn filter_is_left_out_for_the_flag_or_eight_vcpus() {
    let cpus = [1u8, 2, 4, 6, 8];
    for flag in [false, true] {
        for old in cpus {
            for new in cpus {
                let expected = if flag {
                    Err(FilterOff::Flag)
                } else if old == 8 || new == 8 {
                    Err(FilterOff::CpuLimit)
                } else {
                    Ok(())
                };
                assert_eq!(choose(flag, &[old, new]), expected, "{flag} {old} {new}");
            }
        }
    }
    assert!(FilterOff::CpuLimit.to_string().contains("8 vCPUs"));
    assert!(
        FilterOff::Flag
            .warning()
            .contains("users will see the app's errors")
    );
}

#[test]
fn failed_revision_retries_without_the_page_then_goes_without_the_filter() {
    let app = app_template(3000);
    let with_page = with_filter(
        &app,
        filter_sidecar(FILTER_IMAGE, 3000, &[], Some(page_volume(&project(), "1")))
            .expect("sidecar"),
    )
    .expect("with");
    let fallback = after_failed_revision(&with_page);
    let Fallback::WithoutPage(retry) = &fallback else {
        panic!("{fallback:?}");
    };
    assert_eq!(retry.revision, None);
    assert_eq!(retry.sidecars.len(), 1);
    assert_eq!(retry.sidecars[0].secret_volume, None);
    assert_eq!(env_value(&retry.env, ENV_MAINTENANCE), Some("1"));
    assert!(fallback.warning().contains("built-in page"));
    let mut maintenance = Maintenance {
        on: true,
        filter: true,
        ..Maintenance::default()
    };
    fallback.record(&mut maintenance);
    assert!(maintenance.filter);

    // The retry failed as well: only the read-only database is left.
    let fallback = after_failed_revision(retry);
    assert_eq!(fallback, Fallback::ReadOnlyOnly);
    assert!(fallback.warning().contains("did not start"));
    fallback.record(&mut maintenance);
    assert!(!maintenance.filter && maintenance.on);
}
