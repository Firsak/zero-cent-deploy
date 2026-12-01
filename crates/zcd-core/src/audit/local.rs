//! Rules over the app repository: the route prefix and the zcd binary CI downloads
//!. The CLI reads the files; parsing happens here, without I/O.

use crate::manifest::Manifest;
use crate::reconcile::init::DIST_TARGET;

use super::services::static_app;
use super::snapshot::Snapshot;
use super::{Checked, Finding, Outcome, RuleId, SkipReason, SourceFile};

/// Workflow `env` key with the pinned zcd version.
pub const WORKFLOW_VERSION_KEY: &str = "ZCD_VERSION";
/// Workflow `env` key with the pinned sha256 of the zcd binary.
pub const WORKFLOW_SHA_KEY: &str = "ZCD_SHA256";

/// `/blog/` and `blog` become `/blog`; `/` and the empty string stay `/`.
fn normalize_prefix(path: &str) -> String {
    let trimmed = path.trim().trim_matches('/');
    format!("/{trimmed}")
}

/// Strips one level of matching quotes.
fn unquote(text: &str) -> &str {
    let text = text.trim();
    for quote in ['"', '\''] {
        if let Some(inner) = text
            .strip_prefix(quote)
            .and_then(|rest| rest.strip_suffix(quote))
        {
            return inner;
        }
    }
    text
}

/// The prefix of a prefix-stripping rewrite: `rewrite ^/<prefix>(?:/(.*))?$ /$1 last;` gives
/// `/<prefix>`. Only rewrites to `/$1` count; other rewrites of the config are ignored.
pub fn prefix_rewrite(line: &str) -> Option<String> {
    let line = line.split('#').next()?.trim();
    let mut words = line.strip_prefix("rewrite")?.split_whitespace();
    let pattern = unquote(words.next()?);
    if unquote(words.next()?.trim_end_matches(';')) != "/$1" {
        return None;
    }
    let body = pattern.strip_prefix("^/")?;
    let end = body
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/')))
        .unwrap_or(body.len());
    let literal = body[..end].trim_end_matches('/');
    (!literal.is_empty()).then(|| format!("/{literal}"))
}

/// The string literal of `base:` in an Astro config, `None` when there is none or it is not a
/// plain literal (an expression cannot be checked offline).
pub fn astro_base(content: &str) -> Option<String> {
    content.match_indices("base").find_map(|(at, _)| {
        let before = content[..at].chars().next_back();
        if before.is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '.')) {
            return None;
        }
        let rest = content[at + 4..]
            .trim_start()
            .strip_prefix(':')?
            .trim_start();
        let quote = rest
            .chars()
            .next()
            .filter(|c| matches!(c, '"' | '\'' | '`'))?;
        let inner = &rest[1..];
        let end = inner.find(quote)?;
        let value = &inner[..end];
        (!value.contains("${")).then(|| value.to_owned())
    })
}

/// zcd version and sha256 pinned in a workflow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowPin {
    pub file: String,
    pub version: String,
    pub sha256: String,
}

/// The value of `key: value` lines (YAML `env`), quotes removed.
fn yaml_value<'a>(content: &'a str, key: &str) -> Option<&'a str> {
    content.lines().find_map(|line| {
        let rest = line
            .trim()
            .strip_prefix(key)?
            .trim_start()
            .strip_prefix(':')?;
        let value = unquote(rest.split(" #").next()?.trim());
        (!value.is_empty()).then_some(value)
    })
}

/// Pins of every workflow that sets both [`WORKFLOW_VERSION_KEY`] and [`WORKFLOW_SHA_KEY`].
pub fn workflow_pins(workflows: &[SourceFile]) -> Vec<WorkflowPin> {
    workflows
        .iter()
        .filter_map(|file| {
            Some(WorkflowPin {
                file: file.path.clone(),
                version: yaml_value(&file.content, WORKFLOW_VERSION_KEY)?.to_owned(),
                sha256: yaml_value(&file.content, WORKFLOW_SHA_KEY)?.to_ascii_lowercase(),
            })
        })
        .collect()
}

/// Whether a version string is safe in a GCS object name (it may come from a workflow file).
pub(super) fn safe_version(version: &str) -> bool {
    !version.is_empty()
        && !version.starts_with('.')
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
}

/// `zcd/<version>/zcd-x86_64-unknown-linux-musl.sha256`.
pub(super) fn dist_sha_object(version: &str) -> String {
    format!("zcd/{version}/zcd-{DIST_TARGET}.sha256")
}

/// The versions `dist-mismatch` looks up in the dist bucket: the local one and every pin.
pub(super) fn dist_versions(local: &super::LocalFacts) -> Vec<String> {
    let mut versions = vec![local.zcd_version.clone()];
    for pin in workflow_pins(&local.workflows) {
        if !versions.contains(&pin.version) {
            versions.push(pin.version);
        }
    }
    versions.retain(|version| safe_version(version));
    versions
}

fn route_manifest(snapshot: &Snapshot) -> Result<(&Manifest, String), Outcome> {
    let not_applicable = |message: &str| Outcome::Skipped {
        reason: SkipReason::NotApplicable,
        message: message.to_owned(),
    };
    let manifest =
        static_app(snapshot.local.manifest.as_ref()).map_err(|reason| not_applicable(&reason))?;
    let route = manifest
        .route
        .as_ref()
        .ok_or_else(|| not_applicable("zcd.toml has no [route]"))?;
    let prefix = normalize_prefix(&route.path);
    if prefix == "/" {
        return Err(not_applicable("the route is the site root: no prefix"));
    }
    Ok((manifest, prefix))
}

pub(super) fn prefix_mismatch(snapshot: &Snapshot) -> Checked {
    let (_, want) = route_manifest(snapshot)?;
    let local = &snapshot.local;
    let mut findings = Vec::new();
    let nginx: Vec<&SourceFile> = local
        .nginx_configs
        .iter()
        .filter(|file| file.content.contains("server") || file.content.contains("location"))
        .collect();
    let rewrites: Vec<(&str, String)> = nginx
        .iter()
        .flat_map(|file| {
            file.content
                .lines()
                .filter_map(prefix_rewrite)
                .map(|prefix| (file.path.as_str(), prefix))
                .collect::<Vec<_>>()
        })
        .collect();
    let rewrite_line = format!("rewrite ^{want}(?:/(.*))?$ /$1 last;");
    if !nginx.is_empty() && rewrites.is_empty() {
        let files: Vec<&str> = nginx.iter().map(|file| file.path.as_str()).collect();
        findings.push(Finding::new(
            RuleId::PrefixMismatch,
            files.join(", "),
            format!(
                "no prefix-stripping rewrite for {want}: Firebase Hosting passes the full path {want}/..., so \
                 nginx answers 404 or loses its cache rules"
            ),
            format!("add `{rewrite_line}` to the server block"),
        ));
    }
    for (file, prefix) in rewrites {
        if prefix != want {
            findings.push(Finding::new(
                RuleId::PrefixMismatch,
                file,
                format!("the nginx rewrite strips {prefix}, but route.path in zcd.toml is {want}"),
                format!("make them equal, e.g. `{rewrite_line}`"),
            ));
        }
    }
    for file in &local.astro_configs {
        if let Some(base) = astro_base(&file.content)
            && normalize_prefix(&base) != want
        {
            findings.push(Finding::new(
                RuleId::PrefixMismatch,
                file.path.clone(),
                format!("Astro base is {base}, but route.path in zcd.toml is {want}"),
                format!("set `base: '{want}'` in {}", file.path),
            ));
        }
    }
    Ok(findings)
}

pub(super) fn dist_mismatch(snapshot: &Snapshot) -> Checked {
    let local = &snapshot.local;
    // A refused ZCD_DIST_BINARY is a local problem: reported even when the bucket is unread.
    let refused = local.zcd_dist_error.as_ref().map(|why| {
        Finding::new(
            RuleId::DistMismatch,
            "ZCD_DIST_BINARY",
            format!("{why}; the local zcd was not compared with the dist bucket"),
            "point ZCD_DIST_BINARY at the x86_64-unknown-linux-musl build of this zcd version \
             (on macOS the plugin's zcd launcher does), or unset it",
        )
    });
    let dist = match snapshot.dist.get() {
        Ok(dist) => dist,
        Err(outcome) => return refused.map_or(Err(outcome), |finding| Ok(vec![finding])),
    };
    let project = &snapshot.project;
    let upgrade = format!(
        "run `zcd init --project {project}` with the release build of zcd (it uploads that build \
         to the dist bucket), then `zcd ci` to update the pin in the workflow"
    );
    let sha_of = |version: &str| dist.sha256.get(version).cloned().flatten();
    let object = |version: &str| format!("gs://{}/{}", dist.bucket, dist_sha_object(version));
    let mut findings: Vec<Finding> = refused.into_iter().collect();
    let pins = workflow_pins(&local.workflows);
    for pin in &pins {
        if pin.version != local.zcd_version {
            findings.push(Finding::new(
                RuleId::DistMismatch,
                pin.file.clone(),
                format!(
                    "the workflow pins zcd {}, but this zcd is {}",
                    pin.version, local.zcd_version
                ),
                upgrade.clone(),
            ));
        }
        match sha_of(&pin.version) {
            None => findings.push(Finding::new(
                RuleId::DistMismatch,
                object(&pin.version),
                format!(
                    "zcd {} is not in the dist bucket: CI cannot download the pinned binary",
                    pin.version
                ),
                upgrade.clone(),
            )),
            Some(sha) if sha != pin.sha256 => findings.push(Finding::new(
                RuleId::DistMismatch,
                pin.file.clone(),
                format!(
                    "the workflow pins sha256 {} for zcd {}, the dist bucket has {sha}: CI \
                     refuses the binary and does not deploy",
                    pin.sha256, pin.version
                ),
                upgrade.clone(),
            )),
            Some(_) => {}
        }
    }
    let local_sha = sha_of(&local.zcd_version);
    if pins.is_empty() && local_sha.is_none() {
        findings.push(Finding::new(
            RuleId::DistMismatch,
            object(&local.zcd_version),
            format!(
                "this zcd is {}, but the dist bucket has no such binary for CI",
                local.zcd_version
            ),
            upgrade,
        ));
    }
    if let (Some(running), Some(stored)) = (&local.zcd_sha256, &local_sha)
        && running != stored
    {
        findings.push(Finding::new(
            RuleId::DistMismatch,
            object(&local.zcd_version),
            format!(
                "the dist bucket's zcd {} has sha256 {stored}, this zcd's musl build {running}",
                local.zcd_version
            ),
            format!(
                "use the release build of zcd {}, whose sha256 the dist bucket keeps and \
                 workflows pin; `zcd init` never replaces a published build, so publish another \
                 build under a new version",
                local.zcd_version
            ),
        ));
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::super::fixtures::*;
    use super::*;
    use crate::audit::Observed;
    use crate::audit::snapshot::DistObjects;
    use crate::manifest::Recipe;

    #[test]
    fn prefix_rewrites_and_other_rewrites() {
        assert_eq!(
            prefix_rewrite("    rewrite ^/my-blog(?:/(.*))?$ /$1 last;"),
            Some("/my-blog".into())
        );
        assert_eq!(
            prefix_rewrite("rewrite \"^/blog/en(?:/(.*))?$\" /$1 last;"),
            Some("/blog/en".into())
        );
        assert_eq!(
            prefix_rewrite("rewrite ^/old/(.*)$ /new/$1 permanent;"),
            None
        );
        assert_eq!(prefix_rewrite("# rewrite ^/x(?:/(.*))?$ /$1 last;"), None);
        assert_eq!(prefix_rewrite("location /_astro/ {"), None);
    }

    #[test]
    fn astro_bases() {
        assert_eq!(
            astro_base("export default defineConfig({\n  base: '/my-blog',\n});"),
            Some("/my-blog".into())
        );
        assert_eq!(
            astro_base("{ database: 'x', base: \"/blog/\" }"),
            Some("/blog/".into())
        );
        assert_eq!(astro_base("{ base: process.env.BASE }"), None);
        assert_eq!(astro_base("{ base: `${prefix}` }"), None);
        assert_eq!(astro_base("const site = 'x';"), None);
    }

    #[test]
    fn workflow_pins_need_both_keys() {
        let files = vec![
            SourceFile {
                path: ".github/workflows/zcd-deploy.yml".into(),
                content: "env:\n  ZCD_VERSION: \"0.1.0\"\n  ZCD_SHA256: 'ABC123'  # pinned\n"
                    .into(),
            },
            SourceFile {
                path: ".github/workflows/ci.yml".into(),
                content: "env:\n  ZCD_VERSION: 0.1.0\n".into(),
            },
        ];
        assert_eq!(
            workflow_pins(&files),
            [WorkflowPin {
                file: ".github/workflows/zcd-deploy.yml".into(),
                version: "0.1.0".into(),
                sha256: "abc123".into(),
            }]
        );
        assert!(safe_version("0.1.0-alpha.1"));
        assert!(!safe_version("../x"));
        assert!(!safe_version(""));
    }

    #[test]
    fn prefix_mismatch_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::PrefixMismatch, &snapshot);
        // Astro base differs.
        snapshot.local.astro_configs[0].content = "export default { base: '/blog' }".into();
        let findings = assert_findings(RuleId::PrefixMismatch, &snapshot, 1);
        assert_eq!(findings[0].resource, "astro.config.mjs");

        // The nginx config lost its prefix rewrite.
        let mut snapshot = clean();
        snapshot.local.nginx_configs[0].content =
            "server {\n  listen 80;\n  location / { root /usr/share/nginx/html; }\n}\n".into();
        let findings = assert_findings(RuleId::PrefixMismatch, &snapshot, 1);
        assert!(
            findings[0]
                .fix
                .contains("rewrite ^/my-blog(?:/(.*))?$ /$1 last;")
        );

        // The rewrite strips another prefix.
        let mut snapshot = clean();
        snapshot.local.nginx_configs[0].content =
            "server {\n  rewrite ^/blog(?:/(.*))?$ /$1 last;\n}\n".into();
        assert_findings(RuleId::PrefixMismatch, &snapshot, 1);
    }

    #[test]
    fn prefix_mismatch_applies_only_to_routed_static_apps() {
        let mut snapshot = clean();
        snapshot.local.manifest = None;
        assert_skipped(RuleId::PrefixMismatch, &snapshot);
        let mut manifest = static_manifest();
        manifest.recipe = Recipe::ApiNeon;
        snapshot.local.manifest = Some(manifest);
        assert_skipped(RuleId::PrefixMismatch, &snapshot);
        let mut manifest = static_manifest();
        manifest.route = None;
        snapshot.local.manifest = Some(manifest);
        assert_skipped(RuleId::PrefixMismatch, &snapshot);
    }

    #[test]
    fn dist_mismatch_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::DistMismatch, &snapshot);

        // The workflow pins another version than the local zcd.
        snapshot.local.workflows[0].content =
            format!("env:\n  ZCD_VERSION: 0.0.9\n  ZCD_SHA256: {SHA}\n");
        snapshot.dist = Observed::Ok(DistObjects {
            bucket: "zcd-dist-123456789012".into(),
            sha256: BTreeMap::from([
                (VERSION.to_owned(), Some(SHA.to_owned())),
                ("0.0.9".to_owned(), Some(SHA.to_owned())),
            ]),
        });
        let findings = assert_findings(RuleId::DistMismatch, &snapshot, 1);
        assert!(findings[0].message.contains("pins zcd 0.0.9"));
        assert!(
            findings[0].fix.contains("then `zcd ci` to update the pin"),
            "{}",
            findings[0].fix
        );

        // The dist bucket has another hash than the pin.
        let mut snapshot = clean();
        snapshot.dist = Observed::Ok(DistObjects {
            bucket: "zcd-dist-123456789012".into(),
            sha256: BTreeMap::from([(VERSION.to_owned(), Some("ff".repeat(32)))]),
        });
        let findings = assert_findings(RuleId::DistMismatch, &snapshot, 1);
        assert!(findings[0].message.contains("refuses the binary"));

        // No workflow and no binary of this version in the bucket.
        let mut snapshot = clean();
        snapshot.local.workflows.clear();
        snapshot.dist = Observed::Ok(DistObjects {
            bucket: "zcd-dist-123456789012".into(),
            sha256: BTreeMap::from([(VERSION.to_owned(), None)]),
        });
        assert_findings(RuleId::DistMismatch, &snapshot, 1);

        // The running musl binary differs from the stored one: `zcd init` keeps the stored one.
        let mut snapshot = clean();
        snapshot.local.zcd_sha256 = Some("00".repeat(32));
        let findings = assert_findings(RuleId::DistMismatch, &snapshot, 1);
        assert!(
            findings[0].fix.contains("never replaces a published build"),
            "{}",
            findings[0].fix
        );

        // A refused ZCD_DIST_BINARY is a finding, also when the bucket cannot be read.
        let mut snapshot = clean();
        snapshot.local.zcd_dist_error = Some("ZCD_DIST_BINARY=/tmp/zcd: the file is larger".into());
        let findings = assert_findings(RuleId::DistMismatch, &snapshot, 1);
        assert_eq!(findings[0].resource, "ZCD_DIST_BINARY");
        assert!(
            findings[0]
                .message
                .starts_with("ZCD_DIST_BINARY=/tmp/zcd: the file is larger"),
            "{}",
            findings[0].message
        );
        snapshot.dist = Observed::Failed("storage unavailable".into());
        assert_findings(RuleId::DistMismatch, &snapshot, 1);
    }
}
