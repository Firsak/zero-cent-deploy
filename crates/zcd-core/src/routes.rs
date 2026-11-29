//! Route merge for a shared Firebase Hosting site.
//!
//! An app's route is one rewrite: glob `<path>{,/**}` (both `/<path>` and everything below it;
//! `**` for the path `/`) to its Cloud Run service with an **explicit** region (Hosting defaults
//! a missing region to `us-central1`). Hosting does not strip the prefix, the app's
//! nginx does (the prefix rewrite).
//!
//! Rules of the merge:
//! * **Ours** are rewrites in exactly that shape whose target is the app's service. Everything
//!   else is **foreign**: other apps' rules, hand-written rules (even ones that point at the
//!   app's service in another shape), redirects, headers and the other config fields. Foreign
//!   rules keep their content and their relative order.
//! * **Add**: the new rule goes right before the first rewrite that already matches the app's
//!   path (first match wins), so it is never shadowed by a broader rule and never shadows
//!   a narrower one that comes before it. Rules zcd cannot evaluate (regex, glob syntax beyond
//!   `*`, `**`, `?` and `{a,b}`) count as matching: the new rule goes before them and
//!   [`Merged::notes`] says so.
//! * **Replace**: our rule with the same glob keeps its place and gets the new region; a changed
//!   path removes our old rule and adds the new one.
//! * **Delete**: removes our rules only.
//! * A foreign rule for the same path (`<path>{,/**}`, `<path>`, `<path>/`, `<path>/**`) is a
//!   conflict: zcd never takes over another app's route.

use std::fmt;

use crate::ports::{HostingConfig, Rewrite, RewriteTarget, UrlPattern};

/// Most alternatives a `{a,b}` expansion may produce before zcd gives up evaluating a glob.
const MAX_ALTERNATIVES: usize = 64;
/// Sub-path probed to decide whether a rule matches "everything below" the app's path.
const PROBE: &str = "zcd-probe";

/// One app's route: `path` on the site goes to Cloud Run service `service_id` in `region`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppRoute {
    pub service_id: String,
    pub region: String,
    /// `route.path` of `zcd.toml`, e.g. `/my-blog` or `/`.
    pub path: String,
}

impl AppRoute {
    /// The rewrite this route stands for.
    pub fn rewrite(&self) -> Rewrite {
        Rewrite {
            pattern: UrlPattern::Glob(route_glob(&self.path)),
            target: RewriteTarget::Run {
                service_id: self.service_id.clone(),
                region: self.region.clone(),
            },
        }
    }
}

/// The glob of a route path: `<path>{,/**}`, or `**` for `/`.
pub fn route_glob(path: &str) -> String {
    if path == "/" {
        "**".to_owned()
    } else {
        format!("{path}{{,/**}}")
    }
}

/// The path of a glob in route shape (`<path>{,/**}` or `**`), `None` for any other glob.
pub fn route_path_of(glob: &str) -> Option<&str> {
    if glob == "**" {
        return Some("/");
    }
    let path = glob.strip_suffix("{,/**}")?;
    let plain = path.len() > 1
        && path.starts_with('/')
        && !path.ends_with('/')
        && path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._~-".contains(c));
    plain.then_some(path)
}

/// Whether `rule` is one of `service_id`'s own route rules (route shape, Cloud Run target).
pub fn is_route_of(rule: &Rewrite, service_id: &str) -> bool {
    let shaped = matches!(&rule.pattern, UrlPattern::Glob(glob) if route_path_of(glob).is_some());
    let target =
        matches!(&rule.target, RewriteTarget::Run { service_id: id, .. } if id == service_id);
    shaped && target
}

/// What a merge did to the rewrites.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteEdit {
    /// The route was already there, unchanged.
    Unchanged,
    /// A new rule at `position` (0-based).
    Added { position: usize },
    /// Same glob, new target (region) in place.
    Retargeted { position: usize, previous: Rewrite },
    /// The path changed: the old rules are gone, the new rule sits at `position`.
    Moved {
        position: usize,
        previous: Vec<Rewrite>,
    },
    /// Our rules were deleted.
    Removed { previous: Vec<Rewrite> },
}

impl RouteEdit {
    /// `false` for [`RouteEdit::Unchanged`].
    pub fn is_change(&self) -> bool {
        !matches!(self, Self::Unchanged)
    }
}

/// Result of [`merge_route`] and [`remove_route`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Merged {
    pub config: HostingConfig,
    pub edit: RouteEdit,
    /// Rules zcd could not evaluate and placed the new rule before (shown with the plan).
    pub notes: Vec<String>,
}

/// A foreign rule already serves the app's path.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "path {path} is already routed by a rule zcd does not own: {rule}. zcd never takes over \
     another app's route: remove that rule or choose another route.path"
)]
pub struct RouteConflict {
    pub path: String,
    /// The conflicting rule, described.
    pub rule: String,
}

/// Adds or replaces `route` in `config` (see the module docs).
pub fn merge_route(config: &HostingConfig, route: &AppRoute) -> Result<Merged, RouteConflict> {
    let wanted = route.rewrite();
    let ours: Vec<usize> = positions_of(config, &route.service_id);
    if let Some(conflict) = config
        .rewrites
        .iter()
        .enumerate()
        .find(|(index, rule)| !ours.contains(index) && claims_path(rule, &route.path))
    {
        return Err(RouteConflict {
            path: route.path.clone(),
            rule: describe_rewrite(conflict.1),
        });
    }
    let mut config = config.clone();
    // Same glob in place: unchanged, or a new region.
    if let [single] = ours.as_slice()
        && config.rewrites[*single].pattern == wanted.pattern
    {
        let position = *single;
        if config.rewrites[position] == wanted {
            return Ok(Merged {
                config,
                edit: RouteEdit::Unchanged,
                notes: Vec::new(),
            });
        }
        let previous = std::mem::replace(&mut config.rewrites[position], wanted);
        return Ok(Merged {
            config,
            edit: RouteEdit::Retargeted { position, previous },
            notes: Vec::new(),
        });
    }
    let previous: Vec<Rewrite> = ours.iter().map(|&i| config.rewrites[i].clone()).collect();
    let mut index = 0;
    config.rewrites.retain(|_| {
        let keep = !ours.contains(&index);
        index += 1;
        keep
    });
    let (position, notes) = insert_position(&config.rewrites, &route.path);
    config.rewrites.insert(position, wanted);
    let edit = if previous.is_empty() {
        RouteEdit::Added { position }
    } else {
        RouteEdit::Moved { position, previous }
    };
    Ok(Merged {
        config,
        edit,
        notes,
    })
}

/// Deletes `service_id`'s own route rules; everything else stays.
pub fn remove_route(config: &HostingConfig, service_id: &str) -> Merged {
    remove_rules(config, |rule| is_route_of(rule, service_id))
}

/// Deletes every Cloud Run rewrite whose target `is_target(service_id, region)` claims, in any
/// shape: what `zcd down` does, because the services go away and a rule to them would only
/// fail. Every other rule (other apps' rewrites, redirects, headers) stays, in its order.
pub fn remove_service_rewrites(
    config: &HostingConfig,
    is_target: impl Fn(&str, &str) -> bool,
) -> Merged {
    remove_rules(
        config,
        |rule| matches!(&rule.target, RewriteTarget::Run { service_id, region } if is_target(service_id, region)),
    )
}

/// Deletes the rewrites `doomed` claims; everything else stays, in its order.
fn remove_rules(config: &HostingConfig, doomed: impl Fn(&Rewrite) -> bool) -> Merged {
    let mut config = config.clone();
    let previous: Vec<Rewrite> = config
        .rewrites
        .iter()
        .filter(|rule| doomed(rule))
        .cloned()
        .collect();
    config.rewrites.retain(|rule| !doomed(rule));
    let edit = if previous.is_empty() {
        RouteEdit::Unchanged
    } else {
        RouteEdit::Removed { previous }
    };
    Merged {
        config,
        edit,
        notes: Vec::new(),
    }
}

fn positions_of(config: &HostingConfig, service_id: &str) -> Vec<usize> {
    config
        .rewrites
        .iter()
        .enumerate()
        .filter(|(_, rule)| is_route_of(rule, service_id))
        .map(|(index, _)| index)
        .collect()
}

/// A rule written for exactly `path` (any target): a second owner of the same prefix.
fn claims_path(rule: &Rewrite, path: &str) -> bool {
    let UrlPattern::Glob(glob) = &rule.pattern else {
        return false;
    };
    if route_path_of(glob) == Some(path) {
        return true;
    }
    let base = if path == "/" { "" } else { path };
    [
        base.to_owned(),
        format!("{base}/"),
        format!("{base}/**"),
        format!("{base}/*"),
    ]
    .iter()
    .any(|candidate| !candidate.is_empty() && candidate == glob)
}

/// Where a new rule for `path` goes: before the first rule that matches the path or a sub-path
/// (or that zcd cannot evaluate), else at the end.
fn insert_position(rewrites: &[Rewrite], path: &str) -> (usize, Vec<String>) {
    let probe = if path == "/" {
        format!("/{PROBE}")
    } else {
        format!("{path}/{PROBE}")
    };
    for (index, rule) in rewrites.iter().enumerate() {
        let matches = match &rule.pattern {
            UrlPattern::Glob(glob) => glob_matches(glob, path)
                .and_then(|own| glob_matches(glob, &probe).map(|below| own || below)),
            UrlPattern::Regex(_) => None,
        };
        match matches {
            Some(true) => return (index, Vec::new()),
            Some(false) => continue,
            None => {
                return (
                    index,
                    vec![format!(
                        "rule #{} ({}) comes first in the config and zcd cannot tell whether it \
                         matches {path}; the new route was put before it. Check the order.",
                        index + 1,
                        describe_rewrite(rule)
                    )],
                );
            }
        }
    }
    (rewrites.len(), Vec::new())
}

/// Firebase glob match for the subset zcd models: `**` (any characters), `*` (any characters
/// but `/`), `?` (one character but `/`), `{a,b}` alternatives. `None` for anything else
/// (`[...]`, `!`, extglobs, escapes), so callers can be conservative.
pub fn glob_matches(glob: &str, path: &str) -> Option<bool> {
    let alternatives = expand_braces(glob)?;
    let mut matched = false;
    for alternative in &alternatives {
        if alternative.contains(['[', ']', '!', '(', ')', '\\', '{', '}', ',']) {
            return None;
        }
        matched |= wildcard(alternative.as_bytes(), path.as_bytes());
    }
    Some(matched)
}

/// Expands `{a,b}` groups (nested too); `None` for unbalanced braces or too many alternatives.
fn expand_braces(glob: &str) -> Option<Vec<String>> {
    let Some(open) = glob.find('{') else {
        return (!glob.contains('}')).then(|| vec![glob.to_owned()]);
    };
    let bytes = glob.as_bytes();
    let mut depth = 0usize;
    let mut close = None;
    let mut commas = Vec::new();
    for (index, &byte) in bytes.iter().enumerate().skip(open) {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(index);
                    break;
                }
            }
            b',' if depth == 1 => commas.push(index),
            _ => {}
        }
    }
    let close = close?;
    let (head, tail) = (&glob[..open], &glob[close + 1..]);
    let mut bounds = vec![open];
    bounds.extend(commas);
    bounds.push(close);
    let mut out = Vec::new();
    for pair in bounds.windows(2) {
        let choice = &glob[pair[0] + 1..pair[1]];
        for expanded in expand_braces(&format!("{head}{choice}{tail}"))? {
            out.push(expanded);
            if out.len() > MAX_ALTERNATIVES {
                return None;
            }
        }
    }
    Some(out)
}

fn wildcard(pattern: &[u8], text: &[u8]) -> bool {
    match pattern {
        [] => text.is_empty(),
        [b'*', b'*', rest @ ..] => (0..=text.len()).any(|skip| wildcard(rest, &text[skip..])),
        [b'*', rest @ ..] => {
            for skip in 0..=text.len() {
                if wildcard(rest, &text[skip..]) {
                    return true;
                }
                if text.get(skip) == Some(&b'/') {
                    break;
                }
            }
            false
        }
        [b'?', rest @ ..] => {
            matches!(text.first(), Some(&c) if c != b'/') && wildcard(rest, &text[1..])
        }
        [literal, rest @ ..] => text.first() == Some(literal) && wildcard(rest, &text[1..]),
    }
}

/// `glob /blog{,/**} → Cloud Run blog (europe-west1)` and the like.
pub fn describe_rewrite(rule: &Rewrite) -> String {
    let pattern = match &rule.pattern {
        UrlPattern::Glob(glob) => format!("glob {glob}"),
        UrlPattern::Regex(regex) => format!("regex {regex}"),
    };
    format!("{pattern} → {}", TargetText(&rule.target))
}

struct TargetText<'a>(&'a RewriteTarget);

impl fmt::Display for TargetText<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            RewriteTarget::Run { service_id, region } => {
                write!(f, "Cloud Run {service_id} ({region})")
            }
            RewriteTarget::Path(path) => write!(f, "path {path}"),
            RewriteTarget::Function { function, region } => match region {
                Some(region) => write!(f, "function {function} ({region})"),
                None => write!(f, "function {function}"),
            },
            RewriteTarget::DynamicLinks => f.write_str("Dynamic Links"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::ports::{HeaderRule, Redirect, TrailingSlash};

    fn run(glob: &str, service: &str, region: &str) -> Rewrite {
        Rewrite {
            pattern: UrlPattern::Glob(glob.into()),
            target: RewriteTarget::Run {
                service_id: service.into(),
                region: region.into(),
            },
        }
    }

    fn path_rule(glob: &str, path: &str) -> Rewrite {
        Rewrite {
            pattern: UrlPattern::Glob(glob.into()),
            target: RewriteTarget::Path(path.into()),
        }
    }

    fn route(service: &str, path: &str) -> AppRoute {
        AppRoute {
            service_id: service.into(),
            region: "europe-west1".into(),
            path: path.into(),
        }
    }

    fn config(rewrites: Vec<Rewrite>) -> HostingConfig {
        HostingConfig {
            rewrites,
            ..HostingConfig::default()
        }
    }

    #[test]
    fn route_globs_cover_the_prefix_and_everything_below() {
        assert_eq!(route_glob("/my-blog"), "/my-blog{,/**}");
        assert_eq!(route_glob("/"), "**");
        assert_eq!(route_path_of("/a/b{,/**}"), Some("/a/b"));
        assert_eq!(route_path_of("**"), Some("/"));
        for other in ["/a/**", "/a{,/**}x", "{,/**}", "/a/{,/**}", "/a*{,/**}"] {
            assert_eq!(route_path_of(other), None, "{other}");
        }
        let glob = route_glob("/blog");
        for (path, expected) in [
            ("/blog", true),
            ("/blog/", true),
            ("/blog/a/b.css", true),
            ("/blogger", false),
            ("/", false),
        ] {
            assert_eq!(glob_matches(&glob, path), Some(expected), "{path}");
        }
    }

    #[test]
    fn glob_matcher_models_the_firebase_subset() {
        assert_eq!(glob_matches("**", "/anything/at/all"), Some(true));
        assert_eq!(glob_matches("/*", "/a"), Some(true));
        assert_eq!(glob_matches("/*", "/a/b"), Some(false));
        assert_eq!(glob_matches("/a/?.js", "/a/b.js"), Some(true));
        assert_eq!(glob_matches("/{a,b{c,d}}/x", "/bd/x"), Some(true));
        assert_eq!(glob_matches("/{a,b}/x", "/c/x"), Some(false));
        for unknown in ["/[ab]", "!/a", "/@(a|b)", "/a{", "/a}"] {
            assert_eq!(glob_matches(unknown, "/a"), None, "{unknown}");
        }
    }

    #[test]
    fn add_to_an_empty_site() {
        let merged = merge_route(&HostingConfig::default(), &route("blog", "/blog")).expect("ok");
        assert_eq!(merged.edit, RouteEdit::Added { position: 0 });
        assert_eq!(
            merged.config.rewrites,
            [run("/blog{,/**}", "blog", "europe-west1")]
        );
    }

    #[test]
    fn add_leaves_foreign_rules_and_other_fields_untouched() {
        let mut base = config(vec![
            run("/a{,/**}", "a", "us-central1"),
            path_rule("/docs/**", "/docs.html"),
            Rewrite {
                pattern: UrlPattern::Regex("^/api/.*$".into()),
                target: RewriteTarget::Function {
                    function: "api".into(),
                    region: None,
                },
            },
        ]);
        base.redirects = vec![Redirect {
            pattern: UrlPattern::Glob("/old".into()),
            location: "/new".into(),
            status_code: 301,
        }];
        base.headers = vec![HeaderRule {
            pattern: UrlPattern::Glob("/a/_astro/**".into()),
            headers: BTreeMap::from([("Cache-Control".into(), "immutable".into())]),
        }];
        base.clean_urls = Some(true);
        base.trailing_slash = Some(TrailingSlash::Remove);
        let merged = merge_route(&base, &route("blog", "/blog")).expect("ok");
        // The regex rule cannot be evaluated: the new rule goes before it, with a note.
        assert_eq!(merged.edit, RouteEdit::Added { position: 2 });
        assert_eq!(merged.notes.len(), 1, "{:?}", merged.notes);
        let mut expected = base;
        expected
            .rewrites
            .insert(2, run("/blog{,/**}", "blog", "europe-west1"));
        assert_eq!(merged.config, expected);
    }

    #[test]
    fn first_match_order_puts_narrow_routes_before_broad_ones() {
        // A narrower prefix goes before the broader one that would shadow it.
        let base = config(vec![
            run("/blog{,/**}", "blog", "europe-west1"),
            path_rule("**", "/index.html"),
        ]);
        let merged = merge_route(&base, &route("labs", "/blog/labs")).expect("ok");
        assert_eq!(merged.edit, RouteEdit::Added { position: 0 });
        assert!(merged.notes.is_empty());

        // A broader prefix goes after a narrower one, before the catch-all.
        let base = config(vec![
            run("/blog/labs{,/**}", "labs", "europe-west1"),
            path_rule("**", "/index.html"),
        ]);
        let merged = merge_route(&base, &route("blog", "/blog")).expect("ok");
        assert_eq!(merged.edit, RouteEdit::Added { position: 1 });
        assert_eq!(
            merged.config.rewrites,
            [
                run("/blog/labs{,/**}", "labs", "europe-west1"),
                run("/blog{,/**}", "blog", "europe-west1"),
                path_rule("**", "/index.html"),
            ]
        );

        // The root route matches everything, so it goes after every prefix route...
        let base = config(vec![run("/blog{,/**}", "blog", "europe-west1")]);
        let merged = merge_route(&base, &route("home", "/")).expect("ok");
        assert_eq!(merged.edit, RouteEdit::Added { position: 1 });
        // ...but before a foreign single-level wildcard that would shadow it.
        let base = config(vec![
            run("/blog{,/**}", "blog", "europe-west1"),
            path_rule("/?*", "/index.html"),
        ]);
        let merged = merge_route(&base, &route("home", "/")).expect("ok");
        assert_eq!(merged.edit, RouteEdit::Added { position: 1 });
    }

    #[test]
    fn replace_keeps_the_position_or_moves_on_a_path_change() {
        let base = config(vec![
            run("/a{,/**}", "a", "us-central1"),
            run("/blog{,/**}", "blog", "us-central1"),
            path_rule("**", "/index.html"),
        ]);
        // New region: same place.
        let merged = merge_route(&base, &route("blog", "/blog")).expect("ok");
        assert_eq!(
            merged.edit,
            RouteEdit::Retargeted {
                position: 1,
                previous: run("/blog{,/**}", "blog", "us-central1")
            }
        );
        assert_eq!(
            merged.config.rewrites[1],
            run("/blog{,/**}", "blog", "europe-west1")
        );
        assert_eq!(merged.config.rewrites.len(), 3);

        // New path: the old rule goes, the new one is placed by first-match order.
        let merged = merge_route(&base, &route("blog", "/journal")).expect("ok");
        assert_eq!(
            merged.config.rewrites,
            [
                run("/a{,/**}", "a", "us-central1"),
                run("/journal{,/**}", "blog", "europe-west1"),
                path_rule("**", "/index.html"),
            ]
        );
        assert!(matches!(merged.edit, RouteEdit::Moved { position: 1, .. }));

        // The same route again changes nothing.
        let again = merge_route(&merged.config, &route("blog", "/journal")).expect("ok");
        assert_eq!(again.edit, RouteEdit::Unchanged);
        assert_eq!(again.config, merged.config);
    }

    #[test]
    fn delete_removes_only_our_rules() {
        let hand_written = run("/old-blog/**", "blog", "europe-west1");
        let base = config(vec![
            run("/a{,/**}", "a", "us-central1"),
            run("/blog{,/**}", "blog", "europe-west1"),
            hand_written.clone(),
        ]);
        let merged = remove_route(&base, "blog");
        assert_eq!(
            merged.edit,
            RouteEdit::Removed {
                previous: vec![run("/blog{,/**}", "blog", "europe-west1")]
            }
        );
        assert_eq!(
            merged.config.rewrites,
            [run("/a{,/**}", "a", "us-central1"), hand_written]
        );
        assert_eq!(
            remove_route(&merged.config, "blog").edit,
            RouteEdit::Unchanged
        );
    }

    #[test]
    fn removing_a_service_drops_every_rewrite_to_it_and_keeps_the_rest() {
        // `zcd down`: the service goes away, so the hand-written rule to it goes too; another
        // region of the same name, other apps and non-Run rules stay in their order.
        let base = config(vec![
            run("/a{,/**}", "a", "us-central1"),
            run("/blog{,/**}", "blog", "europe-west1"),
            path_rule("/legacy", "/index.html"),
            run("/old-blog/**", "blog", "europe-west1"),
            run("/blog-us{,/**}", "blog", "us-central1"),
        ]);
        let merged =
            remove_service_rewrites(&base, |id, region| id == "blog" && region == "europe-west1");
        assert_eq!(
            merged.edit,
            RouteEdit::Removed {
                previous: vec![
                    run("/blog{,/**}", "blog", "europe-west1"),
                    run("/old-blog/**", "blog", "europe-west1"),
                ]
            }
        );
        assert_eq!(
            merged.config.rewrites,
            [
                run("/a{,/**}", "a", "us-central1"),
                path_rule("/legacy", "/index.html"),
                run("/blog-us{,/**}", "blog", "us-central1"),
            ]
        );
        assert_eq!(
            remove_service_rewrites(&merged.config, |id, _| id == "nothing").edit,
            RouteEdit::Unchanged
        );
    }

    #[test]
    fn a_foreign_rule_for_the_same_path_is_a_conflict() {
        for glob in ["/blog{,/**}", "/blog/**", "/blog", "/blog/"] {
            let base = config(vec![run(glob, "someone-else", "europe-west1")]);
            let err = merge_route(&base, &route("blog", "/blog")).expect_err(glob);
            assert_eq!(err.path, "/blog");
            assert!(err.rule.contains("someone-else"), "{err}");
        }
        let base = config(vec![path_rule("**", "/index.html")]);
        assert!(merge_route(&base, &route("home", "/")).is_err());
        // A different prefix is no conflict.
        let base = config(vec![run("/blogger{,/**}", "x", "europe-west1")]);
        assert!(merge_route(&base, &route("blog", "/blog")).is_ok());
    }
}
