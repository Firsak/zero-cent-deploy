//! Stack detection for `zcd deploy` without a Dockerfile.
//!
//! [`detect`] looks at marker files in the build context of a repository through
//! [`RepoFiles`] (reads only):
//! * server stacks: `go.mod` (go), `package.json` (node), `pyproject.toml`, `requirements.txt`,
//!   `Pipfile` or `setup.py` (python);
//! * static: no server marker and an `index.html` in the context root or in one of
//!   [`STATIC_SITE_DIRS`] (first match wins).
//!
//! Markers of two different server stacks are ambiguous: zcd does not guess and asks for a
//! Dockerfile instead. What zcd generates for the detected stack is [`crate::dockerize`].

use std::fmt;

use crate::changes::{ChangeError, RepoError, RepoFiles, RepoPath};

/// Application stack of a repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stack {
    Node,
    Python,
    Go,
    /// Prebuilt files served by nginx.
    Static,
}

impl Stack {
    /// Lowercase name, as printed.
    pub fn as_str(self) -> &'static str {
        match self {
            Stack::Node => "node",
            Stack::Python => "python",
            Stack::Go => "go",
            Stack::Static => "static",
        }
    }
}

impl fmt::Display for Stack {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Marker files of the server stacks, relative to the build context, in the order checked.
pub const SERVER_MARKERS: [(Stack, &str); 6] = [
    (Stack::Go, "go.mod"),
    (Stack::Node, "package.json"),
    (Stack::Python, "pyproject.toml"),
    (Stack::Python, "requirements.txt"),
    (Stack::Python, "Pipfile"),
    (Stack::Python, "setup.py"),
];

/// Directories searched for `index.html`, relative to the build context, in order. `.` is the
/// context root.
pub const STATIC_SITE_DIRS: [&str; 9] = [
    ".", "public", "dist", "build", "out", "_site", "site", "www", "docs",
];

/// What [`detect`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    pub stack: Stack,
    /// Repository-relative files that decided the stack.
    pub markers: Vec<RepoPath>,
    /// Static only: directory holding `index.html`, relative to the build context (`.` = the
    /// context itself).
    pub site_dir: Option<String>,
}

/// Why no stack could be chosen.
#[derive(Debug, thiserror::Error)]
pub enum DetectError {
    #[error(
        "cannot tell the stack of `{context}`: none of go.mod, package.json, pyproject.toml, \
         requirements.txt, Pipfile, setup.py, and no index.html in {dirs}; add a Dockerfile",
        dirs = STATIC_SITE_DIRS.join(", ")
    )]
    Unknown { context: String },
    #[error(
        "`{context}` has markers of more than one stack ({found}); zcd does not guess, add a \
         Dockerfile",
        found = .markers.iter().map(|(stack, path)| format!("{stack}: {path}")).collect::<Vec<_>>().join(", ")
    )]
    Ambiguous {
        context: String,
        markers: Vec<(Stack, RepoPath)>,
    },
    #[error("build context `{context}`: {source}")]
    InvalidContext {
        context: String,
        #[source]
        source: ChangeError,
    },
    #[error(transparent)]
    Repo(#[from] RepoError),
}

/// Detects the stack of the build context `context` (the manifest's `build.context`, e.g. `.` or
/// `web`). Reads only.
pub fn detect(repo: &dyn RepoFiles, context: &str) -> Result<Detection, DetectError> {
    let mut server: Vec<(Stack, RepoPath)> = Vec::new();
    for (stack, name) in SERVER_MARKERS {
        let path = in_context(context, name)?;
        if is_file(repo, &path)? {
            server.push((stack, path));
        }
    }
    if let Some((first, _)) = server.first() {
        let first = *first;
        if server.iter().any(|(stack, _)| *stack != first) {
            return Err(DetectError::Ambiguous {
                context: context.to_owned(),
                markers: server,
            });
        }
        return Ok(Detection {
            stack: first,
            markers: server.into_iter().map(|(_, path)| path).collect(),
            site_dir: None,
        });
    }
    for dir in STATIC_SITE_DIRS {
        let index = if dir == "." {
            "index.html".to_owned()
        } else {
            format!("{dir}/index.html")
        };
        let path = in_context(context, &index)?;
        if is_file(repo, &path)? {
            return Ok(Detection {
                stack: Stack::Static,
                markers: vec![path],
                site_dir: Some(dir.to_owned()),
            });
        }
    }
    Err(DetectError::Unknown {
        context: context.to_owned(),
    })
}

/// `true` if `path` is a regular file. A directory where a file is expected (or a file where a
/// directory is, e.g. a `build` script next to no `build/` folder) counts as absent.
pub(crate) fn is_file(repo: &dyn RepoFiles, path: &RepoPath) -> Result<bool, RepoError> {
    match repo.read(path) {
        Ok(content) => Ok(content.is_some()),
        Err(RepoError::NotAFile { .. }) => Ok(false),
        Err(err) => Err(err),
    }
}

/// `context/relative` as a repository path. The manifest accepts `./web` and `web/`; `.` and
/// empty segments are dropped (a [`RepoPath`] has neither).
pub(crate) fn in_context(context: &str, relative: &str) -> Result<RepoPath, DetectError> {
    let joined: Vec<&str> = context
        .split('/')
        .chain(relative.split('/'))
        .filter(|segment| !segment.is_empty() && *segment != ".")
        .collect();
    RepoPath::parse(&joined.join("/")).map_err(|source| DetectError::InvalidContext {
        context: context.to_owned(),
        source,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use super::*;

    /// In-memory repository; `write`/`remove` are counted and must stay at 0 here.
    #[derive(Default)]
    pub(crate) struct MemoryRepo {
        pub(crate) files: Mutex<BTreeMap<String, Vec<u8>>>,
        pub(crate) writes: Mutex<usize>,
    }

    impl MemoryRepo {
        pub(crate) fn with(paths: &[&str]) -> Self {
            let repo = Self::default();
            for path in paths {
                repo.files
                    .lock()
                    .expect("files lock")
                    .insert((*path).to_owned(), b"x\n".to_vec());
            }
            repo
        }

        pub(crate) fn writes(&self) -> usize {
            *self.writes.lock().expect("writes lock")
        }
    }

    impl RepoFiles for MemoryRepo {
        fn id(&self) -> String {
            "memory://repo".into()
        }
        fn read(&self, path: &RepoPath) -> Result<Option<Vec<u8>>, RepoError> {
            Ok(self
                .files
                .lock()
                .expect("files lock")
                .get(path.as_str())
                .cloned())
        }
        fn write(&self, path: &RepoPath, bytes: &[u8]) -> Result<(), RepoError> {
            *self.writes.lock().expect("writes lock") += 1;
            self.files
                .lock()
                .expect("files lock")
                .insert(path.as_str().to_owned(), bytes.to_vec());
            Ok(())
        }
        fn remove(&self, path: &RepoPath) -> Result<(), RepoError> {
            *self.writes.lock().expect("writes lock") += 1;
            self.files.lock().expect("files lock").remove(path.as_str());
            Ok(())
        }
    }

    fn markers(detection: &Detection) -> Vec<&str> {
        detection.markers.iter().map(RepoPath::as_str).collect()
    }

    #[test]
    fn each_stack_is_detected_from_its_marker() {
        let cases: [(&[&str], Stack, &[&str]); 7] = [
            (&["go.mod", "main.go"], Stack::Go, &["go.mod"]),
            (
                &["package.json", "index.js"],
                Stack::Node,
                &["package.json"],
            ),
            (&["requirements.txt"], Stack::Python, &["requirements.txt"]),
            (
                &["pyproject.toml", "requirements.txt"],
                Stack::Python,
                &["pyproject.toml", "requirements.txt"],
            ),
            (&["Pipfile"], Stack::Python, &["Pipfile"]),
            (&["setup.py"], Stack::Python, &["setup.py"]),
            (&["index.html", "style.css"], Stack::Static, &["index.html"]),
        ];
        for (files, stack, expected) in cases {
            let repo = MemoryRepo::with(files);
            let detection = detect(&repo, ".").expect("detected");
            assert_eq!(detection.stack, stack, "{files:?}");
            assert_eq!(markers(&detection), expected, "{files:?}");
            assert_eq!(repo.writes(), 0);
        }
    }

    #[test]
    fn a_server_marker_wins_over_index_html() {
        // A Vite or Express app has an index.html too; it is not a static site.
        let repo = MemoryRepo::with(&["package.json", "index.html", "public/index.html"]);
        let detection = detect(&repo, ".").expect("detected");
        assert_eq!(detection.stack, Stack::Node);
        assert_eq!(detection.site_dir, None);
    }

    #[test]
    fn static_site_directory_is_the_first_with_an_index() {
        let cases: [(&[&str], &str); 4] = [
            (&["public/index.html", "README.md"], "public"),
            (&["dist/index.html", "docs/index.html"], "dist"),
            (&["index.html", "public/index.html"], "."),
            (&["docs/index.html"], "docs"),
        ];
        for (files, dir) in cases {
            let detection = detect(&MemoryRepo::with(files), ".").expect("static");
            assert_eq!(detection.stack, Stack::Static);
            assert_eq!(detection.site_dir.as_deref(), Some(dir), "{files:?}");
        }
    }

    #[test]
    fn detection_stays_inside_the_build_context() {
        let repo = MemoryRepo::with(&["package.json", "web/public/index.html"]);
        for context in ["web", "./web", "web/", "./web/"] {
            let detection = detect(&repo, context).expect("static in web");
            assert_eq!(detection.stack, Stack::Static, "{context}");
            assert_eq!(markers(&detection), ["web/public/index.html"]);
            assert_eq!(detection.site_dir.as_deref(), Some("public"));
        }
        // The root has package.json, so "." is node.
        assert_eq!(detect(&repo, "./").expect("root").stack, Stack::Node);
    }

    #[test]
    fn two_server_stacks_are_ambiguous() {
        let repo = MemoryRepo::with(&["go.mod", "package.json", "index.html"]);
        let err = detect(&repo, ".").expect_err("ambiguous");
        assert_eq!(
            err.to_string(),
            "`.` has markers of more than one stack (go: go.mod, node: package.json); zcd does \
             not guess, add a Dockerfile"
        );
    }

    #[test]
    fn nothing_known_is_an_error_not_a_guess() {
        let repo = MemoryRepo::with(&["README.md", "src/index.html"]);
        let err = detect(&repo, ".").expect_err("unknown");
        assert!(matches!(err, DetectError::Unknown { .. }), "{err:?}");
        assert!(err.to_string().ends_with("add a Dockerfile"), "{err}");
    }

    #[test]
    fn a_context_leaving_the_repository_is_refused() {
        let err = detect(&MemoryRepo::default(), "../other").expect_err("outside");
        assert!(matches!(err, DetectError::InvalidContext { .. }), "{err:?}");
    }
}
