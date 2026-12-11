//! Local-disk adapters behind the [`PlanStore`] and [`RepoFiles`] traits.
//!
//! This is the only module of zcd-core that touches the file system; `clippy.toml` of the crate
//! forbids `std::fs` everywhere else. There is no network or process I/O in zcd-core at all.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::changes::{RepoError, RepoFiles, RepoPath};
use crate::plan::{PlanId, PlanStore, default_plan_dir};

/// The user's home directory for zcd's own files (`~/.config/zcd`, `~/.local/state/zcd`): `HOME`;
/// on Windows `USERPROFILE` when `HOME` is unset or not absolute ([`crate::host::pick_home`]).
pub fn home_var() -> Option<std::ffi::OsString> {
    crate::host::pick_home(
        env::var_os("HOME"),
        env::var_os("USERPROFILE"),
        cfg!(windows),
    )
}

/// Plans as `<dir>/<plan-id>.json`. Directory and files are private to the user on Unix (plans
/// can contain diffs of private repositories).
#[derive(Debug, Clone)]
pub struct DirPlanStore {
    dir: PathBuf,
}

impl DirPlanStore {
    /// Store in an explicit directory (tests, `--plans-dir`).
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Store in the default `$XDG_STATE_HOME/zcd/plans` (see [`default_plan_dir`]); `None` if
    /// neither `XDG_STATE_HOME` nor `HOME` is a usable absolute path.
    pub fn from_env() -> Option<Self> {
        let xdg = env::var_os("XDG_STATE_HOME");
        let home = home_var();
        default_plan_dir(xdg.as_deref(), home.as_deref()).map(Self::new)
    }

    /// Directory holding the plans.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn file(&self, id: &PlanId) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }
}

impl PlanStore for DirPlanStore {
    fn save(&self, id: &PlanId, canonical_json: &[u8]) -> io::Result<()> {
        create_private_dir(&self.dir)?;
        write_atomic(&self.file(id), canonical_json, private_file_permissions())
    }

    fn load(&self, id: &PlanId) -> io::Result<Option<Vec<u8>>> {
        match fs::read(self.file(id)) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn remove(&self, id: &PlanId) -> io::Result<()> {
        match fs::remove_file(self.file(id)) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err),
            _ => Ok(()),
        }
    }
}

/// A repository working tree on disk. Refuses to read or write through symlinks, so a change to
/// `link.conf -> Dockerfile` cannot modify the Dockerfile.
#[derive(Debug, Clone)]
pub struct DirRepo {
    root: PathBuf,
}

impl DirRepo {
    /// Opens the repository rooted at `root` (canonicalized; must be a directory).
    pub fn open(root: impl AsRef<Path>) -> Result<Self, RepoError> {
        let root = root.as_ref();
        let open_error = |source| RepoError::Open {
            root: root.display().to_string(),
            source,
        };
        let canonical = fs::canonicalize(root).map_err(open_error)?;
        let metadata = fs::metadata(&canonical).map_err(open_error)?;
        if !metadata.is_dir() {
            return Err(open_error(io::Error::new(
                io::ErrorKind::NotADirectory,
                "not a directory",
            )));
        }
        Ok(Self { root: canonical })
    }

    /// Resolves `path` below the root without following symlinks. Returns the absolute path and
    /// whether the file exists.
    fn resolve(&self, path: &RepoPath) -> Result<(PathBuf, bool), RepoError> {
        let io_error = |source| RepoError::Io {
            path: path.to_string(),
            source,
        };
        let segments: Vec<&str> = path.segments().collect();
        let mut current = self.root.clone();
        for (index, segment) in segments.iter().enumerate() {
            current.push(segment);
            let shown = segments[..=index].join("/");
            match fs::symlink_metadata(&current) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(RepoError::Symlink { path: shown });
                }
                Ok(meta) => {
                    let is_last = index + 1 == segments.len();
                    if (is_last && !meta.is_file()) || (!is_last && !meta.is_dir()) {
                        return Err(RepoError::NotAFile { path: shown });
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    // Nothing below a missing directory exists either.
                    let mut full = self.root.clone();
                    full.extend(&segments);
                    return Ok((full, false));
                }
                Err(err) => return Err(io_error(err)),
            }
        }
        Ok((current, true))
    }
}

impl RepoFiles for DirRepo {
    fn id(&self) -> String {
        self.root.to_string_lossy().into_owned()
    }

    fn read(&self, path: &RepoPath) -> Result<Option<Vec<u8>>, RepoError> {
        let (full, exists) = self.resolve(path)?;
        if !exists {
            return Ok(None);
        }
        fs::read(&full).map(Some).map_err(|source| RepoError::Io {
            path: path.to_string(),
            source,
        })
    }

    fn write(&self, path: &RepoPath, bytes: &[u8]) -> Result<(), RepoError> {
        let (full, exists) = self.resolve(path)?;
        let io_error = |source| RepoError::Io {
            path: path.to_string(),
            source,
        };
        // Keep the mode of an existing file (e.g. an executable entrypoint script).
        let permissions = if exists {
            Some(fs::metadata(&full).map_err(io_error)?.permissions())
        } else {
            None
        };
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).map_err(io_error)?;
        }
        write_atomic(&full, bytes, permissions).map_err(io_error)
    }

    fn remove(&self, path: &RepoPath) -> Result<(), RepoError> {
        let (full, exists) = self.resolve(path)?;
        if !exists {
            return Ok(());
        }
        fs::remove_file(&full).map_err(|source| RepoError::Io {
            path: path.to_string(),
            source,
        })
    }
}

/// Writes `bytes` to `path` for the user only: the parent directory is created (or set back) to
/// mode 0700 and the file is written atomically with mode 0600 (a local credential such as the
/// Neon API key of `zcd neon login`). Readers never see a half-written file.
pub fn write_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no directory"))?;
    create_private_dir(parent)?;
    write_atomic(path, bytes, private_file_permissions())
}

/// How often [`write_atomic`] draws another temporary name when one is taken.
const TEMP_ATTEMPTS: u32 = 8;

/// A random 64-bit suffix: std seeds every `RandomState` from the operating system's random
/// source, so the name of a temporary file cannot be guessed in advance.
fn random_suffix() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u32(std::process::id());
    hasher.finish()
}

/// Creates a new temporary file next to `target` and never opens an existing one
/// (`O_CREAT|O_EXCL`): a file or symlink planted at the name makes the open fail, so it is never
/// followed or truncated. The name carries a random suffix; a taken name is drawn again. On Unix
/// the file starts with mode 0600 when `private` (plans, files whose mode is set afterwards),
/// else with the default mode of a new file (0666 minus the umask).
fn create_temp(target: &Path, private: bool) -> io::Result<(PathBuf, fs::File)> {
    let file_name = target
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
    let mut attempt = 1;
    loop {
        let temp = target.with_file_name(format!(
            ".{}.zcd-tmp-{:016x}",
            file_name.to_string_lossy(),
            random_suffix()
        ));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(if private { 0o600 } else { 0o666 });
        }
        #[cfg(not(unix))]
        let _ = private;
        match options.open(&temp) {
            Ok(file) => return Ok((temp, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists && attempt < TEMP_ATTEMPTS => {
                attempt += 1;
            }
            Err(err) => return Err(err),
        }
    }
}

/// Writes `bytes` to a new temporary sibling (see [`create_temp`]) and renames it over
/// `target`, so readers never see a half-written file. Permissions are applied before any
/// content is written.
fn write_atomic(
    target: &Path,
    bytes: &[u8],
    permissions: Option<fs::Permissions>,
) -> io::Result<()> {
    let (temp, mut file) = create_temp(target, permissions.is_some())?;
    let result = (|| {
        if let Some(permissions) = permissions {
            file.set_permissions(permissions)?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temp, target)
    })();
    if result.is_err() {
        // Best effort: the original error is what matters; a leftover temp file is harmless.
        let _ = fs::remove_file(&temp);
    }
    result
}

/// Creates `dir` (and its parents) private to the user. A directory that exists already is set
/// back to 0700: an earlier version or the user may have opened it up.
#[cfg(unix)]
fn create_private_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    if fs::metadata(dir)?.permissions().mode() & 0o777 != 0o700 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)
}

#[cfg(unix)]
fn private_file_permissions() -> Option<fs::Permissions> {
    use std::os::unix::fs::PermissionsExt;
    Some(fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn private_file_permissions() -> Option<fs::Permissions> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(byte: char) -> PlanId {
        PlanId::parse(&byte.to_string().repeat(64)).expect("valid id")
    }

    #[test]
    fn dir_plan_store_round_trips_and_removes() {
        let temp = tempfile::tempdir().expect("tempdir");
        let store = DirPlanStore::new(temp.path().join("zcd/plans"));
        assert_eq!(store.load(&id('a')).expect("load"), None);
        store.save(&id('a'), b"{}").expect("save");
        assert_eq!(store.load(&id('a')).expect("load"), Some(b"{}".to_vec()));
        store.remove(&id('a')).expect("remove");
        store.remove(&id('a')).expect("removing twice is fine");
        assert_eq!(store.load(&id('a')).expect("load"), None);
    }

    #[cfg(unix)]
    #[test]
    fn private_files_are_written_whole_and_for_the_user_only() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().expect("tempdir");
        let dir = temp.path().join("config/zcd");
        let path = dir.join("key");
        write_private_file(&path, b"first").expect("write");
        write_private_file(&path, b"second").expect("replace");
        assert_eq!(fs::read(&path).expect("read"), b"second");
        let file_mode = fs::metadata(&path).expect("meta").permissions().mode();
        assert_eq!(file_mode & 0o777, 0o600, "file mode {file_mode:o}");
        let dir_mode = fs::metadata(&dir).expect("meta").permissions().mode();
        assert_eq!(dir_mode & 0o777, 0o700, "dir mode {dir_mode:o}");
        let leftovers: Vec<_> = fs::read_dir(&dir).expect("list").collect();
        assert_eq!(leftovers.len(), 1, "no temporary file stays");
    }

    #[cfg(unix)]
    #[test]
    fn plans_are_private_to_the_user() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().expect("tempdir");
        let store = DirPlanStore::new(temp.path().join("plans"));
        store.save(&id('b'), b"{}").expect("save");
        let dir_mode = fs::metadata(store.dir()).expect("dir").permissions().mode();
        let file_mode = fs::metadata(store.dir().join(format!("{}.json", id('b'))))
            .expect("file")
            .permissions()
            .mode();
        assert_eq!(dir_mode & 0o077, 0, "dir mode {dir_mode:o}");
        assert_eq!(file_mode & 0o777, 0o600, "file mode {file_mode:o}");
    }

    #[cfg(unix)]
    #[test]
    fn an_opened_up_plans_directory_is_made_private_again() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().expect("tempdir");
        let dir = temp.path().join("plans");
        fs::create_dir(&dir).expect("mkdir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).expect("chmod");
        DirPlanStore::new(&dir).save(&id('c'), b"{}").expect("save");
        let mode = fs::metadata(&dir).expect("dir").permissions().mode();
        assert_eq!(mode & 0o777, 0o700, "dir mode {mode:o}");
    }

    #[cfg(unix)]
    #[test]
    fn a_planted_symlink_is_never_followed() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().expect("tempdir");
        let victim = temp.path().join("victim");
        fs::write(&victim, "keep me").expect("victim");
        let dir = temp.path().join("plans");
        fs::create_dir(&dir).expect("mkdir");
        let target = dir.join("plan.json");
        // The old temporary name was predictable: `.<name>.zcd-tmp-<pid>`.
        let planted = dir.join(format!(".plan.json.zcd-tmp-{}", std::process::id()));
        std::os::unix::fs::symlink(&victim, &planted).expect("symlink");
        write_atomic(&target, b"secret plan", private_file_permissions()).expect("write");
        assert_eq!(fs::read_to_string(&victim).expect("victim"), "keep me");
        assert_eq!(fs::read_to_string(&target).expect("target"), "secret plan");
        let mode = fs::metadata(&target).expect("target").permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "file mode {mode:o}");
        // Only the planted link is left next to the plan: no temporary file stays behind.
        let mut names: Vec<String> = fs::read_dir(&dir)
            .expect("list")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        assert_eq!(names.len(), 2, "{names:?}");
        assert!(names.contains(&"plan.json".to_owned()));
    }

    #[cfg(unix)]
    #[test]
    fn a_temporary_name_that_exists_is_never_opened() {
        let temp = tempfile::tempdir().expect("tempdir");
        let target = temp.path().join("file");
        let (first, _file) = create_temp(&target, true).expect("first");
        let (second, _other) = create_temp(&target, true).expect("second");
        assert_ne!(
            first, second,
            "every temporary file gets its own random name"
        );
        assert!(
            first
                .file_name()
                .expect("name")
                .to_string_lossy()
                .starts_with(".file.zcd-tmp-")
        );
    }

    #[cfg(unix)]
    #[test]
    fn repo_write_keeps_file_mode() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().expect("tempdir");
        let script = temp.path().join("entry.sh");
        fs::write(&script, "#!/bin/sh\n").expect("write");
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod");
        let repo = DirRepo::open(temp.path()).expect("open");
        repo.write(
            &RepoPath::parse("entry.sh").expect("path"),
            b"#!/bin/sh\necho hi\n",
        )
        .expect("write");
        let mode = fs::metadata(&script).expect("meta").permissions().mode();
        assert_eq!(mode & 0o777, 0o755);
        assert_eq!(
            fs::read_to_string(&script).expect("read"),
            "#!/bin/sh\necho hi\n"
        );
    }

    #[test]
    fn open_rejects_missing_and_non_directory_roots() {
        let temp = tempfile::tempdir().expect("tempdir");
        assert!(matches!(
            DirRepo::open(temp.path().join("missing")),
            Err(RepoError::Open { .. })
        ));
        let file = temp.path().join("file");
        fs::write(&file, "x").expect("write");
        assert!(matches!(DirRepo::open(&file), Err(RepoError::Open { .. })));
    }
}
