//! Host conventions that differ on Windows, as pure rules over values the caller reads (no I/O):
//! how a program name is looked up on `PATH` with `PATHEXT`, which files count as executable, and
//! which directory is the user's home.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

/// `PATHEXT` when the variable is unset or empty: what Windows itself assumes.
pub const DEFAULT_PATHEXT: &str = ".COM;.EXE;.BAT;.CMD";

/// The extensions of `pathext` (a `PATHEXT` value, `;`-separated), each starting with a dot;
/// [`DEFAULT_PATHEXT`] when it names none.
fn extensions(pathext: Option<&OsStr>) -> Vec<String> {
    let parse = |text: &str| -> Vec<String> {
        text.split(';')
            .map(str::trim)
            .filter(|ext| ext.len() > 1 && ext.starts_with('.'))
            .map(str::to_owned)
            .collect()
    };
    let given = pathext.map(|value| parse(&value.to_string_lossy()));
    match given {
        Some(found) if !found.is_empty() => found,
        _ => parse(DEFAULT_PATHEXT),
    }
}

/// Whether `path` has one of the extensions of `pathext` (case-insensitive), as Windows requires
/// of a program it starts by name.
pub fn has_executable_extension(path: &Path, pathext: Option<&OsStr>) -> bool {
    let Some(ext) = path.extension() else {
        return false;
    };
    let ext = format!(".{}", ext.to_string_lossy());
    extensions(pathext)
        .iter()
        .any(|known| known.eq_ignore_ascii_case(&ext))
}

/// The files Windows would try, in order, for the program `name` in the directories `dirs` (the
/// entries of `PATH`): `name` with each extension of `pathext` in turn, or `name` alone when it
/// already ends in one of them. A name with a path separator is not looked up: it is the only
/// candidate. Neither the current directory nor a relative entry of `PATH` (`.`, `bin`, `C:bin`)
/// is searched: zcd runs in app repositories it does not trust, and a `.\gcloud.cmd` there must
/// not run in place of gcloud.
pub fn windows_candidates(
    name: &OsStr,
    dirs: impl IntoIterator<Item = PathBuf>,
    pathext: Option<&OsStr>,
) -> Vec<PathBuf> {
    let text = name.to_string_lossy();
    if text.is_empty() {
        return Vec::new();
    }
    if text.contains(['/', '\\']) {
        return vec![PathBuf::from(name)];
    }
    // A root (`C:\x`, `\x`, `/x`) makes an entry independent of the current directory.
    let dirs: Vec<PathBuf> = dirs.into_iter().filter(|dir| dir.has_root()).collect();
    if has_executable_extension(Path::new(name), pathext) {
        return dirs.iter().map(|dir| dir.join(name)).collect();
    }
    let exts = extensions(pathext);
    dirs.iter()
        .flat_map(|dir| {
            exts.iter().map(move |ext| {
                let mut file = name.to_owned();
                file.push(ext);
                dir.join(file)
            })
        })
        .collect()
}

/// The user's home directory from the values of `HOME` and `USERPROFILE`. Outside Windows it is
/// `HOME`, as given. On Windows it is `USERPROFILE`: the profile's access rules are what keep
/// zcd's keys, passwords and plans to the user there, and the Docker CLI reads its config from
/// the profile too. `HOME` (Git Bash passes its own) counts only when `USERPROFILE` is unset,
/// and only as an absolute path; empty values count as unset.
pub fn pick_home(
    home: Option<OsString>,
    userprofile: Option<OsString>,
    windows: bool,
) -> Option<OsString> {
    if !windows {
        return home;
    }
    userprofile
        .filter(|profile| !profile.is_empty())
        .or_else(|| home.filter(|home| !home.is_empty() && Path::new(home).is_absolute()))
}

/// A path relative to a repository, with `/` between its parts on every platform: zcd names
/// repository files (`site/nginx.conf`) the same way in messages and findings everywhere, as the
/// manifest spells them.
pub fn slash_path(relative: &Path) -> String {
    relative
        .components()
        .map(|part| part.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dirs(list: &[&str]) -> Vec<PathBuf> {
        list.iter().map(PathBuf::from).collect()
    }

    #[test]
    fn a_name_without_extension_gets_each_pathext_extension_per_directory() {
        let found = windows_candidates(
            OsStr::new("gcloud"),
            dirs(&["/sdk/bin", "", "/usr/bin"]),
            Some(OsStr::new(".EXE;.CMD")),
        );
        assert_eq!(
            found,
            dirs(&[
                "/sdk/bin/gcloud.EXE",
                "/sdk/bin/gcloud.CMD",
                "/usr/bin/gcloud.EXE",
                "/usr/bin/gcloud.CMD"
            ])
        );
    }

    #[test]
    fn relative_path_entries_are_never_searched() {
        let found = windows_candidates(
            OsStr::new("gcloud"),
            dirs(&[".", "bin", "C:bin", "..\\tools", "/sdk/bin"]),
            Some(OsStr::new(".CMD")),
        );
        assert_eq!(found, dirs(&["/sdk/bin/gcloud.CMD"]));
        let found = windows_candidates(OsStr::new("gcloud.cmd"), dirs(&[".", "/sdk/bin"]), None);
        assert_eq!(found, dirs(&["/sdk/bin/gcloud.cmd"]));
    }

    #[test]
    fn an_unset_or_empty_pathext_means_the_windows_default() {
        for pathext in [None, Some(OsStr::new("")), Some(OsStr::new(" ; ;x"))] {
            let found = windows_candidates(OsStr::new("git"), dirs(&["/bin"]), pathext);
            assert_eq!(
                found,
                dirs(&[
                    "/bin/git.COM",
                    "/bin/git.EXE",
                    "/bin/git.BAT",
                    "/bin/git.CMD"
                ]),
                "{pathext:?}"
            );
        }
    }

    #[test]
    fn a_name_with_a_known_extension_is_looked_up_as_is() {
        let found = windows_candidates(
            OsStr::new("gcloud.cmd"),
            dirs(&["/a", "/b"]),
            Some(OsStr::new(".COM;.EXE;.BAT;.CMD")),
        );
        assert_eq!(found, dirs(&["/a/gcloud.cmd", "/b/gcloud.cmd"]));
    }

    #[test]
    fn a_name_with_another_extension_still_gets_the_pathext_ones() {
        let found = windows_candidates(
            OsStr::new("tool.v2"),
            dirs(&["/a"]),
            Some(OsStr::new(".EXE")),
        );
        assert_eq!(found, dirs(&["/a/tool.v2.EXE"]));
    }

    #[test]
    fn a_path_is_not_looked_up() {
        for name in ["C:\\tools\\zcd.exe", "./zcd", "bin/zcd"] {
            let found = windows_candidates(OsStr::new(name), dirs(&["/a"]), None);
            assert_eq!(found, dirs(&[name]));
        }
        assert!(windows_candidates(OsStr::new(""), dirs(&["/a"]), None).is_empty());
    }

    #[test]
    fn executable_extensions_are_compared_without_case() {
        let pathext = Some(OsStr::new(".COM;.EXE;.BAT;.CMD"));
        assert!(has_executable_extension(
            Path::new("/x/gcloud.cmd"),
            pathext
        ));
        assert!(has_executable_extension(Path::new("/x/ZCD.Exe"), pathext));
        assert!(!has_executable_extension(
            Path::new("/x/gcloud.ps1"),
            pathext
        ));
        assert!(!has_executable_extension(Path::new("/x/gcloud"), pathext));
        assert!(has_executable_extension(
            Path::new("/x/a.py"),
            Some(OsStr::new(".PY"))
        ));
    }

    #[test]
    fn repository_paths_are_shown_with_forward_slashes() {
        let nested: PathBuf = ["site", "conf", "nginx.conf"].iter().collect();
        assert_eq!(slash_path(&nested), "site/conf/nginx.conf");
        assert_eq!(slash_path(Path::new("zcd.toml")), "zcd.toml");
        assert_eq!(slash_path(Path::new("")), "");
        if cfg!(windows) {
            assert_eq!(slash_path(Path::new("site\\nginx.conf")), "site/nginx.conf");
        }
    }

    #[test]
    fn home_is_home_outside_windows() {
        let home = Some(OsString::from("/home/me"));
        let profile = Some(OsString::from("/profile"));
        assert_eq!(pick_home(home.clone(), profile.clone(), false), home);
        assert_eq!(pick_home(None, profile.clone(), false), None);
        assert_eq!(
            pick_home(Some(OsString::new()), profile, false),
            Some(OsString::new())
        );
    }

    #[test]
    fn on_windows_the_user_profile_wins_and_home_is_only_a_fallback() {
        let profile = Some(OsString::from("/profile"));
        // Absolute on the host that runs the test.
        let home = if cfg!(windows) {
            "D:\\home\\me"
        } else {
            "/home/me"
        };
        // A HOME outside the profile does not move zcd's private files out of it.
        assert_eq!(pick_home(Some(home.into()), profile.clone(), true), profile);
        assert_eq!(pick_home(None, profile.clone(), true), profile);
        assert_eq!(pick_home(Some("".into()), profile.clone(), true), profile);
        // Without a profile, an absolute HOME.
        for unset in [None, Some(OsString::new())] {
            assert_eq!(
                pick_home(Some(home.into()), unset.clone(), true),
                Some(home.into())
            );
            assert_eq!(
                pick_home(Some("relative".into()), unset.clone(), true),
                None
            );
            assert_eq!(pick_home(None, unset, true), None);
        }
        // Git Bash's own form of a path is not absolute for Windows.
        if cfg!(windows) {
            assert_eq!(pick_home(Some("/c/Users/me".into()), None, true), None);
        }
    }
}
