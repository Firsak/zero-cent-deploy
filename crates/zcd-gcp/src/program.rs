//! The file to start for a local program zcd runs by name (`gcloud`, `docker`, `git`, `gh`).
//!
//! On Windows, `std::process::Command::new("gcloud")` only tries `gcloud.exe`, but the Google
//! Cloud CLI installs `gcloud.cmd`. [`resolve`] looks the name up on `PATH` with the extensions of
//! `PATHEXT`, as the Windows shell does. Everywhere else the name is used as given.

use std::ffi::{OsStr, OsString};

/// The program to start for `name`: on Windows the first match on `PATH` with a `PATHEXT`
/// extension (`gcloud` → `C:\...\bin\gcloud.cmd`), else `name` unchanged, so a missing program
/// fails to start exactly as before; elsewhere always `name` unchanged.
pub fn resolve(name: impl AsRef<OsStr>) -> OsString {
    let name = name.as_ref();
    #[cfg(windows)]
    {
        let dirs = std::env::var_os("PATH")
            .map(|path| std::env::split_paths(&path).collect::<Vec<_>>())
            .unwrap_or_default();
        let pathext = std::env::var_os("PATHEXT");
        if let Some(found) = zcd_core::host::windows_candidates(name, dirs, pathext.as_deref())
            .into_iter()
            .find(|candidate| candidate.is_file())
        {
            return found.into_os_string();
        }
    }
    name.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(windows))]
    #[test]
    fn outside_windows_the_name_is_used_as_given() {
        assert_eq!(resolve("gcloud"), OsString::from("gcloud"));
        assert_eq!(resolve("/usr/bin/git"), OsString::from("/usr/bin/git"));
    }

    #[test]
    fn a_program_that_is_nowhere_keeps_its_name() {
        assert_eq!(
            resolve("zcd-test-no-such-program"),
            OsString::from("zcd-test-no-such-program")
        );
    }
}
