//! Running local programs (docker, gcloud, git) with a retry on ETXTBSY.

use std::io;
use std::process::Output;
use std::time::Duration;

/// `ETXTBSY`: the executable is still open for writing in some process. This happens for a
/// binary or script that was written moments ago while another thread forked (the child holds
/// the write descriptor until it calls exec), so the spawn is simply tried again. Unix only:
/// Windows error 26 means something else.
const ETXTBSY: i32 = 26;
const ATTEMPTS: u32 = 5;

/// `command.output()`, retried a few times while the program is "text file busy".
pub async fn output(command: &mut tokio::process::Command) -> io::Result<Output> {
    let mut attempt = 1;
    loop {
        match command.output().await {
            Err(err) if cfg!(unix) && err.raw_os_error() == Some(ETXTBSY) && attempt < ATTEMPTS => {
                tokio::time::sleep(Duration::from_millis(50 * u64::from(attempt))).await;
                attempt += 1;
            }
            result => return result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_program_is_reported_at_once() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let err = runtime
            .block_on(output(&mut tokio::process::Command::new(
                "/nonexistent/zcd-test-program",
            )))
            .expect_err("missing");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[cfg(unix)]
    #[test]
    fn a_busy_program_is_retried_until_it_is_released() {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("busy.sh");
        let mut file = std::fs::File::create(&path).expect("create");
        file.write_all(b"#!/bin/sh\necho ok\n").expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        // While `file` is open for writing, exec fails with ETXTBSY; release it after the first try.
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            drop(file);
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let out = runtime
            .block_on(output(&mut tokio::process::Command::new(&path)))
            .expect("ran after the retry");
        releaser.join().expect("released");
        assert_eq!(out.stdout, b"ok\n");
    }
}
