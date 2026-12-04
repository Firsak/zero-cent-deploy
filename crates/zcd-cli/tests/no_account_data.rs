//! Guard: no recorded output of zcd keeps a person's e-mail or a Cloud Billing account ID in
//! full. zcd output lands in chats, CI logs (public for public repositories) and bug reports.
//!
//! Every insta snapshot of the workspace (command output, plans, audit and `ls` text, dashboard
//! pages, errors) must be a fixed point of `redact::text`: masking it again changes nothing. A
//! new snapshot test is covered without being listed here. The fixtures' account
//! (`dev@example.com`, `owner@example.com`, billing account `000000-000000-000000`) appears in
//! many of them, so a masking call that goes missing shows up at once. The fixtures' billing
//! account display name (`My Billing Account`) must not appear at all.

use std::fs;
use std::path::{Path, PathBuf};

use zcd_core::redact;

/// Values the fakes and fixtures hand to zcd as the person's account. A billing account's
/// display name is the user's own text and may name a person: never shown either.
const FIXTURE_VALUES: [&str; 6] = [
    "dev@example.com",
    "owner@example.com",
    "000000-000000-000000",
    "111111-111111-111111",
    // As a user may type it.
    "01ab23-45cd67-89ef01",
    "My Billing Account",
];

fn snapshot_files(dir: &Path, found: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        if path.is_dir() {
            if name != "target" && name != "fixtures" {
                snapshot_files(&path, found);
            }
        } else if path
            .extension()
            .is_some_and(|ext| ext == "snap" || ext == "new")
        {
            found.push(path);
        }
    }
}

/// The snapshot body: everything after insta's `---` header.
fn body(content: &str) -> &str {
    content
        .strip_prefix("---\n")
        .and_then(|rest| rest.split_once("\n---\n"))
        .map_or(content, |(_, body)| body)
}

#[test]
fn every_snapshot_of_zcd_output_is_already_masked() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates directory")
        .to_path_buf();
    let mut files = Vec::new();
    snapshot_files(&crates, &mut files);
    files.sort();
    // A walk that finds nothing would pass vacuously.
    assert!(files.len() >= 50, "only {} snapshots found", files.len());
    let mut offenders = Vec::new();
    for file in &files {
        let content = fs::read_to_string(file).expect("snapshot is UTF-8");
        let body = body(&content);
        let masked = redact::text(body);
        let fixture = FIXTURE_VALUES.iter().find(|value| body.contains(*value));
        if masked != body || fixture.is_some() {
            let line = body
                .lines()
                .zip(masked.lines())
                .find(|(seen, want)| seen != want)
                .map_or_else(
                    || format!("contains {fixture:?}"),
                    |(seen, _)| seen.to_owned(),
                );
            offenders.push(format!("{}: {line}", file.display()));
        }
    }
    assert!(
        offenders.is_empty(),
        "zcd output keeps a full e-mail or billing account ID:\n{}",
        offenders.join("\n")
    );
}
