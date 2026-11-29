//! Writes the files `zcd deploy` generates for a repository without a Dockerfile straight into
//! that directory: no plan, no Google Cloud. A file that exists is never overwritten. The stack
//! smoke test (`e2e/smoke-stacks.sh`) builds and runs the result with docker.
//!
//! Usage: `cargo run -p zcd-core --example dockerize -- <app-dir>` (the directory holds
//! `zcd.toml`). Prints `stack=<stack>` and `port=<port>`, the notes, then `created <path>` for
//! each file written.

use std::error::Error;
use std::ffi::OsStr;
use std::process::ExitCode;

use zcd_core::changes::{RepoFiles, RepoPath};
use zcd_core::dockerize::{Dockerize, plan_dockerize};
use zcd_core::manifest::Manifest;
use zcd_core::store::DirRepo;

fn main() -> ExitCode {
    let Some(dir) = std::env::args_os().nth(1) else {
        eprintln!("usage: dockerize <app-dir>");
        return ExitCode::from(2);
    };
    match run(&dir) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("dockerize: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(dir: &OsStr) -> Result<(), Box<dyn Error>> {
    let repo = DirRepo::open(dir)?;
    let text = repo
        .read(&RepoPath::parse("zcd.toml")?)?
        .ok_or("the directory has no zcd.toml")?;
    let manifest = Manifest::from_toml_str(&String::from_utf8(text)?)?;
    let Dockerize::Generate(generated) = plan_dockerize(&repo, &manifest)? else {
        return Err("the directory has a Dockerfile already; nothing to generate".into());
    };
    println!("stack={}", generated.detection.stack);
    println!("port={}", generated.port);
    for note in &generated.notes {
        println!("note: {note}");
    }
    for file in &generated.files {
        // The plan lists missing files only; check again right before writing.
        if repo.read(&file.path)?.is_some() {
            return Err(format!("`{}` exists; zcd never overwrites it", file.path).into());
        }
        repo.write(&file.path, file.content.as_bytes())?;
        println!("created {}", file.path);
    }
    Ok(())
}
