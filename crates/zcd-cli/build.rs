//! Exports the exact target triple of this build as `ZCD_TARGET`: `zcd --version` prints it,
//! and `zcd init` uploads only the `x86_64-unknown-linux-musl` build to the dist bucket.

fn main() {
    let target = std::env::var("TARGET").expect("cargo sets TARGET for build scripts");
    println!("cargo:rustc-env=ZCD_TARGET={target}");
    println!("cargo:rerun-if-changed=build.rs");
}
