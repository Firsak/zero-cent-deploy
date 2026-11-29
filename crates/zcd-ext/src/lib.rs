//! Adapters for non-Google services: Cloudflare DNS ([`cloudflare`], `zcd domain`), plain
//! HTTP probes of deployed URLs ([`http_probe`], deploy smoke and audit), the GitHub token check
//! for scheduled rebuilds ([`github`], `zcd ci --set-github-token`), the read-only Neon
//! listing ([`neon`], `zcd ls`) and the digest of a public image tag on Docker Hub
//! ([`docker_hub`], `zcd postgres init`).

pub mod cloudflare;
pub mod docker_hub;
pub mod github;
pub mod http_probe;
pub mod neon;

pub use cloudflare::{CloudflareDns, CloudflareToken};
pub use docker_hub::DockerHubRegistry;
pub use github::GitHubRest;
pub use http_probe::ReqwestProbe;
pub use neon::{NeonKey, NeonRest};
