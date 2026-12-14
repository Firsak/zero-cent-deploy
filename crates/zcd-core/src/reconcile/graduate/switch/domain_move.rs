//! The move of the app's domain to its new site, in the switch stage.
//!
//! **Main path** (verified live within one project and between two projects: no error, no
//! answer from the old site after the first from the new one):
//! 1. `customDomains.create` on the new site while the old site still has the domain. Firebase
//!    takes it next to the old binding (`OWNERSHIP_MISMATCH` on the new site) and lists the
//!    records it wants in `requiredDnsUpdates`; the old site keeps serving;
//! 2. the DNS records written are exactly those Firebase asks for (a CNAME to the new site; a TXT
//!    `_acme-challenge` value only if it is listed: once it came about a minute after the CNAME,
//!    once never, because the certificate of the name was active already). The records are read
//!    again every 30 s and new ones are written as they appear. The records go through
//!    `zcd domain`'s path ([`plan_domain`], [`apply_domain`]), with its DNS backups; a CNAME to
//!    a site of the project the app leaves counts as the app's own record there;
//! 3. the wait watches only the new site: done once it is `HOST_ACTIVE` (about 4 to 6 minutes
//!    after the CNAME, seen live), and the new Hosting version published after that clears CDN
//!    pages cached before;
//! 4. the domain is deleted on the old site, and the old site's TXT records zcd wrote (found
//!    from the DNS backups) go.
//!
//! **Fallback**, only with `--accept-downtime=<app>`: when Google refuses the create on the new
//! site, or it shows no `OWNERSHIP_MISMATCH` and no records within 10 minutes, the domain is
//! deleted on the old site first, then bound on the new one. Until `HOST_ACTIVE` visitors get
//! "Site Not Found" (about 2.5 to 6 minutes), and until the certificate is issued TLS errors
//! (about 30 minutes, seen live). Without the flag the step stops and changes nothing on the old
//! site.

use std::collections::BTreeMap;
use std::io;
use std::sync::Mutex;
use std::time::Duration;

use super::Error;
use crate::plan::{PlanId, PlanStore};
use crate::ports::{CustomDomain, DnsApi, PortError, ProjectId, SiteId};
use crate::reconcile::domain::{
    DomainAction, DomainPlan, DomainPorts, DomainRequest, DomainStep, HOST_ACTIVE, apply_domain,
    plan_domain,
};
use crate::reconcile::graduate::GraduatePorts;

/// How often the custom domain and the records Firebase asks for are read again.
pub const POLL: Duration = Duration::from_secs(30);
/// Polls until the new site takes the domain next to the old one: 10 minutes.
pub const BIND_POLLS: u32 = 20;
/// Polls until the new site serves the domain: 20 minutes, beyond the 4 to 6 seen live.
pub const SERVE_POLLS: u32 = 40;
/// The ownership state of a domain bound on a second site while the first still serves it.
pub const OWNERSHIP_MISMATCH: &str = "OWNERSHIP_MISMATCH";

/// What moves where.
pub(in crate::reconcile::graduate) struct Move<'m> {
    pub app: &'m str,
    pub from: &'m ProjectId,
    pub to: &'m ProjectId,
    pub domain: &'m str,
    /// The paid project's site.
    pub site: &'m str,
    /// The old project's site that has the domain, if any.
    pub old_site: Option<&'m str>,
    pub accept_downtime: bool,
    /// The flag that continues an interrupted move (`--resume`, or `--abort` for the way back).
    pub again: &'m str,
    /// The command of the move: `graduate` or `downgrade`.
    pub command: &'m str,
}

/// A plan store in memory: the domain plans of the move are applied at once and never kept.
#[derive(Default)]
struct Scratch(Mutex<BTreeMap<String, Vec<u8>>>);

impl Scratch {
    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Vec<u8>>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl PlanStore for Scratch {
    fn save(&self, id: &PlanId, canonical_json: &[u8]) -> io::Result<()> {
        self.lock().insert(id.to_string(), canonical_json.to_vec());
        Ok(())
    }

    fn load(&self, id: &PlanId) -> io::Result<Option<Vec<u8>>> {
        Ok(self.lock().get(&id.to_string()).cloned())
    }

    fn remove(&self, id: &PlanId) -> io::Result<()> {
        self.lock().remove(&id.to_string());
        Ok(())
    }
}

/// Every record Firebase asks for (missing ones and those already in DNS).
fn desired(domain: &CustomDomain) -> usize {
    domain.required_records.len() + domain.present_records.len()
}

/// The new site took the domain next to the old one (or already serves it).
fn taken_alongside(domain: &CustomDomain) -> bool {
    desired(domain) > 0
        && (domain.ownership_state == OWNERSHIP_MISMATCH
            || domain.host_state == HOST_ACTIVE
            || domain.ownership_state == "OWNERSHIP_ACTIVE")
}

/// The new site serves the domain.
fn serving(domain: Option<&CustomDomain>) -> bool {
    domain.is_some_and(|domain| {
        domain.host_state == HOST_ACTIVE && domain.ownership_state != OWNERSHIP_MISMATCH
    })
}

async fn live_domain(
    ports: GraduatePorts<'_>,
    site: &SiteId,
    domain: &str,
) -> Result<Option<CustomDomain>, PortError> {
    Ok(ports
        .hosting
        .get_custom_domain(site, domain)
        .await?
        .filter(|found| !found.is_deleted()))
}

/// Runs the move; one line per thing done.
pub(in crate::reconcile::graduate) async fn run(
    ports: GraduatePorts<'_>,
    m: &Move<'_>,
) -> Result<Vec<String>, Error> {
    let dns = ports.dns.ok_or_else(|| {
        Error::Refused(format!(
            "moving {} writes its DNS records through Cloudflare: export CLOUDFLARE_API_TOKEN (a \
             custom token with Zone: Read and DNS: Edit on the domain's zone) in this terminal, \
             then run `zcd {} {} {}`",
            m.domain, m.command, m.app, m.again
        ))
    })?;
    let site = SiteId(m.site.to_owned());
    let mut lines = Vec::new();
    let alongside = bind_alongside(ports, m, &site, &mut lines).await?;
    if let Err(why) = alongside {
        let Some(old) = m.old_site else {
            return Err(Error::Refused(why));
        };
        if !m.accept_downtime {
            return Err(Error::Refused(format!(
                "{why}. {domain} still works on site {old}; nothing was changed there. The \
                 fallback moves it with downtime: the domain leaves {old} first, then visitors \
                 get \"Site Not Found\" for a few minutes and certificate errors for about 30 \
                 minutes while Google issues one for {site}. To accept that, run `zcd {command} \
                 {app} --resume --accept-downtime={app}`",
                domain = m.domain,
                site = m.site,
                app = m.app,
                command = m.command
            )));
        }
        fallback(ports, m, &site, old, &mut lines).await?;
    }
    serve(ports, m, dns, &site, &mut lines).await?;
    if let Some(old) = m.old_site {
        let old_site = SiteId(old.to_owned());
        let bound = ports
            .hosting
            .list_custom_domains(m.from, &old_site)
            .await?
            .iter()
            .any(|found| !found.is_deleted() && found.domain == m.domain);
        if bound {
            ports
                .hosting
                .delete_custom_domain(m.from, &old_site, m.domain)
                .await?;
            lines.push(format!(
                "deleted custom domain {} on site {old} of {}",
                m.domain, m.from
            ));
        }
        // The old site's TXT records zcd wrote go now that it no longer has the domain.
        write_records(ports, m, dns, &mut lines, true).await?;
    }
    Ok(lines)
}

/// Binds the domain on the new site and waits until Firebase takes it next to the old binding.
/// `Err(why)` when the main path cannot work (the fallback's reason).
async fn bind_alongside(
    ports: GraduatePorts<'_>,
    m: &Move<'_>,
    site: &SiteId,
    lines: &mut Vec<String>,
) -> Result<Result<(), String>, Error> {
    if live_domain(ports, site, m.domain).await?.is_none() {
        match ports.hosting.create_custom_domain(site, m.domain).await {
            Ok(_) => lines.push(format!(
                "created custom domain {} on site {}",
                m.domain, m.site
            )),
            Err(err) => {
                return Ok(Err(format!(
                    "Google refused to bind {} to site {}: {err}",
                    m.domain, m.site
                )));
            }
        }
    }
    if m.old_site.is_none() {
        // A domain new to the app: nothing serves it that it must stand next to.
        return Ok(Ok(()));
    }
    let mut state = String::from("unknown");
    for attempt in 1..=BIND_POLLS {
        if let Some(found) = live_domain(ports, site, m.domain).await? {
            if taken_alongside(&found) {
                return Ok(Ok(()));
            }
            state = format!(
                "{}, {}, {} record(s) asked for",
                found.ownership_state,
                found.host_state,
                desired(&found)
            );
        }
        if attempt < BIND_POLLS {
            ports
                .pause
                .pause(
                    POLL,
                    &format!(
                        "waiting for Firebase to take {} on site {} next to the old site ({state}, \
                         check {attempt}/{BIND_POLLS})",
                        m.domain, m.site
                    ),
                )
                .await;
        }
    }
    Ok(Err(format!(
        "Firebase did not take {} on site {} next to the old site within {} minutes ({state})",
        m.domain,
        m.site,
        u64::from(BIND_POLLS) * POLL.as_secs() / 60
    )))
}

/// `--accept-downtime`: the domain leaves the old site first, then is bound on the new one.
async fn fallback(
    ports: GraduatePorts<'_>,
    m: &Move<'_>,
    site: &SiteId,
    old: &str,
    lines: &mut Vec<String>,
) -> Result<(), Error> {
    ports
        .hosting
        .delete_custom_domain(m.from, &SiteId(old.to_owned()), m.domain)
        .await?;
    lines.push(format!(
        "deleted custom domain {} on site {old} of {} (the fallback, with downtime)",
        m.domain, m.from
    ));
    if live_domain(ports, site, m.domain).await?.is_none() {
        ports.hosting.create_custom_domain(site, m.domain).await?;
        lines.push(format!(
            "created custom domain {} on site {}",
            m.domain, m.site
        ));
    }
    for attempt in 1..=BIND_POLLS {
        if live_domain(ports, site, m.domain)
            .await?
            .is_some_and(|found| desired(&found) > 0)
        {
            return Ok(());
        }
        if attempt < BIND_POLLS {
            ports
                .pause
                .pause(
                    POLL,
                    &format!(
                        "waiting for Firebase to list the records of {} (check \
                         {attempt}/{BIND_POLLS})",
                        m.domain
                    ),
                )
                .await;
        }
    }
    Err(Error::Refused(format!(
        "Firebase listed no DNS records for {} on site {} within {} minutes; the domain is on \
         neither site now: run `zcd {} {} {}` to keep waiting",
        m.domain,
        m.site,
        u64::from(BIND_POLLS) * POLL.as_secs() / 60,
        m.command,
        m.app,
        m.again
    )))
}

/// Writes the records Firebase asks for, again every [`POLL`], until the new site serves the
/// domain.
async fn serve(
    ports: GraduatePorts<'_>,
    m: &Move<'_>,
    dns: &dyn DnsApi,
    site: &SiteId,
    lines: &mut Vec<String>,
) -> Result<(), Error> {
    let mut state = String::from("unknown");
    for attempt in 1..=SERVE_POLLS {
        let found = live_domain(ports, site, m.domain).await?;
        let active = serving(found.as_ref());
        // While the new site does not serve the domain, only new records are written (the
        // refresh after HOST_ACTIVE waits for it).
        let refreshed = write_records(ports, m, dns, lines, active).await?;
        if active && refreshed {
            lines.push(format!("site {} serves {}", m.site, m.domain));
            return Ok(());
        }
        if let Some(found) = &found {
            state = format!("{}, {}", found.host_state, found.ownership_state);
        }
        if attempt < SERVE_POLLS {
            ports
                .pause
                .pause(
                    POLL,
                    &format!(
                        "waiting for site {} to serve {} ({state}, check \
                         {attempt}/{SERVE_POLLS})",
                        m.site, m.domain
                    ),
                )
                .await;
        }
    }
    Err(Error::Refused(format!(
        "site {} did not serve {} within {} minutes ({state}); the records Firebase asked for \
         are written. Run `zcd {} {} {}` to keep waiting",
        m.site,
        m.domain,
        u64::from(SERVE_POLLS) * POLL.as_secs() / 60,
        m.command,
        m.app,
        m.again
    )))
}

/// One pass of `zcd domain <domain> --apply-dns` on the new site. Applies a plan that writes
/// DNS; one that only refreshes the CDN only when `refresh` (the new site serves the domain).
/// `true` when nothing is left to do but what is held back.
async fn write_records(
    ports: GraduatePorts<'_>,
    m: &Move<'_>,
    dns: &dyn DnsApi,
    lines: &mut Vec<String>,
    refresh: bool,
) -> Result<bool, Error> {
    let domain_ports = DomainPorts {
        projects: ports.projects,
        objects: ports.objects,
        run: ports.run,
        hosting: ports.hosting,
        dns: Some(dns),
        backups: ports.dns_backups,
        pause: ports.pause,
    };
    let request = DomainRequest {
        project: m.to.clone(),
        domain: m.domain.to_owned(),
        site: Some(SiteId(m.site.to_owned())),
        preview: false,
        action: DomainAction::ApplyDns,
    };
    let scratch = Scratch::default();
    let now = ports.clock.now();
    let planned = plan_domain(domain_ports, &request, &scratch, now)
        .await
        .map_err(|err| Error::Refused(err.to_string()))?;
    let (spec, stored) = match planned {
        DomainPlan::Nothing { held_back, .. } if !held_back.is_empty() => {
            return Err(Error::Refused(format!(
                "the DNS records of {} cannot be written: {}",
                m.domain,
                held_back.join("; ")
            )));
        }
        DomainPlan::Nothing { .. } => return Ok(true),
        DomainPlan::Planned { spec, stored, .. } => (spec, stored),
    };
    let writes = spec
        .steps
        .iter()
        .any(|step| matches!(step, DomainStep::Dns { .. }));
    if !writes && !refresh {
        return Ok(false);
    }
    let applied = apply_domain(domain_ports, &scratch, &stored.id, None, now)
        .await
        .map_err(|err| Error::Refused(err.to_string()))?;
    lines.extend(applied.done);
    Ok(applied.pending.is_empty() && spec.held_back.is_empty())
}
