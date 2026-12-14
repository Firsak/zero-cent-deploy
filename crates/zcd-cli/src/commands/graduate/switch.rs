//! The switch stage of `zcd graduate` in the CLI: its apply builds the Cloudflare adapter (and
//! reads `CLOUDFLARE_API_TOKEN`) only when the plan moves a domain; every other graduate plan
//! runs without it, and its plan never calls Cloudflare.

use std::sync::Arc;

use zcd_core::plan::PlanBody;
use zcd_core::reconcile::graduate::StageSteps;
use zcd_core::reconcile::graduate::switch::Step;
use zcd_ext::CloudflareDns;

use super::create::GraduateApis;

/// Whether `body` is a switch plan that writes the app's DNS records.
pub fn writes_dns(body: &PlanBody) -> bool {
    matches!(
        body,
        PlanBody::Graduate(spec) | PlanBody::Downgrade(spec)
            if matches!(&spec.steps, StageSteps::Switch(steps)
                if steps.iter().any(|step| matches!(step, Step::MoveDomain { .. })))
    )
}

/// Gives `apis` Cloudflare when the plan writes DNS: an error names the missing token before
/// anything runs.
pub fn attach_cloudflare(apis: &mut GraduateApis, body: &PlanBody) -> Result<(), String> {
    if writes_dns(body) {
        let dns = CloudflareDns::from_env().map_err(|err| {
            format!("the plan moves the app's domain, which writes its DNS records: {err}")
        })?;
        apis.set_dns(Arc::new(dns));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zcd_core::ports::ProjectId;
    use zcd_core::reconcile::graduate::{Direction, GraduateSpec, Stage};

    fn body(steps: StageSteps) -> PlanBody {
        PlanBody::Graduate(Box::new(GraduateSpec {
            app: "shop".into(),
            direction: Direction::Up,
            stage: Stage::Switch,
            from_project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
            to_project: ProjectId::parse("zcd-shop-9b8c7d").expect("project"),
            steps,
            cost_lines: Vec::new(),
            warnings: Vec::new(),
        }))
    }

    #[test]
    fn only_a_domain_move_needs_cloudflare() {
        assert!(writes_dns(&body(StageSteps::Switch(vec![
            Step::OpenNewService,
            Step::MoveDomain {
                domain: "shop.example.com".into(),
                site: "zcd-shop-9b8c7d".into(),
                old_site: Some("zcd-home-4f2a1c".into()),
                accept_downtime: false,
            },
        ]))));
        assert!(!writes_dns(&body(StageSteps::Switch(vec![
            Step::OpenNewService
        ]))));
        assert!(!writes_dns(&body(StageSteps::Create(Vec::new()))));
    }
}
