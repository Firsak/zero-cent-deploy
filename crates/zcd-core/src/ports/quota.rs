//! The quota project per call, for commands that work in two projects at once (an app moving
//! between its zero-cost project and a paid project of its own).
//!
//! A command in one project switches one quota project for all calls (`QuotaScope` of `zcd
//! init`). A move sends calls to both projects, and the paid project may not have billing yet:
//! each call must name the quota project that fits the project it targets. The reconciler sets
//! [`QuotaRoutes`]; the adapter reads the project from each request (`projects/<id>/...` in the
//! path or the resource name) and sends the matching `x-goog-user-project`, or the default for a
//! call that names no project (billing accounts, budgets).

use std::collections::BTreeMap;

use super::ProjectId;

/// Which quota project each call sends.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuotaRoutes {
    /// Calls that target the key project send the value as quota project; `None` sends no
    /// header (the project has no billing yet, and the call is one Google takes without one).
    pub per_project: BTreeMap<ProjectId, Option<ProjectId>>,
    /// Calls that target no listed project.
    pub default: Option<ProjectId>,
}

impl QuotaRoutes {
    /// The quota project of a call that targets `project` (`None`: no listed project).
    pub fn for_target(&self, project: Option<&ProjectId>) -> Option<&ProjectId> {
        match project.and_then(|project| self.per_project.get(project)) {
            Some(quota) => quota.as_ref(),
            None => self.default.as_ref(),
        }
    }
}

/// Sets the quota routes of the adapters (the CLI implements it on its Google client).
pub trait QuotaRouting: Send + Sync {
    /// From now on, calls send the quota project `routes` gives them.
    fn route(&self, routes: &QuotaRoutes);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calls_follow_their_target_and_others_the_default() {
        let old = ProjectId::parse("zcd-home-4f2a1c").expect("project");
        let new = ProjectId::parse("zcd-shop-9b8c7d").expect("project");
        let other = ProjectId::parse("zcd-blog-1a2b3c").expect("project");
        let routes = QuotaRoutes {
            per_project: BTreeMap::from([(old.clone(), Some(old.clone())), (new.clone(), None)]),
            default: Some(old.clone()),
        };
        assert_eq!(routes.for_target(Some(&old)), Some(&old));
        assert_eq!(
            routes.for_target(Some(&new)),
            None,
            "no billing yet: no header"
        );
        assert_eq!(routes.for_target(Some(&other)), Some(&old));
        assert_eq!(routes.for_target(None), Some(&old));
    }
}
