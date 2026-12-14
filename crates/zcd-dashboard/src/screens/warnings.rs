//! Warnings panels: the findings of `zcd audit` for every zcd project (rule, severity, message
//! and fix), and the rules that could not run.

use zcd_core::audit::{Outcome, Severity, SkipReason};

use crate::html::{esc, failed_reads, no_data, no_data_block, table};
use crate::load::{Audits, Loaded, search_failure};

fn severity(severity: Severity) -> &'static str {
    match severity {
        Severity::Error => r#"<span class="sev-error">error</span>"#,
        Severity::Warning => r#"<span class="sev-warning">warning</span>"#,
        Severity::Info => "info",
    }
}

/// The audits, or the "no data" block when there is nothing to show.
fn audits_of(audits: &Loaded<Audits>) -> Result<&Audits, String> {
    let audits = audits.as_ref().map_err(|reason| no_data_block(reason))?;
    if audits.reports.is_empty() {
        return Err(match search_failure(&audits.search) {
            Some(reason) => no_data_block(&reason),
            None => "<p>No zcd project found.</p>\n".to_owned(),
        });
    }
    Ok(audits)
}

/// A summary per project and every finding with its fix.
pub fn findings(audits: &Loaded<Audits>) -> String {
    let mut out = String::from(
        "<p class=\"note\">`zcd audit` of every zcd project, without a repository: the checks \
         of a repository's files (route prefix, pinned workflow) run only in `zcd audit` inside \
         it.</p>\n",
    );
    let audits = match audits_of(audits) {
        Ok(audits) => audits,
        Err(html) => return out + &html,
    };
    let mut findings = Vec::new();
    let mut summary = Vec::new();
    for (project, report) in &audits.reports {
        let report = match report {
            Ok(report) => report,
            Err(reason) => {
                summary.push(vec![esc(project.as_str()), no_data(reason)]);
                continue;
            }
        };
        let (mut errors, mut warns, mut infos, mut unknown, mut skipped) = (0, 0, 0, 0, 0);
        for result in &report.results {
            match &result.outcome {
                Outcome::Pass => {}
                Outcome::Findings { findings: list } => {
                    for finding in list {
                        match finding.severity {
                            Severity::Error => errors += 1,
                            Severity::Warning => warns += 1,
                            Severity::Info => infos += 1,
                        }
                        findings.push(vec![
                            esc(project.as_str()),
                            severity(finding.severity).to_owned(),
                            format!("<code>{}</code>", esc(result.rule.as_str())),
                            esc(&finding.resource),
                            esc(&finding.message),
                            esc(&finding.fix),
                        ]);
                    }
                }
                Outcome::Unknown { .. } => unknown += 1,
                Outcome::Skipped { .. } => skipped += 1,
            }
        }
        summary.push(vec![
            esc(project.as_str()),
            format!(
                "{} rules: {errors} error, {warns} warning, {}{unknown} unknown, {skipped} \
                 skipped",
                report.results.len(),
                if infos > 0 {
                    format!("{infos} info, ")
                } else {
                    String::new()
                }
            ),
        ]);
    }
    out.push_str(&table(&["Project", "Result"], &summary));
    if findings.is_empty() {
        out.push_str("<p class=\"ok\">No findings.</p>\n");
    } else {
        out.push_str(&table(
            &["Project", "Severity", "Rule", "Resource", "Message", "Fix"],
            &findings,
        ));
    }
    out
}

/// Rules that could not run: unknown (a read failed) or skipped.
pub fn not_run(audits: &Loaded<Audits>) -> String {
    let mut out = String::from(
        "<p class=\"note\">Unknown: a read failed, nothing is known (reload to read again). \
         Skipped: a permission is missing, or the rule does not apply.</p>\n",
    );
    let audits = match audits_of(audits) {
        Ok(audits) => audits,
        Err(html) => return out + &html,
    };
    let mut rows = Vec::new();
    for (project, report) in &audits.reports {
        let report = match report {
            Ok(report) => report,
            Err(reason) => {
                rows.push(vec![
                    esc(project.as_str()),
                    "-".to_owned(),
                    "not audited".to_owned(),
                    no_data(reason),
                ]);
                continue;
            }
        };
        for result in &report.results {
            let rule = format!("<code>{}</code>", esc(result.rule.as_str()));
            match &result.outcome {
                Outcome::Unknown { message } => rows.push(vec![
                    esc(project.as_str()),
                    rule,
                    "unknown".to_owned(),
                    no_data(message),
                ]),
                Outcome::Skipped { reason, message } => rows.push(vec![
                    esc(project.as_str()),
                    rule,
                    match reason {
                        SkipReason::Perm => "skipped (permission)",
                        SkipReason::NotApplicable => "skipped (n/a)",
                    }
                    .to_owned(),
                    esc(message),
                ]),
                Outcome::Pass | Outcome::Findings { .. } => {}
            }
        }
    }
    if rows.is_empty() {
        out.push_str("<p class=\"ok\">Every rule ran.</p>\n");
    } else {
        out.push_str(&table(&["Project", "Rule", "Status", "Why"], &rows));
    }
    out.push_str(&failed_reads(&audits.search));
    out
}
