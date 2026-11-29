//! The spend chart: one project's spend this billing month as an inline SVG step line from the
//! month's start to now, on a y axis that starts at 0 (the target). The spend a budget message
//! reports holds until the next message, hence the steps. No script: each record's dot carries a
//! native tooltip (`<title>`), and the records table under the chart is the text view.

use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use zcd_core::ks_state::Timestamp;
use zcd_core::reconcile::revive::history::{self, SpendPoint, TripwireMark};

use crate::html::esc;

const WIDTH: f64 = 640.0;
const HEIGHT: f64 = 180.0;
const LEFT: f64 = 56.0;
const RIGHT: f64 = 88.0;
const TOP: f64 = 14.0;
const BOTTOM: f64 = 28.0;

/// Seconds since the epoch.
fn seconds(at: &Timestamp) -> f64 {
    let (secs, nanos) = history::instant(at);
    secs as f64 + f64::from(nanos) / 1e9
}

/// The smallest of 1, 2 or 5 times a power of ten that is at least `value` (and above 0).
fn nice_ceiling(value: f64) -> f64 {
    let value = value.max(0.01);
    let mut step = 10f64.powf(value.log10().floor());
    for factor in [1.0, 2.0, 5.0, 10.0] {
        if step * factor >= value - 1e-12 {
            step *= factor;
            return step;
        }
    }
    step * 10.0
}

/// An amount for an axis label: no trailing zeros.
fn label(value: f64) -> String {
    let text = format!("{value:.4}");
    text.trim_end_matches('0').trim_end_matches('.').to_owned()
}

/// The chart of `points` (oldest first) over the billing month that starts at `month_start`,
/// with a dashed vertical mark at each trip of the traffic tripwire in `marks`.
pub fn spend_chart(
    project: &str,
    points: &[SpendPoint],
    marks: &[TripwireMark],
    month_start: &Timestamp,
    now: SystemTime,
    currency: &str,
) -> String {
    let start = seconds(month_start);
    let end = now
        .duration_since(UNIX_EPOCH)
        .map_or(start, |elapsed| elapsed.as_secs_f64())
        .max(start + 1.0);
    let costs: Vec<f64> = points
        .iter()
        .map(|point| point.cost.to_string().parse::<f64>().unwrap_or(0.0))
        .collect();
    let top = nice_ceiling(costs.iter().copied().fold(0.0, f64::max));
    let plot_w = WIDTH - LEFT - RIGHT;
    let plot_h = HEIGHT - TOP - BOTTOM;
    let x = |t: f64| LEFT + (t.clamp(start, end) - start) / (end - start) * plot_w;
    let y = |v: f64| TOP + plot_h - (v.clamp(0.0, top) / top) * plot_h;

    // Step line: 0 from the month start until the first record, then each record's spend.
    // A space after each command letter keeps the path free of letter-digit tokens.
    let mut path = format!("M {:.1},{:.1}", x(start), y(0.0));
    let mut current = 0.0;
    for (point, cost) in points.iter().zip(&costs) {
        let at = x(seconds(&point.at));
        let _ = write!(path, " H {at:.1} V {:.1}", y(*cost));
        current = *cost;
    }
    let _ = write!(path, " H {:.1}", x(end));

    let last = points
        .last()
        .map_or_else(|| "0".to_owned(), |point| point.cost.to_string());
    let end_date = Timestamp::from_system_time(now);
    let summary = format!(
        "Spend of {project} from {} to {}: {} record(s), now {last} {currency}",
        &month_start.as_str()[..10],
        &end_date.as_str()[..10],
        points.len(),
    );
    let mut svg = format!(
        r#"<svg class="chart" viewBox="0 0 {WIDTH} {HEIGHT}" role="img" aria-label="{label}" xmlns="http://www.w3.org/2000/svg">"#,
        label = esc(&summary),
    );
    let _ = write!(svg, "<title>{}</title>", esc(&summary));
    // Recessive grid: the top value and the 0 baseline (the target).
    for value in [top, 0.0] {
        let _ = write!(
            svg,
            r#"<line class="grid" x1="{LEFT}" y1="{y:.1}" x2="{x2:.1}" y2="{y:.1}"/><text x="{tx:.1}" y="{ty:.1}" text-anchor="end">{text}</text>"#,
            y = y(value),
            x2 = LEFT + plot_w,
            tx = LEFT - 6.0,
            ty = y(value) + 4.0,
            text = esc(&format!("{} {currency}", label(value))),
        );
    }
    let _ = write!(
        svg,
        r#"<text x="{LEFT}" y="{ty:.1}">{start}</text><text x="{ex:.1}" y="{ty:.1}" text-anchor="end">{end}</text>"#,
        ty = HEIGHT - 8.0,
        start = esc(&month_start.as_str()[..10]),
        ex = LEFT + plot_w,
        end = esc(&format!("now ({})", &end_date.as_str()[..10])),
    );
    // Tripwire trips: they come before the budget sees the spend, so they mark a time, not a
    // value.
    for mark in marks {
        let source = match mark.trigger.as_str() {
            "alert" => "alert policy incident",
            _ => "Cloud Monitoring metrics",
        };
        let detail = if mark.detail.is_empty() {
            String::new()
        } else {
            format!(": {}", mark.detail)
        };
        let _ = write!(
            svg,
            r#"<line class="mark" x1="{mx:.1}" y1="{TOP}" x2="{mx:.1}" y2="{y0:.1}"><title>{title}</title></line>"#,
            mx = x(seconds(&mark.at)),
            y0 = TOP + plot_h,
            title = esc(&format!(
                "{}: traffic tripwire ({source}){detail}",
                mark.at.as_str()
            )),
        );
    }
    let _ = write!(svg, r#"<path class="line" d="{path}"/>"#);
    for (point, cost) in points.iter().zip(&costs) {
        let _ = write!(
            svg,
            r#"<circle class="dot" cx="{cx:.1}" cy="{cy:.1}" r="4"><title>{title}</title></circle>"#,
            cx = x(seconds(&point.at)),
            cy = y(*cost),
            title = esc(&format!("{}: {} {currency}", point.at.as_str(), point.cost)),
        );
    }
    // The current value at the line's end.
    let _ = write!(
        svg,
        r#"<text class="value" x="{tx:.1}" y="{ty:.1}">{text}</text>"#,
        tx = x(end) + 6.0,
        ty = y(current) + 4.0,
        text = esc(&format!("{last} {currency}")),
    );
    svg.push_str("</svg>\n");
    svg
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn point(at: &str, cost: &str) -> SpendPoint {
        SpendPoint {
            at: Timestamp::parse(at).expect("ts"),
            cost: cost.parse().expect("amount"),
            currency: Some("EUR".to_owned()),
        }
    }

    #[test]
    fn axis_tops_are_round() {
        for (value, top) in [
            (0.0, 0.01),
            (0.05, 0.05),
            (0.06, 0.1),
            (0.3, 0.5),
            (1.0, 1.0),
            (12.0, 20.0),
        ] {
            assert!((nice_ceiling(value) - top).abs() < 1e-9, "{value}");
        }
        assert_eq!(label(0.05), "0.05");
        assert_eq!(label(20.0), "20");
    }

    #[test]
    fn the_line_steps_from_zero_through_every_record_to_now() {
        let start = Timestamp::parse("2026-11-01T07:00:00Z").expect("ts");
        let now = UNIX_EPOCH + Duration::from_secs(1_794_484_800);
        let svg = spend_chart(
            "zcd-home-4f2a1c",
            &[
                point("2026-11-01T08:10:00Z", "0"),
                point("2026-11-09T21:40:00Z", "0.05"),
            ],
            &[],
            &start,
            now,
            "EUR",
        );
        assert!(svg.starts_with("<svg class=\"chart\""), "{svg}");
        assert_eq!(svg.matches("<circle").count(), 2);
        assert!(svg.contains("2026-11-09T21:40:00Z: 0.05 EUR"));
        assert!(svg.contains(">0.05 EUR</text>"), "end label: {svg}");
        assert!(svg.contains(">0 EUR</text>"), "baseline label: {svg}");
        // Starts at the left edge on the baseline, ends at the right edge.
        assert!(svg.contains(r#"d="M 56.0,152.0 "#), "{svg}");
        assert!(svg.contains(" H 552.0\"/>"), "{svg}");
        assert!(!svg.contains("<script"));
    }

    #[test]
    fn tripwire_trips_are_dashed_marks_with_their_source() {
        let start = Timestamp::parse("2026-11-01T07:00:00Z").expect("ts");
        let now = UNIX_EPOCH + Duration::from_secs(1_794_484_800);
        let svg = spend_chart(
            "zcd-home-4f2a1c",
            &[point("2026-11-01T08:10:00Z", "0")],
            &[TripwireMark {
                at: Timestamp::parse("2026-11-09T21:40:00Z").expect("ts"),
                trigger: "metrics".into(),
                detail: "hosting <3.1 GiB>".into(),
            }],
            &start,
            now,
            "EUR",
        );
        assert_eq!(svg.matches("<line class=\"mark\"").count(), 1, "{svg}");
        assert!(
            svg.contains(
                "2026-11-09T21:40:00Z: traffic tripwire (Cloud Monitoring metrics): hosting \
                 &lt;3.1 GiB&gt;"
            ),
            "{svg}"
        );
    }

    #[test]
    fn untrusted_text_is_escaped() {
        let start = Timestamp::parse("2026-11-01T07:00:00Z").expect("ts");
        let now = UNIX_EPOCH + Duration::from_secs(1_794_484_800);
        let svg = spend_chart("<p>", &[], &[], &start, now, "<b>");
        assert!(!svg.contains("<b>") && !svg.contains("<p>"), "{svg}");
        assert!(svg.contains("&lt;b&gt;"));
    }
}
