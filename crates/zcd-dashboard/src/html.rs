//! Server-side HTML: escaping, the page frame and small building blocks. No script anywhere;
//! styles are one inline `<style>` block (the page's CSP allows nothing else).

use std::fmt::Write as _;
use std::time::{Duration, SystemTime};

use jiff::tz::TimeZone;
use zcd_core::inventory::Warning;

use crate::cache::{Freshness, HARD_CAP};

/// Escapes text for HTML element content and double-quoted attribute values. Every value that
/// comes from Google or Neon goes through it.
pub fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// The four screens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Overview,
    Services,
    Data,
    Warnings,
}

impl Screen {
    /// Every screen, in navigation order.
    pub const ALL: [Self; 4] = [Self::Overview, Self::Services, Self::Data, Self::Warnings];

    /// The route.
    pub fn path(self) -> &'static str {
        match self {
            Self::Overview => "/",
            Self::Services => "/services",
            Self::Data => "/data",
            Self::Warnings => "/warnings",
        }
    }

    /// The title in the navigation.
    pub fn title(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Services => "Services",
            Self::Data => "Data",
            Self::Warnings => "Warnings",
        }
    }
}

const STYLE: &str = r#"
:root {
  color-scheme: light;
  --surface: #fcfcfb; --surface-2: #f3f2ef; --grid: #dddcd7;
  --text: #0b0b0b; --text-2: #52514e; --muted: #75746f;
  --series-1: #2a78d6; --link: #1c5fae;
  --error: #b42318; --warning: #8a5a00; --ok: #11733f;
}
@media (prefers-color-scheme: dark) {
  :root {
    color-scheme: dark;
    --surface: #1a1a19; --surface-2: #252523; --grid: #3a3a37;
    --text: #f0efec; --text-2: #c3c2b7; --muted: #9b9a92;
    --series-1: #3987e5; --link: #8ab8f0;
    --error: #f0857d; --warning: #e7b75c; --ok: #6fcf97;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--surface); color: var(--text);
  font: 14px/1.45 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
header, main { max-width: 1200px; margin: 0 auto; padding: 0 16px; }
header { padding-top: 16px; border-bottom: 1px solid var(--grid); }
h1 { font-size: 18px; margin: 0 0 8px; }
h2 { font-size: 16px; margin: 28px 0 8px; }
h3 { font-size: 14px; margin: 16px 0 6px; }
nav { display: flex; flex-wrap: wrap; gap: 4px; margin-bottom: 8px; }
nav a { padding: 4px 12px; border-radius: 6px; color: var(--text); text-decoration: none; }
nav a[aria-current="page"] { background: var(--surface-2); font-weight: 600; }
a { color: var(--link); }
.meta, .note { color: var(--text-2); margin: 4px 0 12px; }
.nodata { color: var(--muted); font-style: italic; }
.scroll { overflow-x: auto; }
table { border-collapse: collapse; margin: 4px 0 8px; min-width: 50%; }
th, td { text-align: left; padding: 4px 12px 4px 0; border-bottom: 1px solid var(--grid);
  vertical-align: top; }
th { color: var(--text-2); font-weight: 600; white-space: nowrap; }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
code { font: 12px ui-monospace, SFMono-Regular, Menlo, monospace; }
.sev-error { color: var(--error); font-weight: 600; }
.sev-warning { color: var(--warning); font-weight: 600; }
.ok { color: var(--ok); }
meter { width: 120px; }
.chart { width: 100%; max-width: 640px; height: auto; display: block; }
.chart .grid { stroke: var(--grid); stroke-width: 1; }
.chart .line { stroke: var(--series-1); stroke-width: 2; fill: none;
  stroke-linejoin: round; stroke-linecap: round; }
.chart .dot { fill: var(--series-1); stroke: var(--surface); stroke-width: 2; }
.chart .mark { stroke: var(--error); stroke-width: 2; stroke-dasharray: 4 3; }
.chart text { fill: var(--text-2); font-size: 11px; }
.chart .value { fill: var(--text); font-weight: 600; }
.loading { color: var(--muted); }
.asof { color: var(--text-2); font-size: 12px; margin: 0 0 6px; }
.asof.failed { color: var(--warning); }
"#;

/// `at` in `zone` (the machine's time zone), formatted with the strftime `pattern`.
fn local(at: SystemTime, zone: &TimeZone, pattern: &str) -> String {
    jiff::Timestamp::try_from(at).map_or_else(
        |_| "an unknown time".to_owned(),
        |at| {
            at.to_zoned_datetime(zone.clone())
                .strftime(pattern)
                .to_string()
        },
    )
}

/// "14:02:31" in `zone`.
pub fn clock(at: SystemTime, zone: &TimeZone) -> String {
    local(at, zone, "%H:%M:%S")
}

/// "45 s ago", "12 min ago", "3 h ago".
fn ago(age: Duration) -> String {
    match age.as_secs() {
        secs @ 0..120 => format!("{secs} s ago"),
        secs @ 120..7200 => format!("{} min ago", secs / 60),
        secs => format!("{} h ago", secs / 3600),
    }
}

/// The age line at the top of a panel ("as of 14:02:31, 45 s ago", refreshing, stale) and a
/// note per refresh that failed since. Nothing when nothing was read in time (the panel then
/// says why).
pub fn freshness(freshness: Option<&Freshness>, zone: &TimeZone) -> String {
    let Some(freshness) = freshness else {
        return String::new();
    };
    let mut line = format!(
        "as of {}, {}",
        clock(freshness.read_at, zone),
        ago(freshness.age)
    );
    if freshness.stale {
        let _ = write!(
            line,
            " · stale: older than {} min and the refresh brought nothing better in time",
            HARD_CAP.as_secs() / 60
        );
    }
    if freshness.refreshing {
        line.push_str(" · refreshing…");
    }
    let mut out = format!("<p class=\"asof\">{}</p>\n", esc(&line));
    for (at, reason) in &freshness.failures {
        let _ = writeln!(
            out,
            "<p class=\"asof failed\">last refresh failed at {}: {}</p>",
            clock(*at, zone),
            esc(reason)
        );
    }
    out
}

/// The only script of the dashboard, inline in every shell; the CSP allows it by its sha256
/// and nothing else. It fetches every panel of the page at once and puts each fragment (HTML
/// the server built and escaped) into its slot as it arrives; its own messages go in as text.
pub const SCRIPT: &str = r#"(function () {
  var slots = document.querySelectorAll("[data-panel]");
  Array.prototype.forEach.call(slots, function (slot) {
    fetch(slot.getAttribute("data-panel"), { cache: "no-store", credentials: "same-origin" })
      .then(function (response) {
        if (!response.ok) { throw new Error("the dashboard answered " + response.status); }
        return response.text();
      })
      .then(function (html) { slot.innerHTML = html; })
      .catch(function (error) {
        var line = document.createElement("p");
        line.className = "nodata";
        line.textContent = error instanceof TypeError
          ? "no data: the dashboard did not answer (is zcd dashboard still running?)"
          : "no data: " + error.message;
        slot.replaceChildren(line);
      })
      .finally(function () { slot.setAttribute("aria-busy", "false"); });
  });
})();
"#;

/// A whole page: frame, navigation with `screen` marked, `body` (already HTML) and, for a
/// shell, [`SCRIPT`].
pub fn page(screen: Screen, now: SystemTime, zone: &TimeZone, body: &str, script: bool) -> String {
    let mut nav = String::new();
    for item in Screen::ALL {
        let current = if item == screen {
            r#" aria-current="page""#
        } else {
            ""
        };
        let _ = write!(
            nav,
            r#"<a href="{}"{current}>{}</a>"#,
            item.path(),
            item.title()
        );
    }
    let script = if script {
        format!("<script>{SCRIPT}</script>\n")
    } else {
        String::new()
    };
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>zcd dashboard: {title}</title>\n<style>{STYLE}</style>\n\
         <noscript><style>.loading {{ display: none; }}</style></noscript>\n</head>\n<body>\n\
         <header>\n<h1>zcd dashboard</h1>\n<nav>{nav}</nav>\n\
         <p class=\"meta\">Read-only. Opened at {at} (this machine's time). Each panel shows \
         the last data read from Google Cloud and its age; data older than 30 s is read again in \
         the background and shows on the next load. After the reads at start, nothing is read while \
         no page loads.</p>\n\
         </header>\n<main>\n{body}</main>\n{script}</body>\n</html>\n",
        title = screen.title(),
        at = local(now, zone, "%Y-%m-%d %H:%M:%S %Z"),
    )
}

/// "no data: <reason>" for a panel or a cell.
pub fn no_data(reason: &str) -> String {
    format!(r#"<span class="nodata">no data: {}</span>"#, esc(reason))
}

/// A paragraph with [`no_data`].
pub fn no_data_block(reason: &str) -> String {
    format!("<p>{}</p>\n", no_data(reason))
}

/// A table; `header` cells are plain text, `rows` cells are HTML already. A header starting
/// with `#` is a right-aligned number column (the `#` is not shown).
pub fn table(header: &[&str], rows: &[Vec<String>]) -> String {
    let numeric: Vec<bool> = header.iter().map(|title| title.starts_with('#')).collect();
    let mut out = String::from("<div class=\"scroll\"><table>\n<thead><tr>");
    for title in header {
        match title.strip_prefix('#') {
            Some(title) => {
                let _ = write!(out, r#"<th class="num">{}</th>"#, esc(title));
            }
            None => {
                let _ = write!(out, "<th>{}</th>", esc(title));
            }
        }
    }
    out.push_str("</tr></thead>\n<tbody>\n");
    for row in rows {
        out.push_str("<tr>");
        for (index, cell) in row.iter().enumerate() {
            if numeric.get(index).copied().unwrap_or(false) {
                let _ = write!(out, r#"<td class="num">{cell}</td>"#);
            } else {
                let _ = write!(out, "<td>{cell}</td>");
            }
        }
        out.push_str("</tr>\n");
    }
    out.push_str("</tbody>\n</table></div>\n");
    out
}

/// `value` escaped, or "-" when absent.
pub fn or_dash(value: Option<&str>) -> String {
    value.map_or_else(|| "-".to_owned(), esc)
}

/// `1234567` as `1,234,567`.
pub fn grouped(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// `part` as a share of `whole` with one decimal, e.g. `3.2 %`; `< 0.1 %` for a little.
pub fn percent(part: u64, whole: u64) -> String {
    if whole == 0 {
        return "-".to_owned();
    }
    let share = part as f64 * 100.0 / whole as f64;
    if part > 0 && share < 0.1 {
        "< 0.1 %".to_owned()
    } else {
        format!("{share:.1} %")
    }
}

/// A meter of `part` against `whole` (shown next to [`percent`]).
pub fn meter(part: u64, whole: u64) -> String {
    let share = if whole == 0 {
        0.0
    } else {
        (part as f64 * 100.0 / whole as f64).min(100.0)
    };
    format!(
        r#"<meter min="0" max="100" low="50" high="80" optimum="0" value="{share:.1}"></meter>"#
    )
}

/// Bytes in MiB with one decimal.
pub fn mib(bytes: u64) -> String {
    format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
}

/// The failed reads behind a screen ("no data" cells and panels name them too).
pub fn failed_reads(warnings: &[Warning]) -> String {
    if warnings.is_empty() {
        return String::new();
    }
    let rows: Vec<Vec<String>> = warnings
        .iter()
        .map(|warning| {
            vec![
                or_dash(warning.project.as_deref()),
                esc(&warning.source),
                no_data(&warning.message),
            ]
        })
        .collect();
    format!(
        "<h3>Reads that failed</h3>\n<p class=\"note\">The rows and cells they would have \
         filled are missing or say \"no data\"; a load 30 s after this read tries again.</p>\n{}",
        table(&["Project", "What", "Why"], &rows)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping_covers_markup_and_both_quotes() {
        assert_eq!(
            esc(r#"<script>alert("x") & 'y'</script>"#),
            "&lt;script&gt;alert(&quot;x&quot;) &amp; &#39;y&#39;&lt;/script&gt;"
        );
        assert_eq!(esc("plain-name_1"), "plain-name_1");
    }

    #[test]
    fn numbers_read_well() {
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(999), "999");
        assert_eq!(grouped(1_000), "1,000");
        assert_eq!(grouped(2_000_000), "2,000,000");
        assert_eq!(percent(0, 2_000_000), "0.0 %");
        assert_eq!(percent(1, 2_000_000), "< 0.1 %");
        assert_eq!(percent(500_000, 2_000_000), "25.0 %");
        assert_eq!(mib(377_487_360), "360.0 MiB");
    }
}
