//! Masking of personal and account data in everything zcd shows: terminal output, error
//! messages, plan summaries, the dashboard. That text travels: into a Claude Code chat, into
//! GitHub Actions logs (public for public repositories), into pasted bug reports.
//!
//! * A person's e-mail keeps the first two characters of its local part and the domain:
//!   `il…@gmail.com` (a local part of one or two characters becomes `…@gmail.com`). Service
//!   accounts (`*.gserviceaccount.com`, Google service agents included) name a project's own
//!   accounts, not a person, and stay as they are.
//! * A Cloud Billing account ID keeps its last four characters: `…-3C4D`.
//!
//! Full values stay where zcd needs them and where they do not leave the user's machine or
//! project: request bodies, plan files, the kill-switch state object, labels.
//!
//! [`text`] scrubs free text (Google error messages quoted into zcd errors, whole command
//! output); it is idempotent, so masking twice is harmless.

/// The mark that replaces the hidden part.
const MARK: char = '…';

/// Prefix of a billing account resource name.
const BILLING_PREFIX: &str = "billingAccounts/";

/// `email` masked unless it names a service account; text without `@` is returned as is.
#[must_use]
pub fn email(email: &str) -> String {
    let Some((local, domain)) = email.rsplit_once('@') else {
        return email.to_owned();
    };
    if is_service_account_domain(domain) {
        return email.to_owned();
    }
    format!("{}{MARK}@{domain}", kept_start(local))
}

/// What a masked local part keeps: its first two characters, none when it is that short or
/// when it chains several `@` (`a@b.com@c.org`).
fn kept_start(local: &str) -> String {
    if local.chars().count() > 2 && !local.contains('@') {
        local.chars().take(2).collect()
    } else {
        String::new()
    }
}

/// A billing account ID (`000000-000000-000000` or `billingAccounts/000000-…`) as `…-XXXX`.
#[must_use]
pub fn billing_account(id: &str) -> String {
    let id = id.strip_prefix(BILLING_PREFIX).unwrap_or(id).trim();
    let chars: Vec<char> = id.chars().collect();
    if chars.len() <= 4 {
        return MARK.to_string();
    }
    let last: String = chars[chars.len() - 4..].iter().collect();
    format!("{MARK}-{last}")
}

/// Whether `id` is a full billing account ID, `XXXXXX-XXXXXX-XXXXXX` with hexadecimal `X` in
/// any letter case (also with the `billingAccounts/` prefix).
#[must_use]
pub fn is_billing_account_id(id: &str) -> bool {
    let id = id.strip_prefix(BILLING_PREFIX).unwrap_or(id);
    is_billing_shape(&id.chars().collect::<Vec<_>>())
}

/// Billing account IDs masked, comma-separated (an error that lists several).
#[must_use]
pub fn billing_accounts(ids: &[String]) -> String {
    ids.iter()
        .map(|id| billing_account(id))
        .collect::<Vec<_>>()
        .join(", ")
}

/// `input` with every person's e-mail and every billing account ID masked.
///
/// An e-mail is `local@domain` (also URL-encoded, `local%40domain`). The local part is made of
/// letters (any script), digits and the characters an address may hold
/// (`` .!#$%&'*+/=?^_`{|}~- ``); the domain has at least one dot and an alphabetic (or `xn--`)
/// top-level label. `git@host` (the SSH user of a git remote) is not a person. A billing
/// account ID is exactly three groups of six upper-case hexadecimal digits joined by `-`, with
/// no upper-case hexadecimal digit right before or after it (`billing_<ID>` and
/// `billingAccounts%2F<ID>` count). Google prints these IDs in upper case and project IDs are
/// lower case, so a project ID such as `aabbcc-001122-ddeeff` is left alone; a site that
/// echoes an ID the user typed masks it with [`billing_account`].
#[must_use]
pub fn text(input: &str) -> String {
    mask_billing_ids(&mask_emails(input), false)
}

/// [`text`] for text that echoes what the user typed (a usage error): a billing account ID is
/// masked in any letter case there, since a user may type one in lower case.
#[must_use]
pub fn typed_text(input: &str) -> String {
    mask_billing_ids(&mask_emails(input), true)
}

/// A JSON document with every string (values and keys) masked one by one: each is decoded,
/// masked and encoded again, so an escape (`\n`) can neither hide a value nor be broken
/// (`\…`). Everything else, the order of the fields included, stays as it is. Text that is not
/// valid JSON is masked as plain text.
#[must_use]
pub fn json_text(document: &str) -> String {
    let mut out = String::with_capacity(document.len());
    let mut rest = document;
    while let Some(open) = rest.find('"') {
        out.push_str(&rest[..open]);
        let literal = &rest[open..];
        // The closing quote: the first `"` not escaped by a backslash.
        let mut escaped = false;
        let close = literal.char_indices().skip(1).find(|&(_, c)| {
            let end = c == '"' && !escaped;
            escaped = c == '\\' && !escaped;
            end
        });
        let Some((close, _)) = close else {
            return text(document);
        };
        let literal = &literal[..=close];
        let Ok(value) = serde_json::from_str::<String>(literal) else {
            return text(document);
        };
        let masked = text(&value);
        if masked == value {
            out.push_str(literal);
        } else {
            out.push_str(&serde_json::to_string(&masked).unwrap_or_else(|_| text(literal)));
        }
        rest = &rest[open + close + 1..];
    }
    out.push_str(rest);
    out
}

/// Whether an IAM member (`user:…`, `group:…`, `deleted:user:…`) names a person's address.
#[must_use]
pub fn is_personal_member(member: &str) -> bool {
    text(member) != member
}

/// An IAM member for a command the user copies: a person's member is printed masked, so the
/// command names it `<kind>:EMAIL` (see [`member_note`]); other members stay as they are.
#[must_use]
pub fn member_for_command(member: &str) -> String {
    if !is_personal_member(member) {
        return member.to_owned();
    }
    let before = member.split_once('@').map_or(member, |(before, _)| before);
    match before.rfind(':') {
        Some(colon) => format!("{}:EMAIL", &before[..colon]),
        None => "EMAIL".to_owned(),
    }
}

/// What `EMAIL` in [`member_for_command`] stands for and the command that shows it in full;
/// empty for a member that is not a person's.
#[must_use]
pub fn member_note(member: &str, read_with: &str) -> String {
    if is_personal_member(member) {
        format!(
            " (EMAIL: the address of {}, in full in `{read_with}`)",
            text(member)
        )
    } else {
        String::new()
    }
}

/// Whether the e-mail domain is a Google service-account domain.
fn is_service_account_domain(domain: &str) -> bool {
    let domain = domain.to_ascii_lowercase();
    domain == "gserviceaccount.com" || domain.ends_with(".gserviceaccount.com")
}

/// A character of a local part, as far as zcd's masking goes. Letters of any script, digits,
/// `.!$%*+^_~-`, and `@` (`a@b.com@c.org` is masked as one address). The other characters an
/// address may hold (`/ ? = & # ' \` { | }`), `:` and quotes end the scan: they delimit URLs,
/// paths, `KEY=value` and quoted text, and what comes before them stays readable
/// (`email=de…@example.com`). An exotic address keeps its start: `jane.doe=wo…@corp.com`.
fn is_local_char(c: char) -> bool {
    c.is_alphanumeric()
        || matches!(
            c,
            '.' | '!' | '$' | '%' | '*' | '+' | '^' | '_' | '~' | '-' | '@'
        )
}

fn is_domain_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '.' | '-')
}

/// File extensions that end a file name, not a domain (`icon@2x.png`, `app.min.js`).
const FILE_EXTENSIONS: [&str; 17] = [
    "png", "jpg", "jpeg", "gif", "svg", "webp", "avif", "ico", "js", "mjs", "css", "html", "json",
    "txt", "woff", "woff2", "map",
];

/// What follows an `@` in a file name: its last label a file extension, or its first a scale
/// (`2x`, `1.5x`, as in `icon@2x.png`).
fn is_file_name(after: &str) -> bool {
    let labels: Vec<&str> = after.split('.').collect();
    let scale = |label: &str| {
        label.len() >= 2
            && label.ends_with(['x', 'X'])
            && label[..label.len() - 1].chars().all(|c| c.is_ascii_digit())
    };
    labels.len() >= 2
        && (labels.first().is_some_and(|first| scale(first))
            || labels.get(1).is_some_and(|second| scale(second))
            || labels.last().is_some_and(|last| {
                FILE_EXTENSIONS
                    .iter()
                    .any(|ext| last.eq_ignore_ascii_case(ext))
            }))
}

/// A domain of an e-mail: labels joined by dots, the last one alphabetic (any script) or an
/// IDN label (`xn--…`), at least 2 long.
fn is_email_domain(domain: &str) -> bool {
    let labels: Vec<&str> = domain.split('.').collect();
    labels.len() >= 2
        && !is_file_name(domain)
        && labels
            .iter()
            .all(|label| !label.is_empty() && !label.starts_with('-') && !label.ends_with('-'))
        && labels.last().is_some_and(|tld| {
            tld.chars().count() >= 2
                && (tld.chars().all(char::is_alphabetic)
                    || tld.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("xn--")))
        })
}

/// Whether a domain may end at `end`: the text ends, or a domain character other than `.`
/// and `-` does not follow (`example.co` is not the domain of `dev@example.com`).
fn at_label_end(chars: &[char], end: usize) -> bool {
    chars
        .get(end)
        .is_none_or(|c| matches!(c, '.' | '-') || !is_domain_char(*c))
}

/// Whether the separator at `at` is followed by a valid domain.
fn address_after(chars: &[char], at: usize) -> bool {
    let sep = separator_at(chars, at);
    if sep == 0 {
        return false;
    }
    let mut end = at + sep;
    while end < chars.len() && is_domain_char(chars[end]) {
        end += 1;
    }
    (at + sep + 1..=end).any(|end| {
        at_label_end(chars, end)
            && is_email_domain(&chars[at + sep..end].iter().collect::<String>())
    })
}

/// Length of the separator at `i`: `@`, or `%40` (URL-encoded), else 0.
fn separator_at(chars: &[char], i: usize) -> usize {
    match chars.get(i) {
        Some('@') => 1,
        Some('%') if chars.get(i + 1) == Some(&'4') && chars.get(i + 2) == Some(&'0') => 3,
        _ => 0,
    }
}

fn mask_emails(input: &str) -> String {
    if !input.contains('@') && !input.contains("%40") {
        return input.to_owned();
    }
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    // Characters before `copied` are already in `out`.
    let mut copied = 0;
    let mut i = 0;
    while i < chars.len() {
        let sep = separator_at(&chars, i);
        if sep == 0 {
            i += 1;
            continue;
        }
        let mut start = i;
        // An escaped character (`\n` in JSON text) is not part of the address.
        while start > copied
            && is_local_char(chars[start - 1])
            && !(start >= 2 && chars[start - 2] == '\\')
        {
            start -= 1;
        }
        // A local part does not start with a dot or a slash (`https://dev@…` keeps `//`).
        while start < i && matches!(chars[start], '.' | '/') {
            start += 1;
        }
        let mut end = i + sep;
        while end < chars.len() && is_domain_char(chars[end]) {
            end += 1;
        }
        // The longest valid domain: `dev@example.com.` ends a sentence, `dev@example.com-x` is
        // glued to the next word. Right before another separator (or a masked `…@`), its end
        // is the next address's local part, unless no shorter domain is valid.
        let scanned = end;
        let before_another = separator_at(&chars, scanned) > 0 || chars.get(scanned) == Some(&MARK);
        // A file name (`icon@2x.png`, `a@b.min.js`) is not an address, nor any part of it.
        if is_file_name(&chars[i + sep..scanned].iter().collect::<String>()) {
            i += sep;
            continue;
        }
        let domain_end = |allow_scanned: bool| {
            (i + sep + 1..=scanned).rev().find(|&end| {
                (allow_scanned || end != scanned)
                    && at_label_end(&chars, end)
                    && is_email_domain(&chars[i + sep..end].iter().collect::<String>())
            })
        };
        end = match domain_end(!before_another) {
            Some(end) => end,
            // `a@b.com@c.org`: the next address takes this one into its local part.
            None if before_another && address_after(&chars, scanned) => i + sep,
            None => domain_end(true).unwrap_or(i + sep),
        };
        let local: String = chars[start..i].iter().collect();
        let domain: String = chars[i + sep..end].iter().collect();
        if local.is_empty() || local == "git" || !is_email_domain(&domain) {
            i += sep;
            continue;
        }
        out.extend(&chars[copied..start]);
        if is_service_account_domain(&domain) {
            out.extend(&chars[start..end]);
        } else {
            out.push_str(&kept_start(&local));
            out.push(MARK);
            out.extend(&chars[i..i + sep]);
            out.push_str(&domain);
        }
        copied = end;
        i = end;
    }
    out.extend(&chars[copied..]);
    out
}

/// Length of a billing account ID in characters.
const BILLING_LEN: usize = 20;

fn is_upper_hex(c: char) -> bool {
    c.is_ascii_digit() || ('A'..='F').contains(&c)
}

/// Whether `chars` is `XXXXXX-XXXXXX-XXXXXX` with hexadecimal `X`, any letter case.
fn is_billing_shape(chars: &[char]) -> bool {
    chars.len() == BILLING_LEN
        && chars.iter().enumerate().all(|(pos, c)| {
            if pos == 6 || pos == 13 {
                *c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

/// Whether the ID shape at `i` stands on its own: no upper-case hexadecimal digit right before
/// it (`%2F`, the encoded `/` of `billingAccounts%2F<ID>`, is a boundary) or right after it.
/// `any_case`: lower-case digits count too (text the user typed), and then a hexadecimal digit
/// of either case right before or after is no boundary.
fn billing_id_at(chars: &[char], i: usize, any_case: bool) -> bool {
    let id = &chars[i..i + BILLING_LEN];
    let joins = |c: char| {
        if any_case {
            c.is_ascii_hexdigit()
        } else {
            is_upper_hex(c)
        }
    };
    let before_ok = i == 0
        || !joins(chars[i - 1])
        || (i >= 3
            && chars[i - 3] == '%'
            && chars[i - 2] == '2'
            && chars[i - 1].eq_ignore_ascii_case(&'F'));
    is_billing_shape(id)
        && (any_case || !id.iter().any(char::is_ascii_lowercase))
        && before_ok
        && chars.get(i + BILLING_LEN).is_none_or(|c| !joins(*c))
}

fn mask_billing_ids(input: &str, any_case: bool) -> String {
    let chars: Vec<char> = input.chars().collect();
    if chars.len() < BILLING_LEN {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < chars.len() {
        if i + BILLING_LEN <= chars.len() && billing_id_at(&chars, i, any_case) {
            let id: String = chars[i..i + BILLING_LEN].iter().collect();
            out.push_str(&billing_account(&id));
            i += BILLING_LEN;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

/// A short form as the user typed it, shown like zcd shows IDs (`…-XXXX`).
fn shown_suffix(suffix: &str) -> String {
    let chars: Vec<char> = suffix.chars().filter(|c| *c != MARK).collect();
    let last: String = chars[chars.len().saturating_sub(4)..].iter().collect();
    let last = last.trim_start_matches(['-', '.']);
    format!("{MARK}-{last}")
}

/// Why a `--billing-account` value names no single account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountPickError {
    /// Not an ID or the end of one, or an end that no open account visible to you has.
    Unknown(String),
    /// An end that several account IDs share (masked in the message).
    Ambiguous {
        suffix: String,
        matches: Vec<String>,
    },
    /// The account list was read: no open account at all.
    NoOpenAccount(String),
    /// A short form, but the account list could not be read: only the full ID can be used.
    NeedsFullId(String),
}

impl std::fmt::Display for AccountPickError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unknown(suffix) => write!(
                f,
                "no open billing account visible to you ends with `{}`; pass the last four \
                 characters zcd printed (`…-XXXX`) or the full ID",
                shown_suffix(suffix)
            ),
            Self::Ambiguous { suffix, matches } => write!(
                f,
                "`{}` ends several billing accounts ({}); pass the full ID, as `gcloud billing \
                 accounts list` or the Google Cloud console (Billing) shows it",
                shown_suffix(suffix),
                billing_accounts(matches)
            ),
            Self::NoOpenAccount(suffix) => write!(
                f,
                "no open billing account is visible to you, so `{}` names none; create or \
                 reopen one in the Google Cloud console (Billing)",
                shown_suffix(suffix)
            ),
            Self::NeedsFullId(suffix) => write!(
                f,
                "cannot list your billing accounts to find the one ending with `{}`; pass the \
                 full ID, as `gcloud billing accounts list` or the Google Cloud console \
                 (Billing) shows it",
                shown_suffix(suffix)
            ),
        }
    }
}

impl std::error::Error for AccountPickError {}

/// The account ID a `--billing-account` value names.
///
/// The full ID (also `billingAccounts/<id>`) is taken in upper case, or in the spelling of the
/// known ID it matches. Anything else is a short form, as zcd
/// prints it: the end of the ID with or without the leading `…-`, `...-` or `-` (at least four
/// characters). It must end exactly one of `known` (case-insensitive). `listed` says whether
/// `known` is the list Google returned; when it is not (the list could not be read, `known`
/// holds at most what zcd recorded), a short form that matches nothing needs the full ID.
pub fn pick_billing_account<'a>(
    requested: &str,
    known: impl IntoIterator<Item = &'a str>,
    listed: bool,
) -> Result<String, AccountPickError> {
    let requested = requested.trim();
    let requested = requested.strip_prefix(BILLING_PREFIX).unwrap_or(requested);
    let known: Vec<&str> = known
        .into_iter()
        .map(|id| id.strip_prefix(BILLING_PREFIX).unwrap_or(id))
        .collect();
    let full: Vec<char> = requested.chars().collect();
    if is_billing_shape(&full) {
        // Google spells IDs in upper case: so does zcd, and an error that quotes the ID is
        // masked like any other.
        return Ok(known
            .iter()
            .find(|id| id.eq_ignore_ascii_case(requested))
            .map_or_else(|| requested.to_ascii_uppercase(), |id| (*id).to_owned()));
    }
    let suffix = requested
        .trim_start_matches([MARK, '.'])
        .trim_start_matches('-')
        .to_ascii_uppercase();
    if suffix.len() < 4 || !suffix.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
        return Err(AccountPickError::Unknown(requested.to_owned()));
    }
    let matches: Vec<String> = known
        .iter()
        .filter(|id| id.to_ascii_uppercase().ends_with(&suffix))
        .map(|id| (*id).to_owned())
        .collect();
    match matches.as_slice() {
        [only] => Ok(only.clone()),
        [] if !listed => Err(AccountPickError::NeedsFullId(requested.to_owned())),
        [] if known.is_empty() => Err(AccountPickError::NoOpenAccount(requested.to_owned())),
        [] => Err(AccountPickError::Unknown(requested.to_owned())),
        _ => Err(AccountPickError::Ambiguous {
            suffix: requested.to_owned(),
            matches,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_persons_email_keeps_two_characters_and_the_domain() {
        assert_eq!(email("ilya@gmail.com"), "il…@gmail.com");
        assert_eq!(email("dev@example.com"), "de…@example.com");
        assert_eq!(email("ab@example.com"), "…@example.com");
        assert_eq!(email("a@example.com"), "…@example.com");
    }

    #[test]
    fn service_accounts_and_service_agents_stay_whole() {
        for sa in [
            "zcd-run@zcd-home-4f2a1c.iam.gserviceaccount.com",
            "service-123456789@gcp-sa-pubsub.iam.gserviceaccount.com",
            "123456789@cloudbuild.gserviceaccount.com",
            "123456789-compute@developer.gserviceaccount.com",
            "x@GSERVICEACCOUNT.COM",
        ] {
            assert_eq!(email(sa), sa);
            assert_eq!(
                text(&format!("serviceAccount:{sa}")),
                format!("serviceAccount:{sa}")
            );
        }
    }

    #[test]
    fn a_billing_account_keeps_its_last_four_characters() {
        assert_eq!(billing_account("01AB23-45CD67-89EF01"), "…-EF01");
        assert_eq!(
            billing_account("billingAccounts/01AB23-45CD67-89EF01"),
            "…-EF01"
        );
        assert_eq!(billing_account("abc"), "…");
    }

    #[test]
    fn text_masks_emails_and_billing_ids_in_context() {
        let input = "fix: a billing admin of 01AB23-45CD67-89EF01 runs: gcloud billing accounts \
                     add-iam-policy-binding billingAccounts/01AB23-45CD67-89EF01 \
                     --member=user:dev@example.com (owner Someone.Else@corp.example.org).";
        assert_eq!(
            text(input),
            "fix: a billing admin of …-EF01 runs: gcloud billing accounts \
             add-iam-policy-binding billingAccounts/…-EF01 \
             --member=user:de…@example.com (owner So…@corp.example.org)."
        );
    }

    #[test]
    fn text_leaves_everything_else_alone() {
        for keep in [
            "project zcd-home-4f2a1c, region europe-west1",
            "https://console.cloud.google.com/billing?project=zcd-home-4f2a1c",
            "europe-west1-docker.pkg.dev/p/zcd-apps/app@sha256:0123456789abcdef0123456789abcdef",
            "git@github.com:Firsak/zero-cent-deploy.git",
            "ssh://git@ssh.github.com:443/owner/repo.git",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "550e8400-e29b-41d4-a716-446655440000",
            "1000000-000000-000000",
            "000000-000000-0000001",
            "01AB23-45CD67-89EF0",
            // Project IDs are lower case; Google prints billing IDs in upper case.
            "aabbcc-001122-ddeeff",
            "zcd-aabbcc-001122-ddeeff",
            "01ab23-45cd67-89ef01",
            "GG0000-000000-000000",
            "user@localhost",
            "@example.com and a@ alone",
            "",
        ] {
            assert_eq!(text(keep), keep, "{keep}");
        }
    }

    #[test]
    fn text_is_idempotent() {
        let input = "dev@example.com 000000-000000-000000 ab@example.com";
        let once = text(input);
        assert_eq!(once, "de…@example.com …-0000 …@example.com");
        assert_eq!(text(&once), once);
    }

    #[test]
    fn addresses_in_any_script_and_with_any_local_part_character_are_masked() {
        for (input, masked) in [
            ("ilyá@gmail.com", "il…@gmail.com"),
            ("γιάννης@ταχυδρομείο.ελ", "γι…@ταχυδρομείο.ελ"),
            ("user@bücher.de", "us…@bücher.de"),
            ("dev@example.xn--p1ai", "de…@example.xn--p1ai"),
            ("jane.doe=work@corp.com", "jane.doe=wo…@corp.com"),
            ("--confirm=dev@example.com", "--confirm=de…@example.com"),
            ("o'brien+x@corp.com", "o'br…@corp.com"),
            (
                "a&b/c!d#e$f*g?h^i`j{k|l}m~n@corp.com",
                "a&b/c!d#e$f*g?h^i`j{k|l}m~…@corp.com",
            ),
            ("x!y$z%w*v+u^t_s~r@corp.com", "x!…@corp.com"),
            ("ilya%40gmail.com", "il…%40gmail.com"),
            ("https://dev@example.com/x", "https://de…@example.com/x"),
        ] {
            assert_eq!(text(input), masked, "{input}");
            assert_eq!(text(masked), masked, "{masked}");
        }
    }

    #[test]
    fn chained_addresses_keep_no_part_whole() {
        let out = text("a@b.com@c.org");
        assert!(
            !out.starts_with('a') && !out.contains("b.com@c.org"),
            "{out}"
        );
        assert_eq!(text(&out), out);
    }

    /// Delimiters end the local part: what comes before them stays readable.
    #[test]
    fn masking_starts_after_the_last_delimiter() {
        for (input, masked) in [
            (
                "https://example.com/path?email=dev@example.com&x=1",
                "https://example.com/path?email=de…@example.com&x=1",
            ),
            ("/home/dev@host.lan/file.txt", "/home/de…@host.lan/file.txt"),
            ("ZCD_OWNER=dev@example.com", "ZCD_OWNER=de…@example.com"),
            (
                "--update-labels=owner=dev@x.com",
                "--update-labels=owner=de…@x.com",
            ),
            // Indistinguishable from an address; only its last segment is masked.
            ("owner/repo@feature.login", "owner/re…@feature.login"),
            ("'dev@example.com'", "'de…@example.com'"),
            ("\"dev@example.com\"", "\"de…@example.com\""),
            ("`dev@example.com`", "`de…@example.com`"),
        ] {
            assert_eq!(text(input), masked, "{input}");
            assert_eq!(text(masked), masked, "{masked}");
        }
    }

    /// Realistic zcd output without account data comes out byte for byte.
    #[test]
    fn ordinary_output_is_not_touched() {
        for line in [
            r#"ERROR: failed to solve: failed to compute cache key: "/assets/icon@2x.png": not found"#,
            "COPY failed: file not found in build context: static/logo@3X.webp",
            "/static/app@1.5x.jpg /img/a@b.min.js /css/site@v2.css /fonts/x@y.woff2",
            "https://console.cloud.google.com/run/detail/europe-west1/blog/metrics?project=zcd-home-4f2a1c",
            "https://zcd-home.web.app/blog/?utm_source=x&ref=a",
            "europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps/blog@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "docker.io/library/nginx:1.29-alpine@sha256:abcdef",
            "npm warn deprecated left-pad@1.3.0; uses: actions/checkout@v4.2.2",
            "gcloud projects remove-iam-policy-binding zcd-home-4f2a1c --member='user:EMAIL' --role=roles/datastore.user",
            "serviceAccount:zcd-run@zcd-home-4f2a1c.iam.gserviceaccount.com",
            "gcloud run services describe blog --region europe-west1 --project zcd-home-4f2a1c",
            "ZCD_SECRETS_KEYS=API_KEY,DB_URL",
            "DATABASE_URL=projects/zcd-home-4f2a1c/secrets/zcd-blog-DATABASE_URL/versions/3",
            "git@github.com:Firsak/zero-cent-deploy.git",
            "/home/user/.config/zcd/preview-zcd-home-4f2a1c-blog.password",
            "zcd apply 0fbc7dffaf72ab9dbf9b2f11c3456433aff305ee02bd689af77f4d25e6ac5361",
            "project aabbcc-001122-ddeeff, billing …-0000, de…@example.com",
        ] {
            assert_eq!(text(line), line, "{line}");
        }
    }

    #[test]
    fn a_lower_case_id_the_user_typed_is_masked_in_typed_text_and_taken_in_upper_case() {
        let echoed = "error: unexpected argument '01ab23-45cd67-89ef01' found";
        assert_eq!(
            text(echoed),
            echoed,
            "a lower-case shape may be a project ID"
        );
        assert_eq!(
            typed_text(echoed),
            "error: unexpected argument '…-ef01' found"
        );
        assert_eq!(typed_text("a01ab23-45cd67-89ef01"), "a01ab23-45cd67-89ef01");
        assert_eq!(
            pick_billing_account("01ab23-45cd67-89ef01", [], false).as_deref(),
            Ok("01AB23-45CD67-89EF01")
        );
    }

    #[test]
    fn billing_ids_glued_to_letters_or_encoded_are_masked() {
        for (input, masked) in [
            ("billing_000000-000000-000000", "billing_…-0000"),
            ("x000000-000000-000000y", "x…-0000y"),
            (
                "billingAccounts%2F000000-000000-000000",
                "billingAccounts%2F…-0000",
            ),
            (
                "billingAccounts%2f000000-000000-000000",
                "billingAccounts%2f…-0000",
            ),
            ("\\n000000-000000-000000", "\\n…-0000"),
        ] {
            assert_eq!(text(input), masked, "{input}");
        }
    }

    #[test]
    fn an_escaped_character_before_an_address_is_not_part_of_it() {
        // JSON text: `\na@x.com` must not become the invalid escape `\…`.
        assert_eq!(text("line\\na@x.com"), "line\\n…@x.com");
        assert_eq!(text("line\\ndev@x.com"), "line\\nde…@x.com");
    }

    #[test]
    fn json_values_and_keys_are_masked_and_the_document_stays_valid() {
        let document = r#"{
  "z": "first in the text",
  "dev@example.com": ["line\na@x.com", "ids\n000000-000000-000000", "say \"hi\"", "é"],
  "nested": {"member": "user:dev@example.com", "count": 2, "ok": true}
}"#;
        let printed = json_text(document);
        let parsed: serde_json::Value = serde_json::from_str(&printed).expect("still valid JSON");
        assert!(!printed.contains("dev@example.com"), "{printed}");
        assert!(!printed.contains("a@x.com"), "{printed}");
        assert!(!printed.contains("000000-000000-000000"), "{printed}");
        assert_eq!(parsed["nested"]["member"], "user:de…@example.com");
        assert_eq!(parsed["de…@example.com"][0], "line\n…@x.com");
        assert_eq!(parsed["de…@example.com"][1], "ids\n…-0000");
        assert_eq!(parsed["de…@example.com"][2], "say \"hi\"");
        // Strings without account data stay byte for byte (`é` too), and so does the order.
        assert!(
            printed.starts_with("{\n  \"z\": \"first in the text\",\n"),
            "{printed}"
        );
        assert!(printed.contains(r#""say \"hi\"", "é"]"#), "{printed}");
        // The stdout pass changes nothing more.
        assert_eq!(text(&printed), printed);
        assert_eq!(
            json_text("not json \"dev@example.com"),
            "not json \"de…@example.com"
        );
    }

    #[test]
    fn a_persons_member_becomes_a_placeholder_in_commands() {
        assert_eq!(member_for_command("user:dev@example.com"), "user:EMAIL");
        assert_eq!(member_for_command("group:team@example.com"), "group:EMAIL");
        assert_eq!(
            member_for_command("deleted:user:dev@example.com?uid=1"),
            "deleted:user:EMAIL"
        );
        let sa = "serviceAccount:zcd-run@p.iam.gserviceaccount.com";
        assert_eq!(member_for_command(sa), sa);
        assert_eq!(member_for_command("allUsers"), "allUsers");
        assert_eq!(member_note(sa, "gcloud x"), "");
        assert_eq!(
            member_note("user:dev@example.com", "gcloud projects get-iam-policy p"),
            " (EMAIL: the address of user:de…@example.com, in full in `gcloud projects \
             get-iam-policy p`)"
        );
    }

    #[test]
    fn non_ascii_text_around_the_values_survives() {
        assert_eq!(text("é dev@example.com ü"), "é de…@example.com ü");
        assert_eq!(text("«111111-222222-333333»"), "«…-3333»");
    }

    /// No string built from the pieces keeps a full e-mail or billing ID, after one pass or
    /// two. A tiny deterministic generator stands in for a property-test crate.
    #[test]
    fn generated_text_never_keeps_a_full_value() {
        let pieces = [
            "dev@example.com",
            "a.b+c@mail.example.co",
            "000000-000000-000000",
            "billingAccounts/012345-6789AB-CDEF01",
            "user:",
            " ",
            "-",
            ".",
            ":",
            "@",
            "é",
            "x",
            "zcd@zcd-p.iam.gserviceaccount.com",
            "ilyá=x@ταχυδρομείο.ελ",
            "o'b%40corp.org",
            "billing_",
            "\\n",
            "%40",
        ];
        // Values glued to letters (`x000000-…`) are not values: a separator comes between pieces.
        let separators = [" ", ".", ":", ",", "/", "\n", "-", "(", "="];
        let mut seed: u64 = 0x2545_F491_4F6C_DD1D;
        let mut next = |len: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            usize::try_from(seed % len as u64).unwrap_or(0)
        };
        for _ in 0..5_000 {
            let mut input = String::new();
            for _ in 0..6 {
                input.push_str(pieces[next(pieces.len())]);
                input.push_str(separators[next(separators.len())]);
            }
            let out = text(&input);
            let fulls = [
                "dev@example.com",
                "a.b+c@mail.example.co",
                "000000-000000-000000",
                "012345-6789AB-CDEF01",
                "ilyá=x@ταχυδρομείο.ελ",
                "o'b%40corp.org",
            ];
            for full in fulls {
                assert!(!out.contains(full), "{input:?} -> {out:?}");
            }
            // Glued input (`….comé@`) may be split differently on a second pass; it still
            // keeps nothing whole. Real output is a fixed point (see the snapshot guard).
            let again = text(&out);
            for full in fulls {
                assert!(!again.contains(full), "{input:?} -> {out:?} -> {again:?}");
            }
        }
    }

    #[test]
    fn a_short_form_picks_the_one_account_it_ends() {
        let known = ["01AB23-45CD67-89EF01", "111111-222222-333333"];
        for short in ["…-3333", "...-3333", "-3333", "3333", "333333", "22-333333"] {
            assert_eq!(
                pick_billing_account(short, known, true).as_deref(),
                Ok("111111-222222-333333"),
                "{short}"
            );
        }
        assert_eq!(
            pick_billing_account("billingAccounts/01ab23-45cd67-89ef01", known, true).as_deref(),
            Ok("01AB23-45CD67-89EF01")
        );
        // A full ID nobody lists is kept: the caller decides (a link call may still work).
        assert_eq!(
            pick_billing_account("222222-222222-222222", known, true).as_deref(),
            Ok("222222-222222-222222")
        );
    }

    #[test]
    fn a_short_form_that_names_no_single_account_is_refused() {
        let known = ["012345-6789AB-CDEF01", "01AB23-45CD67-89EF01"];
        let ambiguous = pick_billing_account("ef01", known, true).unwrap_err();
        assert!(matches!(ambiguous, AccountPickError::Ambiguous { .. }));
        let message = ambiguous.to_string();
        assert!(message.contains("…-EF01, …-EF01"), "{message}");
        assert!(!message.contains("6789AB"), "{message}");
        assert!(message.contains("pass the full ID"), "{message}");
        assert!(!message.contains("more characters"), "{message}");
        assert!(matches!(
            pick_billing_account("BBBB", known, true),
            Err(AccountPickError::Unknown(_))
        ));
        assert!(matches!(
            pick_billing_account("ABC", known, true),
            Err(AccountPickError::Unknown(_))
        ));
        assert!(matches!(
            pick_billing_account("Main", known, true),
            Err(AccountPickError::Unknown(_))
        ));
        // The list was read and holds no open account: its own message.
        let none = pick_billing_account("EF01", [], true).unwrap_err();
        assert!(matches!(none, AccountPickError::NoOpenAccount(_)));
        assert!(
            none.to_string().contains("no open billing account"),
            "{none}"
        );
        // The list could not be read: what zcd recorded can still be named by its end.
        assert!(matches!(
            pick_billing_account("EF01", [], false),
            Err(AccountPickError::NeedsFullId(_))
        ));
        assert_eq!(
            pick_billing_account("…-EF01", ["01AB23-45CD67-89EF01"], false).as_deref(),
            Ok("01AB23-45CD67-89EF01")
        );
        let message = pick_billing_account("…-3333", ["01AB23-45CD67-89EF01"], false)
            .unwrap_err()
            .to_string();
        assert!(message.contains("cannot list"), "{message}");
        // The user's own longer input is shown like zcd shows IDs.
        let message = pick_billing_account("6789AB-CDEF01x", known, true)
            .unwrap_err()
            .to_string();
        assert!(!message.contains("6789AB"), "{message}");
    }
}
