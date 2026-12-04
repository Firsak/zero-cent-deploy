// zcd app secrets, bundle mode (Rust): copy this file into your app (for example as
// src/zcd_secrets.rs with `mod zcd_secrets;`) and call `zcd_secrets::load()` first thing in
// main, before anything reads its configuration.
//
// zcd passes every app secret in one environment variable, ZCD_SECRETS, a JSON object such as
// {"API_KEY": "...", "STRIPE_KEY": "..."}. Setting environment variables is unsafe once threads
// run (`std::env::set_var` is `unsafe` since Rust 2024), so this returns the values as a map: pass
// it to your configuration. It never prints a value, and its error never contains one. No
// dependency: a small parser for a JSON object of strings is included.
//
// ZCD_SECRETS stays in the environment, so a child process you start inherits every value. To
// drop it, call `load()` first thing in main and then, while main is still the only thread,
// `unsafe { std::env::remove_var("ZCD_SECRETS") }` (sound only before any thread starts).
//
// A key that is not an environment variable name zcd accepts for an app secret (upper-case
// letters, digits and '_'; not PORT, K_*, CLOUD_RUN_*, X_GOOGLE_* or ZCD_*) is left out of the
// map, and only its name is reported on stderr.

use std::collections::HashMap;
use std::iter::Peekable;
use std::str::Chars;

/// The error of [`load`] and [`parse`]; it never holds a value.
pub const INVALID: &str = "ZCD_SECRETS is not a JSON object of strings; run `zcd secret ls <app>`";

/// The app secrets of ZCD_SECRETS by name; an empty map when the variable is not set.
pub fn load() -> Result<HashMap<String, String>, &'static str> {
    match std::env::var("ZCD_SECRETS") {
        Ok(raw) => parse(&raw),
        Err(std::env::VarError::NotPresent) => Ok(HashMap::new()),
        Err(std::env::VarError::NotUnicode(_)) => Err(INVALID),
    }
}

/// Parses a JSON object whose values are all strings.
pub fn parse(raw: &str) -> Result<HashMap<String, String>, &'static str> {
    let mut chars = raw.chars().peekable();
    let mut values = HashMap::new();
    skip_space(&mut chars);
    if chars.next() != Some('{') {
        return Err(INVALID);
    }
    skip_space(&mut chars);
    if chars.peek() == Some(&'}') {
        chars.next();
    } else {
        loop {
            skip_space(&mut chars);
            let name = string(&mut chars).ok_or(INVALID)?;
            skip_space(&mut chars);
            if chars.next() != Some(':') {
                return Err(INVALID);
            }
            skip_space(&mut chars);
            let value = string(&mut chars).ok_or(INVALID)?;
            if allowed(&name) {
                values.insert(name, value);
            } else {
                eprintln!("ZCD_SECRETS: skipped key {name:?}: not a name zcd allows");
            }
            skip_space(&mut chars);
            match chars.next() {
                Some(',') => {}
                Some('}') => break,
                _ => return Err(INVALID),
            }
        }
    }
    skip_space(&mut chars);
    if chars.next().is_some() {
        return Err(INVALID);
    }
    Ok(values)
}

/// An environment variable name zcd accepts for an app secret.
fn allowed(name: &str) -> bool {
    let mut bytes = name.bytes();
    let first_ok = bytes
        .next()
        .is_some_and(|b| b.is_ascii_uppercase() || b == b'_');
    first_ok
        && bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && name != "PORT"
        && !["K_", "CLOUD_RUN_", "X_GOOGLE_", "ZCD_"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

fn skip_space(chars: &mut Peekable<Chars<'_>>) {
    while chars
        .next_if(|c| matches!(c, ' ' | '\t' | '\n' | '\r'))
        .is_some()
    {}
}

fn string(chars: &mut Peekable<Chars<'_>>) -> Option<String> {
    if chars.next()? != '"' {
        return None;
    }
    let mut out = String::new();
    loop {
        match chars.next()? {
            '"' => return Some(out),
            '\\' => out.push(match chars.next()? {
                '"' => '"',
                '\\' => '\\',
                '/' => '/',
                'b' => '\u{8}',
                'f' => '\u{c}',
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'u' => {
                    let high = hex4(chars)?;
                    if (0xD800..0xDC00).contains(&high) {
                        if chars.next()? != '\\' || chars.next()? != 'u' {
                            return None;
                        }
                        let low = hex4(chars)?;
                        if !(0xDC00..0xE000).contains(&low) {
                            return None;
                        }
                        char::from_u32(0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00))?
                    } else {
                        char::from_u32(high)?
                    }
                }
                _ => return None,
            }),
            c if u32::from(c) < 0x20 => return None,
            c => out.push(c),
        }
    }
}

fn hex4(chars: &mut Peekable<Chars<'_>>) -> Option<u32> {
    let mut value = 0;
    for _ in 0..4 {
        value = value * 16 + chars.next()?.to_digit(16)?;
    }
    Some(value)
}
