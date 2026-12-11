//! The secret of one dashboard run.
//!
//! `127.0.0.1` keeps other machines out, not other users of the same machine: any local process
//! can connect to the port. So every run draws 32 random bytes from the operating system and
//! prints them once, in the URL (`?token=<64 hex digits>`). The first request with the token
//! gets it back as an `HttpOnly; SameSite=Strict` cookie and a redirect to the same page without
//! it; every request after that carries the cookie. A request with neither gets 403. The token
//! is compared in constant time and never written anywhere else: `Debug` hides it, and no
//! answer but the one `Set-Cookie` contains it.

use std::fmt;
use std::io;

/// Random bytes in a token.
pub const TOKEN_BYTES: usize = 32;
/// Name of the cookie that carries the token.
pub const COOKIE: &str = "zcd_dashboard";
/// Name of the query parameter of the printed URL.
pub const QUERY: &str = "token";

/// The secret of one `zcd dashboard` run, as lowercase hex (64 digits).
#[derive(Clone, PartialEq, Eq)]
pub struct AccessToken(String);

impl AccessToken {
    /// A fresh token from the operating system's random source (`getrandom` on Linux,
    /// `ProcessPrng` on Windows); never a weaker fallback.
    pub fn generate() -> io::Result<Self> {
        let mut bytes = [0u8; TOKEN_BYTES];
        getrandom::fill(&mut bytes).map_err(io::Error::other)?;
        Ok(Self::from_bytes(bytes))
    }

    /// The token of these bytes (tests, and callers with randomness of their own).
    pub fn from_bytes(bytes: [u8; TOKEN_BYTES]) -> Self {
        let mut hex = String::with_capacity(2 * TOKEN_BYTES);
        for byte in bytes {
            hex.push(char::from(HEX[usize::from(byte >> 4)]));
            hex.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        Self(hex)
    }

    /// The token itself, for the one URL `zcd dashboard` prints.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// `true` if `candidate` is this token. Constant time in the candidate's content: every byte
    /// is compared whatever the first difference (the length, 64, is no secret).
    pub(crate) fn matches(&self, candidate: &[u8]) -> bool {
        let expected = self.0.as_bytes();
        if candidate.len() != expected.len() {
            return false;
        }
        let difference = expected
            .iter()
            .zip(candidate)
            .fold(0u8, |acc, (left, right)| acc | (left ^ right));
        std::hint::black_box(difference) == 0
    }
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccessToken(<redacted>)")
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_64_hex_digits_and_differ_per_run() {
        let first = AccessToken::generate().expect("random");
        let second = AccessToken::generate().expect("random");
        assert_eq!(first.expose().len(), 64);
        assert!(
            first
                .expose()
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert_ne!(first, second);
        assert_eq!(
            AccessToken::from_bytes([0xab; TOKEN_BYTES]).expose(),
            "ab".repeat(TOKEN_BYTES)
        );
    }

    #[test]
    fn only_the_exact_token_matches() {
        let token = AccessToken::from_bytes([7; TOKEN_BYTES]);
        assert!(token.matches(token.expose().as_bytes()));
        let mut other = token.expose().as_bytes().to_vec();
        other[63] = b'8';
        assert!(!token.matches(&other));
        assert!(!token.matches(&token.expose().as_bytes()[..63]));
        assert!(!token.matches(b""));
        let hex = AccessToken::from_bytes([0xab; TOKEN_BYTES]);
        assert!(!hex.matches(hex.expose().to_uppercase().as_bytes()));
    }

    #[test]
    fn debug_never_shows_the_token() {
        let token = AccessToken::from_bytes([0x5a; TOKEN_BYTES]);
        let shown = format!("{token:?}");
        assert_eq!(shown, "AccessToken(<redacted>)");
        assert!(!shown.contains(token.expose()));
    }
}
