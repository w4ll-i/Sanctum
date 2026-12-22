//! Password and passphrase generation, strength score, and the two halves of a
//! "Have I Been Pwned" (HIBP) lookup that need no network.
//!
//! All randomness comes from the OS random number generator, without modulo
//! bias (rejection sampling). Generated secrets are returned in [`Zeroizing`]
//! strings that are allocated once at their final capacity, so no partial copy
//! is left behind by a reallocation.
//!
//! # HIBP and k-anonymity
//!
//! To learn whether a password appears in a known breach without revealing it:
//!
//! 1. [`hibp_prefix_suffix`] hashes it and splits the hash in two;
//! 2. the **caller** requests `https://api.pwnedpasswords.com/range/{prefix}`
//!    (the core does no networking). Only the 5-character prefix leaves the
//!    device, and it is shared by a great many different passwords. The caller
//!    should send the `Add-Padding: true` header, so that the size of the
//!    response does not hint at which prefix was asked;
//! 3. [`hibp_count`] looks for the suffix in the response, on the device. It
//!    fails on a body that is not a range response, so that an error page is
//!    never read as "not breached".
//!
//! SHA-1 is used here only because it is the lookup key of the HIBP protocol.
//! It protects nothing and must not be used for anything else. The suffix is
//! derived from the password: never send, store or log it.

use sha1::{Digest, Sha1};
use zeroize::{Zeroize, Zeroizing};

use crate::CoreError;

/// The EFF large wordlist, one word per line (see `wordlist/ATTRIBUTION.md`).
const WORDLIST: &str = include_str!("wordlist/eff_large.txt");

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
/// The same set as v1.
const SYMBOLS: &[u8] = b"!@#$%^&*()_+-=[]{}|;:,.<>?";
/// Characters that are easily mistaken for one another.
const AMBIGUOUS: &[u8] = b"0Oo1lI|";

const PASSWORD_LENGTHS: std::ops::RangeInclusive<usize> = 8..=128;
const PASSPHRASE_WORDS: std::ops::RangeInclusive<usize> = 3..=20;
const MAX_SEPARATOR_CHARS: usize = 8;
/// Hexadecimal characters of a SHA-1 hash after the 5-character prefix.
const HIBP_SUFFIX_LEN: usize = 35;

/// What [`generate_password`] should produce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordOptions {
    /// Number of characters, 8 to 128.
    pub length: usize,
    /// Use `a-z`.
    pub lower: bool,
    /// Use `A-Z`.
    pub upper: bool,
    /// Use `0-9`.
    pub digits: bool,
    /// Use ``!@#$%^&*()_+-=[]{}|;:,.<>?``.
    pub symbols: bool,
    /// Leave out `0 O o 1 l I |`.
    pub avoid_ambiguous: bool,
}

/// What [`generate_passphrase`] should produce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassphraseOptions {
    /// Number of words, 3 to 20.
    pub words: usize,
    /// Text between two words, at most 8 characters; may be empty.
    pub separator: String,
    /// Capitalize the first letter of every word.
    pub capitalize: bool,
    /// Append one random digit to one random word.
    pub include_number: bool,
}

/// A random password with at least one character of every selected class.
///
/// Every string that satisfies the options is equally likely: the whole
/// password is drawn, and drawn again if a selected class is missing.
///
/// # Errors
///
/// [`CoreError::Malformed`] if the length is out of range or no class is
/// selected.
///
/// # Panics
///
/// If the OS random number generator is unavailable.
pub fn generate_password(o: &PasswordOptions) -> Result<Zeroizing<String>, CoreError> {
    if !PASSWORD_LENGTHS.contains(&o.length) {
        return Err(CoreError::Malformed("password length out of range".into()));
    }
    let classes: Vec<Vec<u8>> = [
        (o.lower, LOWER),
        (o.upper, UPPER),
        (o.digits, DIGITS),
        (o.symbols, SYMBOLS),
    ]
    .into_iter()
    .filter(|&(selected, _)| selected)
    .map(|(_, class)| {
        class
            .iter()
            .copied()
            .filter(|c| !(o.avoid_ambiguous && AMBIGUOUS.contains(c)))
            .collect()
    })
    .collect();
    if classes.is_empty() {
        return Err(CoreError::Malformed("no character class selected".into()));
    }
    let alphabet = classes.concat();

    // All ASCII: one byte per character, so this never reallocates.
    let mut password = Zeroizing::new(String::with_capacity(o.length));
    loop {
        password.clear();
        for _ in 0..o.length {
            password.push(char::from(alphabet[random_index(alphabet.len())]));
        }
        let complete = classes
            .iter()
            .all(|class| password.bytes().any(|c| class.contains(&c)));
        if complete {
            return Ok(password);
        }
    }
}

/// A random passphrase made of words of the EFF large wordlist.
///
/// A few words of the list contain a hyphen (`t-shirt`, `yo-yo`, ...).
///
/// # Errors
///
/// [`CoreError::Malformed`] if the number of words is out of range or the
/// separator is too long.
///
/// # Panics
///
/// If the OS random number generator is unavailable.
pub fn generate_passphrase(o: &PassphraseOptions) -> Result<Zeroizing<String>, CoreError> {
    if !PASSPHRASE_WORDS.contains(&o.words) {
        return Err(CoreError::Malformed("word count out of range".into()));
    }
    if o.separator.chars().count() > MAX_SEPARATOR_CHARS {
        return Err(CoreError::Malformed("separator too long".into()));
    }
    let list: Vec<&str> = WORDLIST.lines().collect();
    let longest = list.iter().map(|w| w.len()).max().unwrap_or(0);

    // The longest possible result (the 1 is the digit): never reallocates.
    let capacity = o.words * longest + (o.words - 1) * o.separator.len() + 1;
    let mut phrase = Zeroizing::new(String::with_capacity(capacity));
    let numbered = o.include_number.then(|| random_index(o.words));
    for i in 0..o.words {
        if i > 0 {
            phrase.push_str(&o.separator);
        }
        let start = phrase.len();
        phrase.push_str(list[random_index(list.len())]);
        if o.capitalize {
            // Every word starts with an ASCII letter.
            phrase[start..start + 1].make_ascii_uppercase();
        }
        if numbered == Some(i) {
            phrase.push(char::from(DIGITS[random_index(DIGITS.len())]));
        }
    }
    Ok(phrase)
}

/// A uniform index in `0..len`.
fn random_index(len: usize) -> usize {
    let len = u32::try_from(len).expect("alphabets and the wordlist are small");
    uniform_below(len, random_u32) as usize
}

fn random_u32() -> u32 {
    let mut bytes = [0u8; 4];
    getrandom::fill(&mut bytes).expect("OS random number generator unavailable");
    let value = u32::from_le_bytes(bytes);
    bytes.zeroize();
    value
}

/// A uniform value in `0..n` (`n > 0`) from a source of uniform `u32`s.
///
/// Rejection sampling: values at or above the largest multiple of `n` that fits
/// in 2^32 are discarded, so that `% n` favours no result.
fn uniform_below(n: u32, mut source: impl FnMut() -> u32) -> u32 {
    let span = 1u64 << 32;
    let limit = span - span % u64::from(n);
    loop {
        let value = source();
        if u64::from(value) < limit {
            return value % n;
        }
    }
}

/// Strength of a password, from 0 (very weak) to 4 (very strong).
///
/// Gives exactly the score of v1's `scorePassword`, JavaScript semantics
/// included: lengths and repetitions are counted in UTF-16 code units, only
/// ASCII counts as a letter or a digit, and anything else is "special". This is
/// a rough heuristic, not an entropy estimate.
pub fn score_password(p: &str) -> u8 {
    if p.is_empty() {
        return 0;
    }
    let length = p.encode_utf16().count();
    let any = |test: fn(&u8) -> bool| p.bytes().any(|b| test(&b));
    let points = [
        length >= 8,
        length >= 16,
        any(u8::is_ascii_lowercase) && any(u8::is_ascii_uppercase),
        any(u8::is_ascii_digit),
        any(|b| !b.is_ascii_alphanumeric()),
    ];
    let score = points
        .iter()
        .map(|&point| u8::from(point))
        .sum::<u8>()
        .min(4);
    score.saturating_sub(u8::from(has_triple_repeat(p)))
}

/// JavaScript's `/(.)\1{2,}/`: three identical code units in a row, where `.`
/// matches no line terminator.
fn has_triple_repeat(p: &str) -> bool {
    let mut previous = None;
    let mut run = 0;
    for unit in p.encode_utf16() {
        run = if previous == Some(unit) { run + 1 } else { 1 };
        previous = Some(unit);
        if run == 3 && !matches!(unit, 0x000A | 0x000D | 0x2028 | 0x2029) {
            return true;
        }
    }
    false
}

/// SHA-1 of the password in uppercase hexadecimal, split into the 5-character
/// prefix to send and the 35-character suffix to keep (see the module docs).
///
/// The suffix is secret and is wiped when dropped. The whole hash is never
/// assembled in a string.
pub fn hibp_prefix_suffix(password: &str) -> (String, Zeroizing<String>) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";

    let digest = Zeroizing::new(Sha1::digest(password.as_bytes()));
    let mut prefix = String::with_capacity(5);
    let mut suffix = Zeroizing::new(String::with_capacity(HIBP_SUFFIX_LEN));
    let nibbles = digest.iter().flat_map(|byte| [byte >> 4, byte & 0x0f]);
    for (i, nibble) in nibbles.enumerate() {
        let part = if i < 5 { &mut prefix } else { &mut suffix };
        part.push(char::from(HEX[usize::from(nibble)]));
    }
    (prefix, suffix)
}

/// How many times the password of `suffix` appears in breaches, according to
/// the body of a HIBP range response (`SUFFIX:COUNT` lines).
///
/// Returns `Ok(0)` if the response does not list the suffix, or lists it as a
/// padding row (count 0). Malformed lines are ignored as long as the body holds
/// at least one valid row: 35 hexadecimal characters, `:`, and a `u64`. The
/// case of the hexadecimal digits does not matter.
///
/// A response cut short after a valid row cannot be detected here: the caller
/// must still check that the request succeeded.
///
/// # Errors
///
/// [`CoreError::Malformed`] if `suffix` is not 35 hexadecimal characters, or if
/// the body has no valid row (empty, HTML page, captive portal, ...).
pub fn hibp_count(response_body: &str, suffix: &str) -> Result<u64, CoreError> {
    if !is_hibp_suffix(suffix) {
        return Err(CoreError::Malformed("invalid HIBP hash suffix".into()));
    }
    let mut rows = response_body.lines().filter_map(parse_row).peekable();
    if rows.peek().is_none() {
        return Err(CoreError::Malformed("not a HIBP range response".into()));
    }
    Ok(rows
        .find(|(hash, _)| hash.eq_ignore_ascii_case(suffix))
        .map_or(0, |(_, count)| count))
}

fn is_hibp_suffix(text: &str) -> bool {
    text.len() == HIBP_SUFFIX_LEN && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A valid `SUFFIX:COUNT` row, or `None`.
fn parse_row(line: &str) -> Option<(&str, u64)> {
    let (hash, count) = line.split_once(':')?;
    // `str::parse` alone would accept a leading `+`.
    if !is_hibp_suffix(hash) || !count.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((hash, count.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2^32 = 6 * 715_827_882 + 4: the top four values must be discarded.
    #[test]
    fn uniform_below_rejects_the_biased_tail() {
        let mut values = [u32::MAX, u32::MAX - 3, u32::MAX - 4].into_iter();
        assert_eq!(uniform_below(6, || values.next().unwrap()), 5);
        assert_eq!(values.next(), None);
    }

    #[test]
    fn uniform_below_rejects_nothing_for_a_power_of_two() {
        assert_eq!(uniform_below(8, || u32::MAX), 7);
        assert_eq!(uniform_below(1, || u32::MAX), 0);
    }
}
