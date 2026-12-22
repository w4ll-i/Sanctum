use std::collections::HashSet;

use sanctum_core::generator::{
    generate_passphrase, generate_password, hibp_count, hibp_prefix_suffix, score_password,
    PassphraseOptions, PasswordOptions,
};
use sanctum_core::CoreError;

const WORDLIST: &str = include_str!("../src/wordlist/eff_large.txt");
const SYMBOLS: &str = "!@#$%^&*()_+-=[]{}|;:,.<>?";
const AMBIGUOUS: &str = "0Oo1lI|";

fn password_options(length: usize) -> PasswordOptions {
    PasswordOptions {
        length,
        lower: true,
        upper: true,
        digits: true,
        symbols: true,
        avoid_ambiguous: false,
    }
}

fn passphrase_options(words: usize, separator: &str) -> PassphraseOptions {
    PassphraseOptions {
        words,
        separator: separator.to_owned(),
        capitalize: false,
        include_number: false,
    }
}

fn is_malformed<T>(result: Result<T, CoreError>) -> bool {
    matches!(result, Err(CoreError::Malformed(_)))
}

#[test]
fn length_and_classes_respected() {
    // Length 8 is the case where a missing class is most likely.
    for length in [8, 20, 128] {
        let options = password_options(length);
        for _ in 0..1000 {
            let p = generate_password(&options).unwrap();
            assert_eq!(p.len(), length);
            assert!(p.chars().any(|c| c.is_ascii_lowercase()));
            assert!(p.chars().any(|c| c.is_ascii_uppercase()));
            assert!(p.chars().any(|c| c.is_ascii_digit()));
            assert!(p.chars().any(|c| SYMBOLS.contains(c)));
            assert!(p
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || SYMBOLS.contains(c)));
        }
    }
}

#[test]
fn every_character_of_the_alphabet_is_reachable() {
    let mut seen = HashSet::new();
    for _ in 0..500 {
        seen.extend(generate_password(&password_options(128)).unwrap().chars());
    }
    assert_eq!(seen.len(), 26 + 26 + 10 + SYMBOLS.len());
}

#[test]
fn unselected_classes_are_absent() {
    let only_digits = PasswordOptions {
        lower: false,
        upper: false,
        symbols: false,
        ..password_options(32)
    };
    for _ in 0..100 {
        let p = generate_password(&only_digits).unwrap();
        assert!(p.chars().all(|c| c.is_ascii_digit()));
    }
}

#[test]
fn no_class_selected_is_error() {
    let none = PasswordOptions {
        lower: false,
        upper: false,
        digits: false,
        symbols: false,
        ..password_options(20)
    };
    assert!(is_malformed(generate_password(&none)));
}

#[test]
fn out_of_range_password_length_is_error() {
    for length in [0, 7, 129, usize::MAX] {
        assert!(is_malformed(generate_password(&password_options(length))));
    }
}

#[test]
fn ambiguous_excluded() {
    let options = PasswordOptions {
        avoid_ambiguous: true,
        ..password_options(128)
    };
    let mut seen = HashSet::new();
    for _ in 0..500 {
        let p = generate_password(&options).unwrap();
        assert!(!p.chars().any(|c| AMBIGUOUS.contains(c)));
        seen.extend(p.chars());
    }
    // Nothing else is removed.
    assert_eq!(seen.len(), 26 + 26 + 10 + SYMBOLS.len() - AMBIGUOUS.len());
}

#[test]
fn wordlist_is_the_full_eff_large_list() {
    let words: Vec<&str> = WORDLIST.lines().collect();
    assert_eq!(words.len(), 7776);
    assert!(words.iter().all(|w| !w.is_empty()));
    assert!(words
        .iter()
        .all(|w| w.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')));
    assert_eq!(words.iter().collect::<HashSet<_>>().len(), 7776);
}

#[test]
fn passphrase_word_count_and_separator() {
    let list: HashSet<&str> = WORDLIST.lines().collect();
    for words in [3, 6, 20] {
        // No word of the list contains '_' (a few contain '-').
        let p = generate_passphrase(&passphrase_options(words, "_")).unwrap();
        let parts: Vec<&str> = p.split('_').collect();
        assert_eq!(parts.len(), words);
        assert!(parts.iter().all(|w| list.contains(w)), "not from the list");
    }
    let p = generate_passphrase(&passphrase_options(4, " ☂ 12345")).unwrap();
    assert_eq!(p.split(" ☂ 12345").count(), 4);
    assert!(!generate_passphrase(&passphrase_options(3, ""))
        .unwrap()
        .is_empty());
}

#[test]
fn passphrase_capitalize_and_number() {
    let list: HashSet<&str> = WORDLIST.lines().collect();
    let options = PassphraseOptions {
        capitalize: true,
        include_number: true,
        ..passphrase_options(4, "_")
    };
    let mut positions = HashSet::new();
    let mut digits = HashSet::new();
    for _ in 0..500 {
        let p = generate_passphrase(&options).unwrap();
        assert_eq!(p.chars().filter(char::is_ascii_digit).count(), 1);
        for (i, part) in p.split('_').enumerate() {
            let word = part.trim_end_matches(|c: char| c.is_ascii_digit());
            if word.len() != part.len() {
                positions.insert(i);
                digits.insert(part.chars().last().unwrap());
            }
            assert!(word.starts_with(|c: char| c.is_ascii_uppercase()));
            assert!(list.contains(word.to_ascii_lowercase().as_str()));
        }
    }
    assert_eq!(positions.len(), 4);
    assert_eq!(digits.len(), 10);
}

#[test]
fn out_of_range_passphrase_options_are_errors() {
    for words in [0, 2, 21, usize::MAX] {
        assert!(is_malformed(generate_passphrase(&passphrase_options(
            words, "-"
        ))));
    }
    assert!(is_malformed(generate_passphrase(&passphrase_options(
        3,
        "123456789"
    ))));
    // The limit counts characters, not bytes.
    assert!(generate_passphrase(&passphrase_options(3, "éééééééé")).is_ok());
}

#[test]
fn hibp_prefix_of_password_is_5baa6() {
    let (prefix, suffix) = hibp_prefix_suffix("password");
    assert_eq!(prefix, "5BAA6");
    assert_eq!(suffix, "1E4C9B93F3F0682250B6CF8331B7EE68FD8");
}

#[test]
fn hibp_count_parses_and_ignores_padding_zero_rows() {
    let suffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";
    let other = "0018A45C4D1DEF81644B54AB7F969B88D65";
    let body = format!("{other}:3\r\n{suffix}:52256179\r\n");
    assert_eq!(hibp_count(&body, suffix), 52_256_179);
    assert_eq!(hibp_count(&body, &suffix.to_ascii_lowercase()), 52_256_179);
    assert_eq!(hibp_count(&body.to_ascii_lowercase(), suffix), 52_256_179);
    assert_eq!(hibp_count(&format!("{other}:3\n{suffix}:7"), suffix), 7);
    // Padding row.
    assert_eq!(hibp_count(&format!("{suffix}:0\r\n"), suffix), 0);
    // Absent.
    assert_eq!(hibp_count(&format!("{other}:3"), suffix), 0);
    assert_eq!(hibp_count("", suffix), 0);
}

#[test]
fn hibp_count_ignores_malformed_lines() {
    let suffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";
    for count in ["", "-1", "+1", "1.5", "abc", "18446744073709551616", "1:2"] {
        assert_eq!(hibp_count(&format!("{suffix}:{count}"), suffix), 0);
        // A later well-formed row is still read.
        let body = format!("garbage\n:\n\n{suffix}:{count}\n{suffix}:9\n");
        assert_eq!(hibp_count(&body, suffix), 9);
    }
    assert_eq!(hibp_count(&format!("{suffix}\n"), suffix), 0);
    assert_eq!(
        hibp_count(&format!("{suffix}:18446744073709551615"), suffix),
        u64::MAX
    );
}

/// Produced by running v1's `scorePassword` (`frontend/src/crypto/vault.js`)
/// with Node 24 on these inputs.
const V1_SCORES: &[(&str, u8)] = &[
    ("", 0),
    ("a", 0),
    ("abc", 0),
    ("password", 1),
    ("Password", 2),
    ("Password1", 3),
    ("Password1!", 4),
    ("abcdefgh", 1),
    ("abcdefg", 0),
    ("12345678", 2),
    ("!!!!!!!!", 1),
    ("aaa", 0),
    ("aaaBBB111!!!", 3),
    ("Aa1!", 3),
    ("Aa1!Aa1!", 4),
    ("Aa1!Aa1!Aa1!Aa1!", 4),
    ("Aa1!Aa1!Aa1!Aa1", 4),
    ("aabbccdd", 1),
    ("aaAA11!!bbBB22??", 4),
    ("correct horse battery staple", 3),
    ("Tr0ub4dor&3", 4),
    ("MyS3cure#Passphrase!", 4),
    ("aA1", 2),
    ("aA1aA1aA1aA1aA1aA1", 4),
    ("hunter222", 1),
    ("AAAAAAAAAAAAAAAA", 1),
    ("\u{e9}\u{e9}\u{e9}\u{e9}", 0),
    ("\u{e9}\u{e9}\u{e9}", 0),
    ("\u{c9}l\u{e9}phant", 2),
    ("\u{c9}COLE\u{e9}cole", 3),
    ("motdepasse1\u{c9}", 3),
    (
        "\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}",
        2,
    ),
    (
        "\u{ff11}\u{ff12}\u{ff13}\u{ff14}\u{ff15}\u{ff16}\u{ff17}\u{ff18}",
        2,
    ),
    (
        "\u{661}\u{662}\u{663}\u{664}\u{665}\u{666}\u{667}\u{668}",
        2,
    ),
    ("\u{43f}\u{430}\u{440}\u{43e}\u{43b}\u{44c}12", 3),
    (
        "\u{5bc6}\u{7801}\u{5bc6}\u{7801}\u{5bc6}\u{7801}\u{5bc6}\u{7801}",
        2,
    ),
    ("\u{1f600}", 1),
    ("\u{1f600}\u{1f600}\u{1f600}", 1),
    ("\u{1f600}\u{1f600}\u{1f600}\u{1f600}", 2),
    (
        "\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}",
        3,
    ),
    ("Ab1\u{1f600}\u{1f600}", 3),
    ("Ab1\u{1f600}\u{1f600}x", 4),
    ("aA1\u{1f600}aA1\u{1f600}aA1\u{1f600}a", 4),
    ("e\u{301}e\u{301}e\u{301}", 1),
    ("e\u{301}\u{301}\u{301}xyzAB1", 3),
    ("Abcdef1\u{a}\u{a}\u{a}", 4),
    ("Abcdef1\u{d}\u{d}\u{d}", 4),
    ("Abcdef1\u{2028}\u{2028}\u{2028}", 4),
    ("Abcdef1\u{2029}\u{2029}\u{2029}", 4),
    ("Abcdef1\u{9}\u{9}\u{9}", 3),
    ("Abcdef1   ", 3),
    ("Abcdef1\u{85}\u{85}\u{85}", 3),
    ("Abcdef1\u{0}\u{0}\u{0}", 3),
    ("aaA", 1),
    ("aAaAaAaA", 2),
    (
        "\u{17f}\u{17f}\u{17f}\u{17f}\u{17f}\u{17f}\u{17f}\u{17f}",
        1,
    ),
    ("KKKKkkkk", 1),
];

#[test]
fn score_matches_v1_examples() {
    for &(password, expected) in V1_SCORES {
        assert_eq!(score_password(password), expected, "{password:?}");
    }
}
