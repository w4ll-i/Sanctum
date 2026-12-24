//! Time-based one-time codes (RFC 6238).

use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use serde::Serialize;
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::AppError;

const PERIODS: std::ops::RangeInclusive<u64> = 1..=3600;
const DIGITS: std::ops::RangeInclusive<u32> = 6..=8;

/// A code and how long it stays valid, in seconds.
#[derive(Serialize, Clone, PartialEq, Eq)]
pub struct TotpCode {
    pub code: String,
    pub period: u64,
    pub remaining: u64,
}

impl fmt::Debug for TotpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpCode")
            .field("code", &"***")
            .field("period", &self.period)
            .field("remaining", &self.remaining)
            .finish()
    }
}

impl Drop for TotpCode {
    fn drop(&mut self) {
        self.code.zeroize();
    }
}

#[derive(Clone, Copy)]
enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

/// What a login's `totp` field describes: an `otpauth://totp/` URI, or a bare
/// base32 secret with the usual settings (SHA-1, 6 digits, 30 seconds).
pub(crate) struct Totp {
    secret: Zeroizing<Vec<u8>>,
    algorithm: Algorithm,
    digits: u32,
    period: u64,
}

impl Totp {
    pub(crate) fn parse(text: &str) -> Result<Self, AppError> {
        let invalid = || AppError::Invalid("The one-time code key is not valid.".into());
        let text = text.trim();
        let mut totp = Self {
            secret: Zeroizing::new(Vec::new()),
            algorithm: Algorithm::Sha1,
            digits: 6,
            period: 30,
        };
        let Some((scheme, rest)) = text.split_once("://") else {
            totp.secret = base32(text).ok_or_else(invalid)?;
            return Ok(totp);
        };
        let (path, query) = rest.split_once('?').ok_or_else(invalid)?;
        let kind = path.split('/').next().unwrap_or("");
        if !scheme.eq_ignore_ascii_case("otpauth") || !kind.eq_ignore_ascii_case("totp") {
            return Err(AppError::Unsupported(
                "Only time-based one-time codes (otpauth://totp) are supported.".into(),
            ));
        }
        let query = query.split('#').next().unwrap_or("");
        for (name, value) in query.split('&').filter_map(|pair| pair.split_once('=')) {
            // The other parameters (issuer, image, ...) are not looked at.
            let name = name.to_ascii_lowercase();
            if !["secret", "algorithm", "digits", "period"].contains(&name.as_str()) {
                continue;
            }
            let value = percent_decode(value).ok_or_else(invalid)?;
            match name.as_str() {
                "secret" => totp.secret = base32(&value).ok_or_else(invalid)?,
                "digits" => totp.digits = value.parse().map_err(|_| invalid())?,
                "period" => totp.period = value.parse().map_err(|_| invalid())?,
                _ => {
                    totp.algorithm = match value.to_ascii_uppercase().replace('-', "").as_str() {
                        "SHA1" => Algorithm::Sha1,
                        "SHA256" => Algorithm::Sha256,
                        "SHA512" => Algorithm::Sha512,
                        _ => return Err(invalid()),
                    }
                }
            }
        }
        let valid = !totp.secret.is_empty()
            && DIGITS.contains(&totp.digits)
            && PERIODS.contains(&totp.period);
        valid.then_some(totp).ok_or_else(invalid)
    }

    pub(crate) fn code(&self, now_ms: u64) -> TotpCode {
        let seconds = now_ms / 1000;
        let counter = (seconds / self.period).to_be_bytes();
        let mac = match self.algorithm {
            Algorithm::Sha1 => mac::<Hmac<Sha1>>(&self.secret, &counter),
            Algorithm::Sha256 => mac::<Hmac<Sha256>>(&self.secret, &counter),
            Algorithm::Sha512 => mac::<Hmac<Sha512>>(&self.secret, &counter),
        };
        // RFC 4226, 5.3: at most 15 + 4 bytes, and the shortest MAC has 20.
        let at = usize::from(mac[mac.len() - 1] & 0x0f);
        let number = u32::from_be_bytes([0, 1, 2, 3].map(|i| mac[at + i])) & 0x7fff_ffff;
        let code = number % 10u32.pow(self.digits);
        TotpCode {
            code: format!("{code:0width$}", width = self.digits as usize),
            period: self.period,
            remaining: self.period - seconds % self.period,
        }
    }
}

fn mac<M: Mac + KeyInit>(key: &[u8], message: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut mac = <M as KeyInit>::new_from_slice(key).expect("HMAC takes a key of any length");
    mac.update(message);
    Zeroizing::new(mac.finalize().into_bytes().to_vec())
}

/// RFC 4648 base32, in any case, with or without padding, spaces and hyphens.
fn base32(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(text.len()));
    let (mut buffer, mut bits) = (0u32, 0);
    for c in text.trim_end().trim_end_matches('=').chars() {
        let value = match c.to_ascii_uppercase() {
            c @ 'A'..='Z' => c as u32 - 'A' as u32,
            c @ '2'..='7' => c as u32 - '2' as u32 + 26,
            '-' => continue,
            c if c.is_whitespace() => continue,
            _ => return None,
        };
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    (!out.is_empty()).then_some(out)
}

fn percent_decode(text: &str) -> Option<Zeroizing<String>> {
    let mut out = Zeroizing::new(Vec::with_capacity(text.len()));
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        out.push(match byte {
            b'%' => {
                let digits = [bytes.next()?, bytes.next()?].map(|d| char::from(d).to_digit(16));
                (digits[0]? * 16 + digits[1]?) as u8
            }
            b'+' => b' ',
            other => other,
        });
    }
    std::str::from_utf8(&out)
        .ok()
        .map(|text| Zeroizing::new(text.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// "1234567890" in base32.
    const TEN: &str = "GEZDGNBVGY3TQOJQ";

    fn code(text: &str, seconds: u64) -> String {
        Totp::parse(text).unwrap().code(seconds * 1000).code.clone()
    }

    /// RFC 6238, appendix B: the keys are "1234567890" repeated to the length of
    /// the hash (20, 32 and 64 bytes).
    #[test]
    fn rfc_6238_vectors() {
        let keys = [
            ("SHA1", TEN.repeat(2)),
            ("SHA256", TEN.repeat(3) + "GEZA"),
            ("SHA512", TEN.repeat(6) + "GEZDGNA"),
        ];
        let vectors = [
            (59, ["94287082", "46119246", "90693936"]),
            (1_111_111_109, ["07081804", "68084774", "25091201"]),
            (1_111_111_111, ["14050471", "67062674", "99943326"]),
            (1_234_567_890, ["89005924", "91819424", "93441116"]),
            (2_000_000_000, ["69279037", "90698825", "38618901"]),
            (20_000_000_000, ["65353130", "77737706", "47863826"]),
        ];
        for (seconds, codes) in vectors {
            for ((algorithm, secret), expected) in keys.iter().zip(codes) {
                let uri = format!(
                    "otpauth://totp/Ann?secret={secret}&algorithm={algorithm}&digits=8&period=30"
                );
                assert_eq!(code(&uri, seconds), expected, "{algorithm} at {seconds}");
            }
        }
    }

    #[test]
    fn bare_secrets_are_read_as_people_paste_them() {
        for text in [
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
            " gezd gnbv gy3t qojq gezd gnbv gy3t qojq\n",
            "GEZDGNBV-GY3TQOJQ-GEZDGNBV-GY3TQOJQ======",
            "otpauth://totp/A%20B:ann@example.com?issuer=100%&secret=gezdgnbvgy3tqojqgezdgnbvgy3tqojq%3D%3D",
            "OTPAUTH://TOTP/x?Secret=GEZD+GNBVGY3TQOJQGEZDGNBVGY3TQOJQ#x",
        ] {
            assert_eq!(code(text, 59), "287082", "{text}");
        }
        // Missing padding: "a" is ME======.
        assert_eq!(*base32("me").unwrap(), b"a");
    }

    #[test]
    fn digits_period_and_remaining_time() {
        let totp =
            Totp::parse("otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&digits=7&period=60").unwrap();
        let first = totp.code(60_000);
        assert_eq!(
            (first.code.len(), first.period, first.remaining),
            (7, 60, 60)
        );
        let last = totp.code(119_999);
        assert_eq!((last.code == first.code, last.remaining), (true, 1));
        assert!(!format!("{first:?}").contains(&first.code));
    }

    #[test]
    fn unusable_keys_are_refused() {
        for text in [
            "",
            "A",
            "====",
            "GEZDGNB1",
            "GEZDé",
            "otpauth://totp/x",
            "otpauth://totp/x?issuer=y",
            "otpauth://totp/x?secret=",
            "otpauth://totp/x?secret=%",
            "otpauth://totp/x?secret=%ff",
            "otpauth://totp/x?secret=GEZDGNBV&digits=5",
            "otpauth://totp/x?secret=GEZDGNBV&digits=9",
            "otpauth://totp/x?secret=GEZDGNBV&digits=4294967297",
            "otpauth://totp/x?secret=GEZDGNBV&period=0",
            "otpauth://totp/x?secret=GEZDGNBV&period=-1",
            "otpauth://totp/x?secret=GEZDGNBV&algorithm=MD5",
        ] {
            let error = Totp::parse(text).err().unwrap();
            assert_eq!(error.code(), "invalid", "{text}");
        }
        for text in [
            "otpauth://hotp/x?secret=GEZDGNBV&counter=1",
            "steam://x?secret=A",
        ] {
            assert_eq!(Totp::parse(text).err().unwrap().code(), "unsupported");
        }
    }
}
