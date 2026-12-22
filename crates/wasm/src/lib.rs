//! JavaScript bindings of `sanctum-core`, for Node and the browser.
//!
//! # Keys stay in WASM memory
//!
//! A [`Vault`] holds the unlocked account. Nothing exported here returns the
//! account key, the auth key, an item key, a sub-key or a device seed.
//! `lock()` wipes the keys and every later call on that vault fails with the
//! code `Locked` (`lock()` itself may be repeated). `free()` wipes them too;
//! a freed object must not be used again (wasm-bindgen then throws its own
//! "null pointer" error, without a `code`).
//!
//! # What is wiped
//!
//! - The keys held by a vault, when it is locked or freed.
//! - The copies of the strings and byte arrays passed in.
//! - After every call that handles a secret, the stack it used, which holds
//!   copies of keys that no destructor reaches.
//!
//! `tests/parity.mjs` checks the result for the account, auth, master, wrap and
//! item keys: once a vault is locked or freed, or an unlock has failed, none of
//! them is found anywhere in the WASM memory. It also searches for the master
//! password after `create` and `unlock`. Other secrets (item contents, imported
//! data, generated passwords) are not searched for: for those, the wipe is best
//! effort, as described in the core (`serde_json` and serde keep short-lived
//! copies on the heap), and wasm-bindgen may leave a partial copy of a
//! non-ASCII item JSON while converting it.
//!
//! # What cannot be wiped
//!
//! The **JavaScript** strings and byte arrays (master password, item JSON,
//! decrypted items, generated passwords, import files) cannot be: JavaScript
//! offers no way to erase a string. Callers should keep them briefly, not store
//! or log them, and drop every reference when done. A byte array may be
//! overwritten with `fill(0)`.
//!
//! # Running it
//!
//! - A `RuntimeError` without a `code` (a trap, such as out of memory) means
//!   the instance is broken: discard it entirely, along with every object it
//!   made. `lock()` cannot work then, so the keys only go away with the
//!   instance.
//! - Call `unlock` and the imports from a Worker: they block, and hostile
//!   inputs have been measured to take from 8 s to 52 s.
//! - WASM memory never shrinks: after an expensive key derivation or a large
//!   import, only discarding the instance gives the memory back.
//!
//! # Values and errors
//!
//! Structured values cross the boundary as JSON strings with the field names
//! of the core. Every failure is a JavaScript `Error` with a `code`: the name of
//! the `CoreError` variant (`WrongPassword`, `Malformed`, ...) or `Locked`.
//! Messages never quote the input.

use js_sys::{JsString, Number, Uint8Array};
use sanctum_core::account::{
    compare_bundles, create_account, unlock, AccountBundle, BundleAge, UnlockedAccount,
};
use sanctum_core::generator::{self, PassphraseOptions, PasswordOptions};
use sanctum_core::import::{self, ImportFormat, ImportResult, MAX_INPUT_BYTES};
use sanctum_core::kdf::KdfParams;
use sanctum_core::sync::hlc::Hlc;
use sanctum_core::vault::{
    decrypt_item, encrypt_item, EncryptedItem, Item, MAX_ITEM_PLAINTEXT_BYTES,
};
use sanctum_core::{pairing, CoreError};
use serde::{Deserialize, Serialize};
use std::hint::black_box;
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, Zeroizing};

mod boundary;
#[cfg(feature = "test-vectors")]
mod test_vectors;

use boundary::{
    bytes, core_error, error, json_string, millis, parse_json, parse_json_array, secret, text,
};

// Size limits, in bytes of UTF-8. Far above any legitimate value: they only
// keep a hostile input from exhausting the 32-bit address space.
const MAX_PASSWORD: usize = 64 * 1024;
/// Bundle, KDF parameters, timestamps, generator options.
const MAX_SMALL_JSON: usize = 4 * 1024;
/// Above an item of [`MAX_ITEM_PLAINTEXT_BYTES`] once sealed and base64-encoded.
const MAX_ENCRYPTED_JSON: usize = 2 * MAX_ITEM_PLAINTEXT_BYTES;
const MAX_HIBP_BODY: usize = 16 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Stack wiping
// ---------------------------------------------------------------------------

/// How much stack is wiped after a call that handles secrets; the WASM stack is
/// 1 MiB. Account creation, unlock and v1 import were measured at under 10 KiB,
/// but hostile, deeply nested item JSON reached about 28 KiB: do not shrink this.
const SCRUB_BYTES: usize = 64 * 1024;

/// Runs `body` in stack frames of its own, then wipes the stack they used.
///
/// Keys moved by value and the temporaries of the derivations leave copies on
/// the stack (in WASM linear memory) that no destructor reaches. Every export
/// that handles a secret goes through here, on success and on error alike.
/// `body` must capture references only, and return nothing secret by value.
fn scrubbed<T>(body: impl FnOnce() -> T) -> T {
    let result = in_own_frame(body);
    scrub_stack();
    result
}

#[inline(never)]
fn in_own_frame<T>(body: impl FnOnce() -> T) -> T {
    body()
}

#[inline(never)]
fn scrub_stack() {
    let mut stack = [0u64; SCRUB_BYTES / 8];
    // Volatile writes: they are not optimized away.
    stack.zeroize();
    black_box(&stack);
}

// ---------------------------------------------------------------------------
// Vault
// ---------------------------------------------------------------------------

/// An unlocked account.
#[wasm_bindgen]
pub struct Vault {
    /// `None` once locked. Boxed so that the keys do not move around with the
    /// vault; they are wiped when dropped.
    open: Option<Box<Open>>,
}

struct Open {
    account: UnlockedAccount,
    bundle: AccountBundle,
}

#[wasm_bindgen]
impl Vault {
    /// Creates a new account. `kdf_json` is `{"m_kib":..,"t":..,"p":..}`.
    /// Store what [`bundle`](Self::bundle) returns.
    pub fn create(password: &JsString, kdf_json: &JsString) -> Result<Vault, JsValue> {
        scrubbed(|| -> Result<Vault, JsValue> {
            let password = secret(password, MAX_PASSWORD, "password")?;
            let kdf: KdfParams = parse_json(kdf_json, MAX_SMALL_JSON, "KDF parameters")?;
            let (bundle, account) = create_account(&password, kdf).map_err(core_error)?;
            Ok(Vault::new(account, bundle))
        })
    }

    /// Unlocks the account of `bundle_json`.
    pub fn unlock(password: &JsString, bundle_json: &JsString) -> Result<Vault, JsValue> {
        scrubbed(|| -> Result<Vault, JsValue> {
            let password = secret(password, MAX_PASSWORD, "password")?;
            let bundle: AccountBundle = parse_json(bundle_json, MAX_SMALL_JSON, "account bundle")?;
            let account = unlock(&password, &bundle).map_err(core_error)?;
            Ok(Vault::new(account, bundle))
        })
    }

    /// The account bundle as JSON (it holds no secret).
    pub fn bundle(&self) -> Result<JsString, JsValue> {
        json_string(&self.opened()?.bundle)
    }

    /// Encrypts an item. `hlc_json` is the timestamp of this version,
    /// `prev_hlc_json` that of the version it replaces, if any. `merged_json` is
    /// the array of the timestamps of the other versions it resolves, in
    /// ascending order; leave it out for an ordinary edit.
    #[wasm_bindgen(js_name = encryptItem)]
    pub fn encrypt_item(
        &self,
        item_json: &JsString,
        hlc_json: &JsString,
        prev_hlc_json: Option<JsString>,
        merged_json: Option<JsString>,
    ) -> Result<JsString, JsValue> {
        scrubbed(|| -> Result<JsString, JsValue> {
            let open = self.opened()?;
            let item: Item = parse_json(item_json, MAX_ITEM_PLAINTEXT_BYTES, "item")?;
            let hlc: Hlc = parse_json(hlc_json, MAX_SMALL_JSON, "timestamp")?;
            let prev_hlc: Option<Hlc> = prev_hlc_json
                .map(|json| parse_json(&json, MAX_SMALL_JSON, "previous timestamp"))
                .transpose()?;
            let merged: Vec<Hlc> = merged_json
                .map(|json| parse_json_array(&json, MAX_SMALL_JSON, "merged timestamps"))
                .transpose()?
                .unwrap_or_default();
            let encrypted = encrypt_item(open.account.account_key(), &item, hlc, prev_hlc, &merged)
                .map_err(core_error)?;
            json_string(&encrypted)
        })
    }

    /// Decrypts an item to its JSON. The returned string is a secret.
    #[wasm_bindgen(js_name = decryptItem)]
    pub fn decrypt_item(&self, encrypted_json: &JsString) -> Result<JsString, JsValue> {
        scrubbed(|| -> Result<JsString, JsValue> {
            let open = self.opened()?;
            let encrypted: EncryptedItem =
                parse_json(encrypted_json, MAX_ENCRYPTED_JSON, "encrypted item")?;
            let item = decrypt_item(open.account.account_key(), &encrypted).map_err(core_error)?;
            json_string(&item)
        })
    }

    /// Wipes the keys. Every later call fails with `Locked`.
    pub fn lock(&mut self) {
        self.open = None;
    }
}

impl Vault {
    fn new(account: UnlockedAccount, bundle: AccountBundle) -> Self {
        Self {
            open: Some(Box::new(Open { account, bundle })),
        }
    }

    fn opened(&self) -> Result<&Open, JsValue> {
        self.open
            .as_deref()
            .ok_or_else(|| error("Locked", "the vault is locked"))
    }
}

/// Whether the bundle `received_json` is `"older"` than, the `"same"` as or
/// `"newer"` than `known_json`, the last one this client accepted, or a
/// `"fork"`: another bundle of the same generation. Refuse an older one, ask the
/// user about a fork, and adopt a newer one only once `Vault.unlock` has opened
/// it: nothing is authenticated here.
#[wasm_bindgen(js_name = compareBundles)]
pub fn compare_account_bundles(
    known_json: &JsString,
    received_json: &JsString,
) -> Result<String, JsValue> {
    let known: AccountBundle = parse_json(known_json, MAX_SMALL_JSON, "known account bundle")?;
    let received: AccountBundle =
        parse_json(received_json, MAX_SMALL_JSON, "received account bundle")?;
    let age = compare_bundles(&known, &received).map_err(core_error)?;
    Ok(match age {
        BundleAge::Older => "older",
        BundleAge::Same => "same",
        BundleAge::Newer => "newer",
        BundleAge::Fork => "fork",
    }
    .to_owned())
}

// ---------------------------------------------------------------------------
// Passwords
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordOptionsJson {
    length: usize,
    lower: bool,
    upper: bool,
    digits: bool,
    symbols: bool,
    avoid_ambiguous: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PassphraseOptionsJson {
    words: usize,
    separator: String,
    capitalize: bool,
    include_number: bool,
}

/// `opts_json`: `{"length","lower","upper","digits","symbols","avoid_ambiguous"}`.
#[wasm_bindgen(js_name = generatePassword)]
pub fn generate_password(opts_json: &JsString) -> Result<JsString, JsValue> {
    scrubbed(|| -> Result<JsString, JsValue> {
        let o: PasswordOptionsJson = parse_json(opts_json, MAX_SMALL_JSON, "password options")?;
        let password = generator::generate_password(&PasswordOptions {
            length: o.length,
            lower: o.lower,
            upper: o.upper,
            digits: o.digits,
            symbols: o.symbols,
            avoid_ambiguous: o.avoid_ambiguous,
        })
        .map_err(core_error)?;
        Ok(JsString::from(password.as_str()))
    })
}

/// `opts_json`: `{"words","separator","capitalize","include_number"}`.
#[wasm_bindgen(js_name = generatePassphrase)]
pub fn generate_passphrase(opts_json: &JsString) -> Result<JsString, JsValue> {
    scrubbed(|| -> Result<JsString, JsValue> {
        let o: PassphraseOptionsJson = parse_json(opts_json, MAX_SMALL_JSON, "passphrase options")?;
        let phrase = generator::generate_passphrase(&PassphraseOptions {
            words: o.words,
            separator: o.separator,
            capitalize: o.capitalize,
            include_number: o.include_number,
        })
        .map_err(core_error)?;
        Ok(JsString::from(phrase.as_str()))
    })
}

/// 0 (very weak) to 4 (very strong).
#[wasm_bindgen(js_name = scorePassword)]
pub fn score_password(password: &JsString) -> Result<u8, JsValue> {
    scrubbed(|| -> Result<u8, JsValue> {
        let password = secret(password, MAX_PASSWORD, "password")?;
        Ok(generator::score_password(&password))
    })
}

/// `{"prefix","suffix"}`: send only the prefix; the suffix is secret.
#[wasm_bindgen(js_name = hibpPrefixSuffix)]
pub fn hibp_prefix_suffix(password: &JsString) -> Result<JsString, JsValue> {
    scrubbed(|| -> Result<JsString, JsValue> {
        #[derive(Serialize)]
        struct Split<'a> {
            prefix: &'a str,
            suffix: &'a str,
        }
        let password = secret(password, MAX_PASSWORD, "password")?;
        let (prefix, suffix) = generator::hibp_prefix_suffix(&password);
        json_string(&Split {
            prefix: &prefix,
            suffix: &suffix,
        })
    })
}

/// How often the password of `suffix` appears in breaches, from the body of
/// the range response. Fails on a body that is not one.
#[wasm_bindgen(js_name = hibpCount)]
pub fn hibp_count(body: &JsString, suffix: &JsString) -> Result<f64, JsValue> {
    scrubbed(|| -> Result<f64, JsValue> {
        let body = text(body, MAX_HIBP_BODY, "response body")?;
        let suffix = secret(suffix, MAX_SMALL_JSON, "hash suffix")?;
        let count = generator::hibp_count(&body, &suffix).map_err(core_error)?;
        // Exact up to 2^53, far beyond any breach count.
        Ok(count as f64)
    })
}

// ---------------------------------------------------------------------------
// Import
// ---------------------------------------------------------------------------

fn import_json(result: Result<ImportResult, CoreError>) -> Result<JsString, JsValue> {
    #[derive(Serialize)]
    struct Imported<'a> {
        items: &'a [Item],
        warnings: &'a [String],
    }
    let result = result.map_err(core_error)?;
    json_string(&Imported {
        items: &result.items,
        warnings: &result.warnings,
    })
}

/// Reads an export of another password manager. `format` is one of
/// `bitwarden-json`, `bitwarden-csv`, `chrome-csv`, `firefox-csv`,
/// `1password-csv`, `keepass-xml`, `keepass-csv`. Returns
/// `{"items":[..],"warnings":[..]}` (secret).
#[wasm_bindgen(js_name = importData)]
pub fn import_data(
    format: &JsString,
    data: &Uint8Array,
    now_ms: &Number,
) -> Result<JsString, JsValue> {
    scrubbed(|| -> Result<JsString, JsValue> {
        let format = match text(format, MAX_SMALL_JSON, "format")?.as_str() {
            "bitwarden-json" => ImportFormat::BitwardenJson,
            "bitwarden-csv" => ImportFormat::BitwardenCsv,
            "chrome-csv" => ImportFormat::ChromeCsv,
            "firefox-csv" => ImportFormat::FirefoxCsv,
            "1password-csv" => ImportFormat::OnePasswordCsv,
            "keepass-xml" => ImportFormat::KeePassXml,
            "keepass-csv" => ImportFormat::KeePassCsv,
            _ => return Err(error("Malformed", "unknown import format")),
        };
        let now_ms = millis(now_ms)?;
        let data: Zeroizing<Vec<u8>> = bytes(data, MAX_INPUT_BYTES)?;
        import_json(import::import(format, &data, now_ms))
    })
}

/// Decrypts and imports a Sanctum v1 export. Same result as `importData`.
#[wasm_bindgen(js_name = importSanctumV1)]
pub fn import_sanctum_v1(
    data: &Uint8Array,
    password: &JsString,
    now_ms: &Number,
) -> Result<JsString, JsValue> {
    scrubbed(|| -> Result<JsString, JsValue> {
        let password = secret(password, MAX_PASSWORD, "password")?;
        let now_ms = millis(now_ms)?;
        let data = bytes(data, MAX_INPUT_BYTES)?;
        import_json(import::import_sanctum_v1(&data, &password, now_ms))
    })
}

// ---------------------------------------------------------------------------
// Pairing
// ---------------------------------------------------------------------------

/// Reads the text of a pairing QR code to
/// `{"v","addr","inviter_fp","token","account_id","expires_ms"}`. The token is
/// a secret for as long as the offer lives.
#[wasm_bindgen(js_name = parseOffer)]
pub fn parse_offer(uri: &JsString) -> Result<JsString, JsValue> {
    scrubbed(|| -> Result<JsString, JsValue> {
        let uri = secret(uri, MAX_SMALL_JSON, "pairing link")?;
        let offer = pairing::parse_offer(&uri).map_err(core_error)?;
        json_string(&offer)
    })
}
