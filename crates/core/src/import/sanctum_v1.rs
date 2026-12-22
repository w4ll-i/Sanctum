//! Sanctum v1 export: the encrypted vault as `GET /api/vault/export` returns it.
//!
//! The format is fixed by `frontend/src/crypto/vault.js`, not by v2's rules:
//! Argon2id, then HKDF-SHA-256, then AES-256-GCM with `iv(12) || ciphertext` in
//! base64. The key-derivation parameters come from the file, so they are
//! bounded before anything is derived.

use aes_gcm::{AeadInOut, Aes256Gcm, KeyInit, Tag};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use hkdf::Hkdf;
use serde::Deserialize;
use serde_json::{Map, Number, Value};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::vault::{CardData, CustomField, IdentityData, ItemKind, LoginData};
use crate::{CoreError, SecretKey32};

use super::bitwarden::Bounded;
use super::{
    drain_unknown, import_error, item_name, json_error, take_array, take_object, take_text,
    too_many_items, Builder, NewItem,
};

// v1 defaults are 3 iterations, 64 MiB, 4 lanes. Ceilings are four times that.
const MAX_ITERATIONS: u32 = 4 * 3;
const MAX_MEMORY_KIB: u32 = 4 * 65_536;
const MAX_PARALLELISM: u32 = 4 * 4;
/// v1 wrote 32 bytes; its server required at least 16.
const SALT_LEN: std::ops::RangeInclusive<usize> = 16..=64;

const IV_LEN: usize = 12;
const TAG_LEN: usize = 16;
const KEY_LEN: usize = 32;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Export {
    version: u64,
    kdf_params: KdfParamsV1,
    protected_symmetric_key: String,
    items: Bounded<Row>,
}

#[derive(Deserialize)]
struct KdfParamsV1 {
    algorithm: String,
    iterations: Number,
    memory: Number,
    parallelism: Number,
    salt: String,
}

#[derive(Deserialize)]
struct Row {
    #[serde(default, rename = "type")]
    kind: Value,
    #[serde(default)]
    encrypted_data: Value,
}

struct Kdf {
    params: Params,
    salt: Vec<u8>,
}

impl Kdf {
    fn check(raw: &KdfParamsV1) -> Result<Self, CoreError> {
        let bad = || CoreError::Malformed("unacceptable key derivation parameters".into());
        let bounded = |value: &Number, max: u32| {
            value
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .filter(|v| (1..=max).contains(v))
                .ok_or_else(bad)
        };
        if raw.algorithm != "argon2id" {
            return Err(bad());
        }
        let t = bounded(&raw.iterations, MAX_ITERATIONS)?;
        let m = bounded(&raw.memory, MAX_MEMORY_KIB)?;
        let p = bounded(&raw.parallelism, MAX_PARALLELISM)?;
        // Argon2 itself rejects less than 8 KiB per lane.
        let params = Params::new(m, t, p, Some(KEY_LEN)).map_err(|_| bad())?;
        let salt = decode_hex(&raw.salt)
            .filter(|s| SALT_LEN.contains(&s.len()))
            .ok_or_else(bad)?;
        Ok(Self { params, salt })
    }

    /// The key that unwraps the symmetric key.
    fn vault_key(self, password: &str) -> Result<SecretKey32, CoreError> {
        let failed = || CoreError::Malformed("key derivation failed".into());
        let block_count = self.params.block_count();
        let mut memory: Zeroizing<Vec<Block>> = Zeroizing::new(Vec::new());
        memory
            .try_reserve_exact(block_count)
            .map_err(|_| CoreError::Malformed("not enough memory for key derivation".into()))?;
        memory.resize(block_count, Block::new());

        let mut master = SecretKey32::zeroed();
        Argon2::new(Algorithm::Argon2id, Version::V0x13, self.params)
            .hash_password_into_with_memory(
                password.as_bytes(),
                &self.salt,
                master.as_mut_bytes(),
                memory.as_mut_slice(),
            )
            .map_err(|_| failed())?;

        let mut key = SecretKey32::zeroed();
        Hkdf::<Sha256>::new(Some(b"sanctum-v1-vault-key"), master.expose())
            .expand(b"vault", key.as_mut_bytes())
            .map_err(|_| failed())?;
        Ok(key)
    }
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let digit = |b: u8| char::from(b).to_digit(16);
    if !text.len().is_multiple_of(2) || text.len() > 2 * SALT_LEN.end() {
        return None;
    }
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::try_from(digit(pair[0])? * 16 + digit(pair[1])?).ok())
        .collect()
}

/// Opens `iv || ciphertext || tag`. `None` if it is too short or not authentic.
fn open(key: &SecretKey32, blob: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (iv, rest) = blob.split_first_chunk::<IV_LEN>()?;
    let (ciphertext, tag) = rest.split_last_chunk::<TAG_LEN>()?;
    let mut plaintext = Zeroizing::new(ciphertext.to_vec());
    Aes256Gcm::new(key.expose().into())
        .decrypt_inout_detached(
            &(*iv).into(),
            &[],
            plaintext.as_mut_slice().into(),
            &Tag::from(*tag),
        )
        .ok()?;
    Some(plaintext)
}

pub(super) fn import(
    export_json: &[u8],
    password: &str,
    vault: &mut Builder,
) -> Result<(), CoreError> {
    let export: Export = serde_json::from_slice(export_json).map_err(|e| json_error(&e))?;
    if export.version != 1 {
        return Err(import_error("unsupported Sanctum export version"));
    }
    if export.items.overflow {
        return Err(too_many_items());
    }
    let kdf = Kdf::check(&export.kdf_params)?;
    let protected = STANDARD
        .decode(&export.protected_symmetric_key)
        .ok()
        .filter(|blob| blob.len() == IV_LEN + KEY_LEN + TAG_LEN)
        .ok_or_else(|| CoreError::Malformed("invalid protected symmetric key".into()))?;

    // A wrong password shows only here, as an authentication failure.
    let raw_key = open(&kdf.vault_key(password)?, &protected).ok_or(CoreError::WrongPassword)?;
    let mut key = SecretKey32::zeroed();
    key.as_mut_bytes().copy_from_slice(&raw_key);

    for (number, row) in (1usize..).zip(export.items.list) {
        let plaintext = row
            .encrypted_data
            .as_str()
            .and_then(|text| STANDARD.decode(text).ok())
            .and_then(|blob| open(&key, &blob));
        let Some(plaintext) = plaintext else {
            vault.warn(format!("item {number}: could not be decrypted, skipped"));
            continue;
        };
        let Ok(Value::Object(map)) = serde_json::from_slice(&plaintext) else {
            vault.warn(format!("item {number}: unreadable content, skipped"));
            continue;
        };
        let item = convert(number, map, row.kind.as_str().unwrap_or(""), vault);
        vault.add(item)?;
    }
    Ok(())
}

fn convert(
    number: usize,
    mut map: Map<String, Value>,
    row_kind: &str,
    vault: &mut Builder,
) -> NewItem {
    let inner_kind = take_text(&mut map, "type");
    let name = take_text(&mut map, "name");
    let favorite = take_text(&mut map, "favorite") == "true";
    let mut data = take_object(&mut map, "data");
    let mut notes = take_text(&mut data, "notes");
    let content = take_text(&mut data, "content");
    if !content.is_empty() {
        if !notes.is_empty() {
            notes.push('\n');
        }
        notes.push_str(&content);
    }
    let custom_fields = custom_fields(take_array(&mut data, "customFields"));
    let mut url = String::new();
    let mut username = String::new();

    // The encrypted type is authenticated; the row's is only a fallback.
    let kind = if inner_kind.is_empty() {
        row_kind
    } else {
        &inner_kind
    };
    let kind = match kind {
        "login" => {
            let uris: Vec<String> = take_array(&mut data, "uris")
                .into_iter()
                .filter_map(|v| match v {
                    Value::String(uri) if !uri.is_empty() => Some(uri),
                    _ => None,
                })
                .collect();
            username = take_text(&mut data, "username");
            url = uris.first().cloned().unwrap_or_default();
            ItemKind::Login(LoginData {
                username: username.clone(),
                password: take_text(&mut data, "password"),
                uris,
                totp: None,
            })
        }
        "note" => ItemKind::SecureNote,
        "card" => {
            let expiry = take_text(&mut data, "expiry");
            let (month, year) = expiry.split_once('/').unwrap_or((&expiry, ""));
            ItemKind::Card(CardData {
                holder: take_text(&mut data, "holderName"),
                number: take_text(&mut data, "number"),
                exp_month: month.trim().to_owned(),
                exp_year: year.trim().to_owned(),
                cvv: take_text(&mut data, "cvv"),
                brand: String::new(),
            })
        }
        "identity" => {
            let mut text = |key: &str| take_text(&mut data, key);
            let street = text("address");
            let town = [text("postalCode"), text("city")].join(" ");
            let country = text("country");
            let address: Vec<&str> = [street.as_str(), town.trim(), country.as_str()]
                .into_iter()
                .filter(|line| !line.is_empty())
                .collect();
            ItemKind::Identity(IdentityData {
                title: String::new(),
                first_name: text("firstName"),
                last_name: text("lastName"),
                email: text("email"),
                phone: text("phone"),
                address: address.join("\n"),
            })
        }
        _ => {
            vault.warn(format!(
                "item {number}: unknown type, imported as a secure note"
            ));
            ItemKind::SecureNote
        }
    };
    drain_unknown(data, &[], vault);
    drain_unknown(map, &["id", "createdAt", "updatedAt"], vault);

    let mut item = NewItem::new(kind, item_name(name, &url, &username));
    item.favorite = favorite;
    item.notes = notes;
    item.custom_fields = custom_fields;
    item
}

/// v1 field types: `text`, `password`, `boolean`.
fn custom_fields(values: Vec<Value>) -> Vec<CustomField> {
    let mut fields = Vec::new();
    for value in values {
        let Value::Object(mut field) = value else {
            continue;
        };
        let hidden = take_text(&mut field, "type") == "password";
        let name = take_text(&mut field, "name");
        let value = take_text(&mut field, "value");
        if !name.is_empty() || !value.is_empty() {
            fields.push(CustomField {
                name,
                value,
                hidden,
            });
        }
    }
    fields
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(memory: u32, iterations: u32, parallelism: u32) -> KdfParamsV1 {
        KdfParamsV1 {
            algorithm: "argon2id".into(),
            iterations: iterations.into(),
            memory: memory.into(),
            parallelism: parallelism.into(),
            salt: "ab".repeat(32),
        }
    }

    #[test]
    fn four_times_the_v1_defaults_is_the_ceiling() {
        assert!(Kdf::check(&params(65_536, 3, 4)).is_ok());
        assert!(Kdf::check(&params(262_144, 12, 16)).is_ok());
        for (m, t, p) in [(262_145, 12, 16), (262_144, 13, 16), (262_144, 12, 17)] {
            assert!(Kdf::check(&params(m, t, p)).is_err(), "{m} {t} {p}");
        }
    }
}
