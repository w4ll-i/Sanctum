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
use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Number, Value};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::vault::{CardData, CustomField, IdentityData, ItemKind, LoginData};
use crate::{CoreError, SecretKey32};

use super::json::{self, leftovers, object, take_array, take_object, take_text, Shape};
use super::{
    import_error, item_name, json_error, too_many_items, Builder, NewItem, MAX_ITEMS, MAX_PER_ITEM,
};

use Shape::{List, Object, Skip, Text};

const FIELD: Shape = Object(&[("name", Text), ("value", Text), ("type", Text)]);
const DATA: Shape = Object(&[
    ("username", Text),
    ("password", Text),
    ("uris", List(&Text, MAX_PER_ITEM)),
    ("notes", Text),
    ("content", Text),
    ("customFields", List(&FIELD, MAX_PER_ITEM)),
    ("holderName", Text),
    ("number", Text),
    ("expiry", Text),
    ("cvv", Text),
    ("firstName", Text),
    ("lastName", Text),
    ("email", Text),
    ("phone", Text),
    ("address", Text),
    ("city", Text),
    ("postalCode", Text),
    ("country", Text),
]);
const ITEM: Shape = Object(&[
    ("type", Text),
    ("name", Text),
    ("favorite", Text),
    ("data", DATA),
    ("id", Skip),
    ("createdAt", Skip),
    ("updatedAt", Skip),
]);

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
    items: Rows,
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
    kind: StringOnly,
    #[serde(default)]
    encrypted_data: StringOnly,
}

/// At most [`MAX_ITEMS`] rows are stored; `overflow` says there were more.
struct Rows {
    list: Vec<Row>,
    overflow: bool,
}

impl<'de> Deserialize<'de> for Rows {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RowsVisitor;

        impl<'de> Visitor<'de> for RowsVisitor {
            type Value = Rows;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an array of items")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Rows, A::Error> {
                let mut list = Vec::new();
                while list.len() < MAX_ITEMS {
                    match seq.next_element()? {
                        Some(row) => list.push(row),
                        None => {
                            return Ok(Rows {
                                list,
                                overflow: false,
                            })
                        }
                    }
                }
                let mut overflow = false;
                while seq.next_element::<IgnoredAny>()?.is_some() {
                    overflow = true;
                }
                Ok(Rows { list, overflow })
            }
        }

        deserializer.deserialize_seq(RowsVisitor)
    }
}

/// A string, or nothing: anything else is read without being kept.
#[derive(Default)]
struct StringOnly(Option<String>);

impl<'de> Deserialize<'de> for StringOnly {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StringVisitor;

        impl<'de> Visitor<'de> for StringVisitor {
            type Value = StringOnly;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a value")
            }
            fn visit_str<E>(self, v: &str) -> Result<StringOnly, E> {
                Ok(StringOnly(Some(v.to_owned())))
            }
            fn visit_bool<E>(self, _: bool) -> Result<StringOnly, E> {
                Ok(StringOnly(None))
            }
            fn visit_i64<E>(self, _: i64) -> Result<StringOnly, E> {
                Ok(StringOnly(None))
            }
            fn visit_u64<E>(self, _: u64) -> Result<StringOnly, E> {
                Ok(StringOnly(None))
            }
            fn visit_f64<E>(self, _: f64) -> Result<StringOnly, E> {
                Ok(StringOnly(None))
            }
            fn visit_unit<E>(self) -> Result<StringOnly, E> {
                Ok(StringOnly(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<StringOnly, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(StringOnly(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<StringOnly, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(StringOnly(None))
            }
        }

        deserializer.deserialize_any(StringVisitor)
    }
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
            .0
            .as_deref()
            .and_then(|text| STANDARD.decode(text).ok())
            .and_then(|blob| open(&key, &blob));
        let Some(plaintext) = plaintext else {
            vault.warn(format!("item {number}: could not be decrypted, skipped"));
            continue;
        };
        let map = match json::read(&plaintext, &ITEM, vault) {
            Ok(Value::Object(map)) => map,
            Err(error @ CoreError::Malformed(_)) => return Err(error),
            _ => {
                vault.warn(format!("item {number}: unreadable content, skipped"));
                continue;
            }
        };
        let item = convert(number, map, row.kind.0.as_deref().unwrap_or(""), vault);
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
    let inner_kind = take_text(&mut map, "type", vault);
    let name = take_text(&mut map, "name", vault);
    let favorite = take_text(&mut map, "favorite", vault) == "true";
    let mut data = take_object(&mut map, "data", vault);
    let mut notes = take_text(&mut data, "notes", vault);
    let content = take_text(&mut data, "content", vault);
    if !content.is_empty() {
        if !notes.is_empty() {
            notes.push('\n');
        }
        notes.push_str(&content);
    }
    let custom_fields = take_array(&mut data, "customFields", vault);
    let custom_fields = fields_of(custom_fields, vault);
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
            let mut uris = Vec::new();
            for value in take_array(&mut data, "uris", vault) {
                match value {
                    Value::String(uri) if !uri.is_empty() => uris.push(uri),
                    Value::String(_) | Value::Null => {}
                    _ => vault.tally("values of an unexpected type not imported", 1),
                }
            }
            username = take_text(&mut data, "username", vault);
            url = uris.first().cloned().unwrap_or_default();
            ItemKind::Login(LoginData {
                username: username.clone(),
                password: take_text(&mut data, "password", vault),
                uris,
                totp: None,
            })
        }
        "note" => ItemKind::SecureNote,
        "card" => {
            let expiry = take_text(&mut data, "expiry", vault);
            let (month, year) = expiry.split_once('/').unwrap_or((&expiry, ""));
            ItemKind::Card(CardData {
                holder: take_text(&mut data, "holderName", vault),
                number: take_text(&mut data, "number", vault),
                exp_month: month.trim().to_owned(),
                exp_year: year.trim().to_owned(),
                cvv: take_text(&mut data, "cvv", vault),
                brand: String::new(),
            })
        }
        "identity" => {
            let mut text = |key: &str| take_text(&mut data, key, vault);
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
    leftovers(
        data,
        "values that do not fit the item type not imported",
        vault,
    );

    let mut item = NewItem::new(kind, item_name(name, &url, &username));
    item.favorite = favorite;
    item.notes = notes;
    item.custom_fields = custom_fields;
    item
}

/// v1 field types: `text`, `password`, `boolean`.
fn fields_of(values: Vec<Value>, vault: &mut Builder) -> Vec<CustomField> {
    let mut fields = Vec::new();
    for value in values {
        let Some(mut field) = object(value, vault) else {
            continue;
        };
        let hidden = take_text(&mut field, "type", vault) == "password";
        let name = take_text(&mut field, "name", vault);
        let value = take_text(&mut field, "value", vault);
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
