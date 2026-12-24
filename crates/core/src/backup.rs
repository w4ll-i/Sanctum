//! Backup files: the whole vault in one JSON document, encrypted under a
//! password of its own, or plain.
//!
//! ```text
//! encrypted: {"format":"sanctum-backup","version":1,"encrypted":true,"salt","kdf","data"}
//! plain:     {"format":"sanctum-backup","version":1,"encrypted":false,"items":[Item, ...]}
//!
//! key  = HKDF(Argon2id(password, salt, kdf), "sanctum/v2/backup")
//! data = seal(key, plain form as JSON, aad)
//! aad  = "sanctum-backup" || version (u32 BE) || salt (32) || m_kib || t || p   (u32 BE each)
//! ```
//!
//! So everything outside `data` is authenticated. `salt` and `data` are
//! URL-safe base64 without padding. The password is independent of the master
//! password, and the file depends on nothing else: it restores on any device.
//!
//! Items keep their ids and dates: what to do with an id that already exists is
//! up to the caller that restores them.
//!
//! # Limits
//!
//! The limits of the [imports](crate::import) apply: [`MAX_INPUT_BYTES`] for the
//! file, [`MAX_ITEMS`] items, [`MAX_PER_ITEM`] URLs, custom fields or old
//! passwords in one item, [`MAX_ITEM_PLAINTEXT_BYTES`] for an item. They are
//! checked when writing too, so that a backup that was written can be read. A
//! backup is read as a whole or not at all: no item is skipped.
//!
//! Unknown fields are refused, and so is any other `version`.

use std::collections::HashSet;
use std::fmt;

use serde::de::{SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use zeroize::Zeroizing;

use crate::account::random_salt;
use crate::aead::{open, seal, OVERHEAD};
use crate::import::{
    check_size, import_error, json_error, too_large_item, too_many_items, MAX_INPUT_BYTES,
    MAX_ITEMS, MAX_NESTED_TOTAL, MAX_PER_ITEM,
};
use crate::kdf::{derive_master_key, hkdf32, KdfParams};
use crate::vault::envelope::json_size;
use crate::vault::{Icon, Item, ItemKind, MAX_CUSTOM_ICON_BYTES, MAX_ITEM_PLAINTEXT_BYTES};
use crate::{CoreError, SecretKey32};

const FORMAT: &str = "sanctum-backup";
const VERSION: u32 = 1;
/// HKDF `info` deriving the key of an encrypted backup.
const KEY_INFO: &[u8] = b"sanctum/v2/backup";
/// Room for everything around the base64 text of `data`.
const HEADER_ROOM: usize = 512;
/// Most commas outside strings, most lists and objects, and how deep they nest.
///
/// The content of an item's `kind` is held in memory before its fields are
/// checked, at many times its size in the file, so [`read`] counts first. The
/// other limits leave a backup under 5 million commas and 2 million lists and
/// objects; the deepest are the URLs, a custom field and a custom icon, at 5.
const MAX_SEPARATORS: usize = 8_000_000;
const MAX_CONTAINERS: usize = 2_000_000;
const MAX_NESTING: usize = 5;

/// What [`read`] found.
#[derive(Debug)]
pub enum Backup {
    /// The items, folders included, with their original ids.
    Items(Vec<Item>),
    /// The backup is encrypted and no password was given: ask for one.
    PasswordRequired,
}

/// Writes an unencrypted backup. **Every secret in it is readable.**
///
/// # Errors
///
/// [`CoreError::Malformed`] if the items are over a limit (see the module
/// documentation), or two of them have the same id or one the nil id.
pub fn write_plain(items: &[Item]) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    check_items(items)?;
    let document = PlainOut {
        format: FORMAT,
        version: VERSION,
        encrypted: false,
        items,
    };
    let size = json_size(&document)?;
    if size > MAX_INPUT_BYTES {
        return Err(too_large_vault());
    }
    // Allocated once: growing would leave unwiped copies behind.
    let mut json = Zeroizing::new(Vec::with_capacity(size));
    serde_json::to_writer(&mut *json, &document)
        .map_err(|_| CoreError::Malformed("backup cannot be serialized".into()))?;
    Ok(json)
}

/// Writes a backup encrypted under `password`, with a new random salt.
///
/// # Errors
///
/// - [`CoreError::Malformed`] as for [`write_plain`].
/// - [`CoreError::WeakKdfParams`] if `kdf` is outside
///   [`KdfParams::MIN`]..=[`KdfParams::MAX`].
///
/// # Panics
///
/// Panics if the OS random number generator is unavailable.
pub fn write_encrypted(
    items: &[Item],
    password: &str,
    kdf: KdfParams,
) -> Result<Vec<u8>, CoreError> {
    kdf.validate()?;
    let plain = write_plain(items)?;
    if (plain.len() + OVERHEAD).div_ceil(3) * 4 + HEADER_ROOM > MAX_INPUT_BYTES {
        return Err(too_large_vault());
    }
    let salt = random_salt();
    let key = derive_key(password, &salt, &kdf)?;
    let document = Encrypted {
        format: FORMAT.into(),
        version: VERSION,
        encrypted: true,
        salt,
        kdf,
        data: seal(&key, &plain, &aad(&salt, &kdf)),
    };
    serde_json::to_vec(&document)
        .map_err(|_| CoreError::Malformed("backup cannot be serialized".into()))
}

/// Reads a backup of either kind. `password` is only used if it is encrypted.
///
/// # Errors
///
/// - [`CoreError::Import`] if `data` is not a Sanctum backup, or one of a version
///   that this software does not know.
/// - [`CoreError::WeakKdfParams`] if its KDF parameters are outside the accepted
///   range; checked before anything is derived.
/// - [`CoreError::WrongPassword`] if the password is wrong or the file was
///   altered: the two cannot be told apart.
/// - [`CoreError::Malformed`] if it is over a limit, or two items have the same
///   id or one the nil id.
pub fn read(data: &[u8], password: Option<&str>) -> Result<Backup, CoreError> {
    check_size(data)?;
    if !read_header(data)? {
        return read_plain(data).map(Backup::Items);
    }
    let file: Encrypted = serde_json::from_slice(data).map_err(|e| json_error(&e))?;
    file.kdf.validate()?;
    let Some(password) = password else {
        return Ok(Backup::PasswordRequired);
    };
    let key = derive_key(password, &file.salt, &file.kdf)?;
    let plain = open(&key, &file.data, &aad(&file.salt, &file.kdf)).map_err(|e| match e {
        CoreError::Decrypt => CoreError::WrongPassword,
        other => other,
    })?;
    if read_header(&plain)? {
        return Err(import_error("a backup inside another one"));
    }
    read_plain(&plain).map(Backup::Items)
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

/// What every version has. Other fields are ignored here, so that a newer
/// version is reported as such.
#[derive(Deserialize)]
struct Header {
    format: Option<String>,
    version: Option<u64>,
}

/// Read once the version is known.
#[derive(Deserialize)]
struct Kind {
    encrypted: Option<bool>,
}

#[derive(Serialize)]
struct PlainOut<'a> {
    format: &'static str,
    version: u32,
    encrypted: bool,
    items: &'a [Item],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlainIn {
    #[serde(rename = "format")]
    _format: String,
    #[serde(rename = "version")]
    _version: u32,
    #[serde(rename = "encrypted")]
    _encrypted: bool,
    items: Items,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Encrypted {
    format: String,
    version: u32,
    encrypted: bool,
    #[serde(with = "crate::encoding::base64_array")]
    salt: [u8; 32],
    kdf: KdfParams,
    #[serde(with = "crate::encoding::base64_bytes")]
    data: Vec<u8>,
}

/// Reading stops one item after [`MAX_ITEMS`].
struct Items {
    list: Vec<Item>,
    overflow: bool,
}

impl<'de> Deserialize<'de> for Items {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ItemsVisitor;

        impl<'de> Visitor<'de> for ItemsVisitor {
            type Value = Items;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an array of items")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Items, A::Error> {
                let mut list = Vec::new();
                while let Some(item) = seq.next_element::<Item>()? {
                    if list.len() == MAX_ITEMS {
                        while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                        return Ok(Items {
                            list,
                            overflow: true,
                        });
                    }
                    list.push(item);
                }
                Ok(Items {
                    list,
                    overflow: false,
                })
            }
        }

        deserializer.deserialize_seq(ItemsVisitor)
    }
}

/// Checks that `data` is a backup of the known version; whether it is encrypted.
fn read_header(data: &[u8]) -> Result<bool, CoreError> {
    let header: Header = serde_json::from_slice(data).map_err(|e| json_error(&e))?;
    if header.format.as_deref() != Some(FORMAT) {
        return Err(import_error("not a Sanctum backup"));
    }
    match header.version {
        Some(version) if version == u64::from(VERSION) => {}
        Some(version) => {
            return Err(import_error(format!(
                "backup version {version} is not supported by this version of Sanctum"
            )))
        }
        None => return Err(import_error("incomplete backup header")),
    }
    let kind: Kind = serde_json::from_slice(data).map_err(|e| json_error(&e))?;
    kind.encrypted
        .ok_or_else(|| import_error("incomplete backup header"))
}

fn read_plain(data: &[u8]) -> Result<Vec<Item>, CoreError> {
    check_shape(data)?;
    let PlainIn { items, .. } = serde_json::from_slice(data).map_err(|e| json_error(&e))?;
    if items.overflow {
        return Err(too_many_items());
    }
    check_items(&items.list)?;
    Ok(items.list)
}

/// Bounds what parsing `data` can take in memory, without parsing it.
fn check_shape(data: &[u8]) -> Result<(), CoreError> {
    let refuse = |why: &str| Err(CoreError::Malformed(format!("import file {why}")));
    let (mut separators, mut containers, mut depth) = (0, 0, 0usize);
    let (mut in_string, mut escaped) = (false, false);
    for byte in data {
        match byte {
            _ if escaped => escaped = false,
            b'\\' if in_string => escaped = true,
            b'"' => in_string = !in_string,
            _ if in_string => {}
            b',' => separators += 1,
            b'[' | b'{' => {
                containers += 1;
                depth += 1;
                if depth > MAX_NESTING {
                    return refuse("is nested too deeply");
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    if separators > MAX_SEPARATORS || containers > MAX_CONTAINERS {
        return refuse("holds too many JSON values");
    }
    Ok(())
}

/// The rules shared by the writer and the reader.
fn check_items(items: &[Item]) -> Result<(), CoreError> {
    if items.len() > MAX_ITEMS {
        return Err(too_many_items());
    }
    let mut ids = HashSet::with_capacity(items.len());
    let mut nested = [0usize; 3];
    for item in items {
        if item.id.is_nil() || !ids.insert(item.id) {
            return Err(CoreError::Malformed(
                "backup holds a missing or repeated item id".into(),
            ));
        }
        let uris = match &item.kind {
            ItemKind::Login(login) => login.uris.len(),
            _ => 0,
        };
        let sizes = [uris, item.custom_fields.len(), item.password_history.len()];
        for (total, size) in nested.iter_mut().zip(sizes) {
            *total += size;
            if size > MAX_PER_ITEM || *total > MAX_NESTED_TOTAL {
                return Err(too_large_item());
            }
        }
        let icon_fits = match &item.icon {
            Some(Icon::Custom { data, .. }) => data.len() <= MAX_CUSTOM_ICON_BYTES,
            _ => true,
        };
        if !icon_fits || json_size(item)? > MAX_ITEM_PLAINTEXT_BYTES {
            return Err(CoreError::Malformed(
                "backup holds an item that is too large".into(),
            ));
        }
    }
    Ok(())
}

fn too_large_vault() -> CoreError {
    CoreError::Malformed("the vault is too large for a backup file (64 MiB)".into())
}

fn derive_key(password: &str, salt: &[u8; 32], kdf: &KdfParams) -> Result<SecretKey32, CoreError> {
    let master = derive_master_key(password, salt, kdf)?;
    Ok(hkdf32(master.expose(), KEY_INFO))
}

/// See the module documentation. No label: the key is used for nothing else.
fn aad(salt: &[u8; 32], kdf: &KdfParams) -> Vec<u8> {
    [
        FORMAT.as_bytes(),
        &VERSION.to_be_bytes(),
        salt,
        &kdf.m_kib.to_be_bytes(),
        &kdf.t.to_be_bytes(),
        &kdf.p.to_be_bytes(),
    ]
    .concat()
}

#[cfg(test)]
mod tests {
    use super::check_shape;

    #[test]
    fn brackets_in_strings_do_not_count() {
        assert!(check_shape(br#"[[[[["[[{\"[{\\"]]]],[{}]]"#).is_ok());
        assert!(check_shape(br#"["\\",[[[[[]]]]]]"#).is_err());
        // Not JSON: left to the parser.
        assert!(check_shape(br#"]]}} "unfinished \"#).is_ok());
    }
}
