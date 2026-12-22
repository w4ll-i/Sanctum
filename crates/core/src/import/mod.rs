//! Import from other password managers, and from Sanctum v1.
//!
//! Every input is untrusted: it is limited to [`MAX_INPUT_BYTES`], to
//! [`MAX_ITEMS`] items (folders included), and nothing here touches the network
//! or the file system. Each imported item gets a fresh random id and
//! `created_ms == updated_ms == now_ms`. Folders are returned among the items,
//! as [`ItemKind::Folder`].
//!
//! Warnings name row or item numbers and column or field names, never values.
//!
//! Wiping is best effort, as described in [`crate::vault::model`]: the CSV, XML
//! and JSON parsers keep internal copies that are freed without being zeroed,
//! and the caller still owns `data`.

use std::collections::{HashMap, HashSet};

use serde_json::{Map, Value};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::vault::{CustomField, FolderData, Item, ItemKind};
use crate::CoreError;

mod bitwarden;
mod csv_formats;
mod keepass;
mod sanctum_v1;

/// Largest accepted input: 64 MiB.
pub const MAX_INPUT_BYTES: usize = 64 * 1024 * 1024;
/// Most items (folders included) one import can produce.
pub const MAX_ITEMS: usize = 100_000;
/// Deepest accepted folder path, and XML element nesting.
const MAX_DEPTH: usize = 64;
/// Warnings kept; the rest is only counted.
const MAX_WARNINGS: usize = 100;
/// Longest column or field name repeated in a warning, in characters.
const MAX_NAME_IN_WARNING: usize = 64;

/// The file formats [`import`] reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportFormat {
    /// Unencrypted Bitwarden JSON export.
    BitwardenJson,
    /// Bitwarden CSV export.
    BitwardenCsv,
    /// Chrome or Edge password CSV.
    ChromeCsv,
    /// Firefox password CSV.
    FirefoxCsv,
    /// 1Password CSV export.
    OnePasswordCsv,
    /// KeePass 2.x XML export.
    KeePassXml,
    /// KeePass or KeePassXC CSV export.
    KeePassCsv,
}

/// What an import produced.
#[derive(Debug)]
pub struct ImportResult {
    /// The imported items, folders included.
    pub items: Vec<Item>,
    /// What was skipped or could not be carried over.
    pub warnings: Vec<String>,
}

/// Parses `data` as an export in `format`.
///
/// `now_ms` becomes the creation and update time of every item.
///
/// # Errors
///
/// - [`CoreError::Malformed`] if `data` is larger than [`MAX_INPUT_BYTES`] or
///   holds more than [`MAX_ITEMS`] items.
/// - [`CoreError::Import`] if `data` is not a readable export of that format.
pub fn import(format: ImportFormat, data: &[u8], now_ms: u64) -> Result<ImportResult, CoreError> {
    check_size(data)?;
    let mut vault = Builder::new(now_ms);
    match format {
        ImportFormat::BitwardenJson => bitwarden::import(data, &mut vault)?,
        ImportFormat::BitwardenCsv => {
            csv_formats::import(&csv_formats::BITWARDEN, data, &mut vault)?
        }
        ImportFormat::ChromeCsv => csv_formats::import(&csv_formats::CHROME, data, &mut vault)?,
        ImportFormat::FirefoxCsv => csv_formats::import(&csv_formats::FIREFOX, data, &mut vault)?,
        ImportFormat::OnePasswordCsv => {
            csv_formats::import(&csv_formats::ONEPASSWORD, data, &mut vault)?
        }
        ImportFormat::KeePassXml => keepass::import(data, &mut vault)?,
        ImportFormat::KeePassCsv => csv_formats::import(&csv_formats::KEEPASS, data, &mut vault)?,
    }
    Ok(vault.finish())
}

/// Decrypts and imports a Sanctum v1 export (`GET /api/vault/export`).
///
/// `password` is used byte for byte, as v1 did (no Unicode normalization). Items
/// that cannot be decrypted are skipped with a warning.
///
/// # Errors
///
/// - [`CoreError::WrongPassword`] if the protected key does not open with
///   `password`.
/// - [`CoreError::Malformed`] if the input is too large, holds too many items,
///   or its key-derivation parameters or protected key are not acceptable.
/// - [`CoreError::Import`] if `export_json` is not a v1 export.
pub fn import_sanctum_v1(
    export_json: &[u8],
    password: &str,
    now_ms: u64,
) -> Result<ImportResult, CoreError> {
    check_size(export_json)?;
    let mut vault = Builder::new(now_ms);
    sanctum_v1::import(export_json, password, &mut vault)?;
    Ok(vault.finish())
}

fn check_size(data: &[u8]) -> Result<(), CoreError> {
    if data.len() > MAX_INPUT_BYTES {
        return Err(CoreError::Malformed("import file is too large".into()));
    }
    Ok(())
}

fn import_error(message: impl Into<String>) -> CoreError {
    CoreError::Import(message.into())
}

fn too_many_items() -> CoreError {
    CoreError::Malformed("import file holds too many items".into())
}

/// Position and category only: `serde_json`'s own message can quote the input.
fn json_error(error: &serde_json::Error) -> CoreError {
    import_error(format!(
        "invalid JSON ({:?} error at line {}, column {})",
        error.classify(),
        error.line(),
        error.column()
    ))
}

// ---------------------------------------------------------------------------
// Building the result
// ---------------------------------------------------------------------------

/// An item before it gets its id and timestamps.
struct NewItem {
    kind: ItemKind,
    name: String,
    folder_id: Option<Uuid>,
    favorite: bool,
    notes: String,
    custom_fields: Vec<CustomField>,
}

impl NewItem {
    fn new(kind: ItemKind, name: String) -> Self {
        Self {
            kind,
            name,
            folder_id: None,
            favorite: false,
            notes: String::new(),
            custom_fields: Vec::new(),
        }
    }
}

struct Builder {
    now_ms: u64,
    items: Vec<Item>,
    /// Folders made from paths, by parent and name.
    folders: HashMap<(Option<Uuid>, String), Uuid>,
    warnings: Vec<String>,
    suppressed: usize,
    unknown_fields: HashSet<String>,
}

impl Builder {
    fn new(now_ms: u64) -> Self {
        Self {
            now_ms,
            items: Vec::new(),
            folders: HashMap::new(),
            warnings: Vec::new(),
            suppressed: 0,
            unknown_fields: HashSet::new(),
        }
    }

    fn add(&mut self, new: NewItem) -> Result<Uuid, CoreError> {
        if self.items.len() >= MAX_ITEMS {
            return Err(too_many_items());
        }
        let mut random = [0u8; 16];
        getrandom::fill(&mut random)
            .map_err(|_| import_error("random number generator unavailable"))?;
        let id = uuid::Builder::from_random_bytes(random).into_uuid();
        self.items.push(Item {
            id,
            kind: new.kind,
            name: new.name,
            folder_id: new.folder_id,
            favorite: new.favorite,
            icon: None,
            notes: new.notes,
            custom_fields: new.custom_fields,
            password_history: Vec::new(),
            created_ms: self.now_ms,
            updated_ms: self.now_ms,
        });
        Ok(id)
    }

    fn add_folder(&mut self, name: String, parent_id: Option<Uuid>) -> Result<Uuid, CoreError> {
        let mut folder = NewItem::new(ItemKind::Folder(FolderData { parent_id }), name);
        folder.folder_id = parent_id;
        self.add(folder)
    }

    /// The folder for a `Parent/Child` path, creating what is missing.
    fn folder_for_path(&mut self, path: &str) -> Result<Option<Uuid>, CoreError> {
        let mut parent = None;
        let segments = path.splitn(MAX_DEPTH, '/').map(str::trim);
        for name in segments.filter(|s| !s.is_empty()) {
            let key = (parent, name.to_owned());
            parent = Some(match self.folders.get(&key) {
                Some(id) => *id,
                None => {
                    let id = self.add_folder(name.to_owned(), parent)?;
                    self.folders.insert(key, id);
                    id
                }
            });
        }
        Ok(parent)
    }

    fn warn(&mut self, message: impl Into<String>) {
        if self.warnings.len() < MAX_WARNINGS {
            self.warnings.push(message.into());
        } else {
            self.suppressed += 1;
        }
    }

    /// Warns once per field name.
    fn unknown_field(&mut self, name: &str) {
        let name = shorten(name);
        if self.unknown_fields.len() < MAX_WARNINGS && self.unknown_fields.insert(name.clone()) {
            self.warn(format!("unknown field {name:?} ignored"));
        }
    }

    fn finish(mut self) -> ImportResult {
        if self.items.is_empty() {
            self.warn("no items found");
        }
        if self.suppressed > 0 {
            let more = self.suppressed;
            self.warnings
                .push(format!("{more} more warnings not shown"));
        }
        ImportResult {
            items: self.items,
            warnings: self.warnings,
        }
    }
}

fn shorten(name: &str) -> String {
    name.chars().take(MAX_NAME_IN_WARNING).collect()
}

/// `name`, or else something to recognise the item by. Never a secret.
fn item_name(name: String, url: &str, username: &str) -> String {
    if !name.trim().is_empty() {
        return name;
    }
    [host(url), username.trim()]
        .into_iter()
        .find(|s| !s.is_empty())
        .unwrap_or("Imported")
        .to_owned()
}

/// The host of a URL, without user info or port.
fn host(url: &str) -> &str {
    let url = url.trim();
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit('@').next().unwrap_or("");
    if host.starts_with('[') {
        host.split_inclusive(']').next().unwrap_or("")
    } else {
        host.split(':').next().unwrap_or("")
    }
}

// ---------------------------------------------------------------------------
// Lenient JSON access. Strings are moved out, not copied.
// ---------------------------------------------------------------------------

/// Removes `key` and returns it as text; empty if absent or not a scalar.
fn take_text(map: &mut Map<String, Value>, key: &str) -> String {
    match map.remove(key) {
        Some(Value::String(text)) => text,
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::Bool(flag)) => flag.to_string(),
        Some(mut other) => {
            wipe(&mut other);
            String::new()
        }
        None => String::new(),
    }
}

fn take_object(map: &mut Map<String, Value>, key: &str) -> Map<String, Value> {
    match map.remove(key) {
        Some(Value::Object(object)) => object,
        Some(mut other) => {
            wipe(&mut other);
            Map::new()
        }
        None => Map::new(),
    }
}

fn take_array(map: &mut Map<String, Value>, key: &str) -> Vec<Value> {
    match map.remove(key) {
        Some(Value::Array(array)) => array,
        Some(mut other) => {
            wipe(&mut other);
            Vec::new()
        }
        None => Vec::new(),
    }
}

/// Zeroes every string left in `value`.
fn wipe(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(array) => array.iter_mut().for_each(wipe),
        Value::Object(object) => object.values_mut().for_each(wipe),
        _ => {}
    }
}

/// Reports the fields nobody took, then wipes them.
fn drain_unknown(mut map: Map<String, Value>, known: &[&str], vault: &mut Builder) {
    for (key, value) in &mut map {
        if !known.contains(&key.as_str()) {
            vault.unknown_field(key);
        }
        wipe(value);
    }
}
