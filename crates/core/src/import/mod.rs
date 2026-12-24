//! Import from other password managers, and from Sanctum v1.
//!
//! Every input is untrusted: it is limited to [`MAX_INPUT_BYTES`], to
//! [`MAX_ITEMS`] items (folders included), and nothing here touches the network
//! or the file system. Each imported item gets a fresh random id and
//! `created_ms == updated_ms == now_ms`. Folders are returned among the items,
//! as [`ItemKind::Folder`].
//!
//! An item larger than [`MAX_ITEM_PLAINTEXT_BYTES`] could not be saved: it is
//! skipped, with a warning. What a skipped folder holds moves to its parent.
//!
//! Nothing the model can hold is dropped or altered without a warning. Warnings
//! name row or item numbers, column or field names and counts, never values.
//!
//! Not imported, without a warning: creation and modification times, internal
//! ids, icons, colours, KeePass plugin data, and Firefox's
//! `formActionOrigin`. Line endings in notes become `\n`.
//!
//! Not confirmed against upstream sources, so check an import from these: the
//! literal 1Password CSV header strings and its quote escaping, and how the
//! Bitwarden CSV encodes several URLs or custom fields in one cell.
//!
//! Wiping is best effort, as described in [`crate::vault::model`]: the CSV, XML
//! and JSON parsers keep internal copies that are freed without being zeroed,
//! and the caller still owns `data`.

use std::collections::{BTreeMap, HashMap};

use uuid::Uuid;

use crate::vault::envelope::json_size;
use crate::vault::{CustomField, Item, ItemKind, PasswordHistoryEntry, MAX_ITEM_PLAINTEXT_BYTES};
use crate::CoreError;

mod bitwarden;
mod csv_formats;
mod json;
mod keepass;
mod sanctum_v1;

/// Largest accepted input: 64 MiB.
pub const MAX_INPUT_BYTES: usize = 64 * 1024 * 1024;
/// Most items (folders included) one import can produce.
pub const MAX_ITEMS: usize = 100_000;
/// Most URLs, custom fields or old passwords in one item.
pub const MAX_PER_ITEM: usize = 256;
/// Most URLs, custom fields or old passwords in a whole import.
pub(crate) const MAX_NESTED_TOTAL: usize = 500_000;
/// Deepest accepted folder path, and XML element nesting.
const MAX_DEPTH: usize = 64;
/// Warnings kept; the rest is only counted.
const MAX_WARNINGS: usize = 100;
/// The unknown fields whose names are not kept.
const OTHERS: &str = "(others)";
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

pub(crate) fn check_size(data: &[u8]) -> Result<(), CoreError> {
    if data.len() > MAX_INPUT_BYTES {
        return Err(CoreError::Malformed("import file is too large".into()));
    }
    Ok(())
}

pub(crate) fn import_error(message: impl Into<String>) -> CoreError {
    CoreError::Import(message.into())
}

pub(crate) fn too_many_items() -> CoreError {
    CoreError::Malformed("import file holds too many items".into())
}

pub(crate) fn too_large_item() -> CoreError {
    CoreError::Malformed("import file holds too many URLs, fields or old passwords".into())
}

/// Position and category only: `serde_json`'s own message can quote the input.
pub(crate) fn json_error(error: &serde_json::Error) -> CoreError {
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
    history: Vec<PasswordHistoryEntry>,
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
            history: Vec::new(),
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
    /// Counted warnings: what happened, and how many times.
    tallies: BTreeMap<String, usize>,
    /// Unknown field names and how often each was seen, for the whole import.
    unknown: BTreeMap<String, usize>,
    /// Unknown fields beyond the names kept.
    unknown_others: usize,
    /// URLs, custom fields and old passwords so far.
    nested: [usize; 3],
}

impl Builder {
    fn new(now_ms: u64) -> Self {
        Self {
            now_ms,
            items: Vec::new(),
            folders: HashMap::new(),
            warnings: Vec::new(),
            suppressed: 0,
            tallies: BTreeMap::new(),
            unknown: BTreeMap::new(),
            unknown_others: 0,
            nested: [0; 3],
        }
    }

    fn add(&mut self, new: NewItem) -> Result<Uuid, CoreError> {
        if self.items.len() >= MAX_ITEMS {
            return Err(too_many_items());
        }
        let uris = match &new.kind {
            ItemKind::Login(login) => login.uris.len(),
            _ => 0,
        };
        let sizes = [uris, new.custom_fields.len(), new.history.len()];
        for (total, size) in self.nested.iter_mut().zip(sizes) {
            *total += size;
            if size > MAX_PER_ITEM || *total > MAX_NESTED_TOTAL {
                return Err(too_large_item());
            }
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
            password_history: new.history,
            created_ms: self.now_ms,
            updated_ms: self.now_ms,
        });
        Ok(id)
    }

    fn add_folder(&mut self, name: String, parent_id: Option<Uuid>) -> Result<Uuid, CoreError> {
        let mut folder = NewItem::new(ItemKind::Folder, name);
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

    /// Adds `count` to the warning `what`, reported once with its total.
    fn tally(&mut self, what: impl Into<String>, count: usize) {
        *self.tallies.entry(what.into()).or_default() += count;
    }

    /// Counts an unknown field, keeping at most [`MAX_WARNINGS`] names.
    fn unknown_field(&mut self, name: String, count: usize) {
        if name != OTHERS && (self.unknown.len() < MAX_WARNINGS || self.unknown.contains_key(&name))
        {
            *self.unknown.entry(name).or_default() += count;
        } else {
            self.unknown_others += count;
        }
    }

    /// Adds a field to a folder already in the list; [`Builder::add`] checks
    /// the fields of items that are not.
    fn add_folder_field(&mut self, index: usize, field: CustomField) -> Result<(), CoreError> {
        self.nested[1] += 1;
        if self.nested[1] > MAX_NESTED_TOTAL {
            return Err(too_large_item());
        }
        match self.items.get_mut(index) {
            Some(item) => push_capped(&mut item.custom_fields, field),
            None => Ok(()),
        }
    }

    /// Drops the items that could not be saved. Done last, because a KeePass
    /// folder gets its notes after it is made.
    fn skip_too_large(&mut self) {
        // The dropped folders, and the parent of each.
        let mut dropped: HashMap<Uuid, Option<Uuid>> = HashMap::new();
        let before = self.items.len();
        self.items.retain(|item| {
            let fits = json_size(item).is_ok_and(|size| size <= MAX_ITEM_PLAINTEXT_BYTES);
            if !fits && item.kind == ItemKind::Folder {
                dropped.insert(item.id, item.folder_id);
            }
            fits
        });
        let skipped = before - self.items.len();
        if skipped > 0 {
            self.tally("items over 16 MiB not imported", skipped);
        }
        if dropped.is_empty() {
            return;
        }
        for item in &mut self.items {
            // Ends: a folder is made after its parent, so there is no cycle.
            while let Some(parent) = item.folder_id.and_then(|id| dropped.get(&id)) {
                item.folder_id = *parent;
            }
        }
    }

    fn finish(mut self) -> ImportResult {
        self.skip_too_large();
        if self.items.is_empty() {
            self.warn("no items found");
        }
        if self.suppressed > 0 {
            let more = self.suppressed;
            self.warnings
                .push(format!("{more} more warnings not shown"));
        }
        if self.unknown_others > 0 {
            self.unknown.insert(OTHERS.into(), self.unknown_others);
        }
        for (name, count) in std::mem::take(&mut self.unknown) {
            self.tally(format!("unknown field {name:?} ignored"), count);
        }
        // Counted warnings are few (bounded names) and never suppressed.
        for (what, count) in std::mem::take(&mut self.tallies) {
            self.warnings.push(format!("{what} (count: {count})"));
        }
        ImportResult {
            items: self.items,
            warnings: self.warnings,
        }
    }
}

/// The only way to grow a list that an item holds: at most [`MAX_PER_ITEM`].
fn push_capped<T>(list: &mut Vec<T>, element: T) -> Result<(), CoreError> {
    if list.len() >= MAX_PER_ITEM {
        return Err(too_large_item());
    }
    list.push(element);
    Ok(())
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

/// `YYYY-MM-DDTHH:MM:SS[.fff][Z|+HH:MM]` as Unix-epoch milliseconds.
fn parse_time(text: &str) -> Option<u64> {
    let text = text.trim();
    let number = |range: std::ops::Range<usize>| -> Option<i64> {
        let part = text.get(range)?;
        part.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| part.parse().ok())?
    };
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let (hour, minute, second) = (number(11..13)?, number(14..16)?, number(17..19)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 {
        return None;
    }
    let mut rest = text.get(19..)?;
    let mut millis = 0;
    if let Some(fraction) = rest.strip_prefix('.') {
        let digits = fraction.bytes().take_while(u8::is_ascii_digit).count();
        for (index, byte) in fraction.bytes().take(digits.min(3)).enumerate() {
            millis += i64::from(byte - b'0') * [100, 10, 1][index];
        }
        rest = &fraction[digits..];
    }
    let offset_minutes = match rest.as_bytes() {
        [] | [b'Z'] => 0,
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] => {
            let digit = |b: &u8| b.is_ascii_digit().then(|| i64::from(b - b'0'));
            let minutes = (digit(h1)? * 10 + digit(h2)?) * 60 + digit(m1)? * 10 + digit(m2)?;
            if *sign == b'+' {
                minutes
            } else {
                -minutes
            }
        }
        _ => return None,
    };
    // Days since 1970-01-01 in the proleptic Gregorian calendar.
    let year = year - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    let seconds = days * 86_400 + hour * 3600 + (minute - offset_minutes) * 60 + second;
    u64::try_from(seconds * 1000 + millis).ok()
}

/// An old password. Without a readable date it is kept, dated 0.
fn old_password(password: String, time: Option<u64>, vault: &mut Builder) -> PasswordHistoryEntry {
    if time.is_none() {
        vault.tally("old passwords without a readable date", 1);
    }
    PasswordHistoryEntry {
        password,
        changed_ms: time.unwrap_or(0),
    }
}

#[cfg(test)]
mod tests {
    use super::parse_time;

    #[test]
    fn times() {
        assert_eq!(parse_time("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_time("2024-03-01T12:30:45.5Z"),
            Some(1_709_296_245_500)
        );
        assert_eq!(
            parse_time("2024-03-01T13:30:45+01:00"),
            Some(1_709_296_245_000)
        );
        assert_eq!(parse_time("yesterday"), None);
        assert_eq!(parse_time("2024-13-01T00:00:00Z"), None);
    }
}
