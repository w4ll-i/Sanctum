//! Unencrypted Bitwarden JSON export.

use std::collections::HashMap;

use serde_json::{Map, Value};

use crate::vault::{CardData, CustomField, IdentityData, ItemKind, LoginData};
use crate::CoreError;

use super::json::{self, leftovers, object, take_array, take_object, take_text, Shape};
use super::{
    import_error, item_name, old_password, parse_time, Builder, NewItem, MAX_ITEMS, MAX_PER_ITEM,
};

use Shape::{Flag, List, Object, Skip, Text};

const URI: Shape = Object(&[("uri", Text), ("match", Flag)]);
const LOGIN: Shape = Object(&[
    ("uris", List(&URI, MAX_PER_ITEM)),
    ("username", Text),
    ("password", Text),
    ("totp", Text),
    ("fido2Credentials", Flag),
    ("passwordRevisionDate", Skip),
]);
const FIELD: Shape = Object(&[
    ("name", Text),
    ("value", Text),
    ("type", Text),
    ("linkedId", Flag),
]);
const CARD: Shape = Object(&[
    ("cardholderName", Text),
    ("brand", Text),
    ("number", Text),
    ("expMonth", Text),
    ("expYear", Text),
    ("code", Text),
]);
const IDENTITY: Shape = Object(&[
    ("title", Text),
    ("firstName", Text),
    ("middleName", Text),
    ("lastName", Text),
    ("address1", Text),
    ("address2", Text),
    ("address3", Text),
    ("city", Text),
    ("state", Text),
    ("postalCode", Text),
    ("country", Text),
    ("company", Text),
    ("email", Text),
    ("phone", Text),
    ("ssn", Text),
    ("username", Text),
    ("passportNumber", Text),
    ("licenseNumber", Text),
]);
const SSH_KEY: Shape = Object(&[
    ("privateKey", Text),
    ("publicKey", Text),
    ("keyFingerprint", Text),
]);
const OLD: Shape = Object(&[("password", Text), ("lastUsedDate", Text)]);
const ITEM: Shape = Object(&[
    ("type", Text),
    ("name", Text),
    ("notes", Text),
    ("favorite", Text),
    ("folderId", Text),
    ("fields", List(&FIELD, MAX_PER_ITEM)),
    ("login", LOGIN),
    ("card", CARD),
    ("identity", IDENTITY),
    ("sshKey", SSH_KEY),
    ("passwordHistory", List(&OLD, MAX_PER_ITEM)),
    ("reprompt", Text),
    ("collectionIds", Flag),
    ("deletedDate", Flag),
    ("archivedDate", Flag),
    ("id", Skip),
    ("organizationId", Skip),
    ("secureNote", Skip),
    ("revisionDate", Skip),
    ("creationDate", Skip),
    ("key", Skip),
]);
const FOLDER: Shape = Object(&[("id", Text), ("name", Text)]);
const EXPORT: Shape = Object(&[
    ("encrypted", Text),
    ("folders", List(&FOLDER, MAX_ITEMS)),
    ("items", List(&ITEM, MAX_ITEMS)),
]);

pub(super) fn import(data: &[u8], vault: &mut Builder) -> Result<(), CoreError> {
    let data = data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data);
    let Value::Object(mut export) = json::read(data, &EXPORT, vault)? else {
        return Err(import_error("not a Bitwarden JSON export"));
    };
    if take_text(&mut export, "encrypted", vault) == "true" {
        return Err(import_error(
            "encrypted Bitwarden exports are not supported: export as unencrypted JSON",
        ));
    }
    let Some(Value::Array(items)) = export.remove("items") else {
        return Err(import_error("not a Bitwarden JSON export: no item list"));
    };

    let mut folder_ids = HashMap::new();
    for folder in take_array(&mut export, "folders", vault) {
        let Some(mut folder) = object(folder, vault) else {
            continue;
        };
        let id = take_text(&mut folder, "id", vault);
        let name = take_text(&mut folder, "name", vault);
        if let Some(uuid) = vault.folder_for_path(&name)? {
            folder_ids.insert(id, uuid);
        }
    }

    for (number, value) in (1usize..).zip(items) {
        let Some(mut map) = object(value, vault) else {
            continue;
        };
        let folder_key = take_text(&mut map, "folderId", vault);
        let item = convert(number, &mut map, vault);
        leftovers(
            map,
            "values that do not fit the item type not imported",
            vault,
        );
        let Some(mut item) = item else {
            vault.warn(format!("item {number}: no useful field, skipped"));
            continue;
        };
        if !folder_key.is_empty() {
            item.folder_id = folder_ids.get(&folder_key).copied();
            if item.folder_id.is_none() {
                vault.warn(format!("item {number}: its folder is not in the file"));
            }
        }
        vault.add(item)?;
    }
    Ok(())
}

/// `None` if the item holds nothing worth keeping.
fn convert(number: usize, map: &mut Map<String, Value>, vault: &mut Builder) -> Option<NewItem> {
    let kind_number = take_text(map, "type", vault);
    let name = take_text(map, "name", vault);
    let notes = take_text(map, "notes", vault).replace("\r\n", "\n");
    let favorite = take_text(map, "favorite", vault) == "true";
    let fields = take_array(map, "fields", vault);
    let mut custom_fields = custom_fields(fields, vault);
    let mut history = Vec::new();
    for old in take_array(map, "passwordHistory", vault) {
        let Some(mut old) = object(old, vault) else {
            continue;
        };
        let password = take_text(&mut old, "password", vault);
        let time = parse_time(&take_text(&mut old, "lastUsedDate", vault));
        if !password.is_empty() {
            history.push(old_password(password, time, vault));
        }
    }
    history.sort_by_key(|h| h.changed_ms);

    for (key, what) in [
        ("collectionIds", "items lose their organization collections"),
        (
            "deletedDate",
            "items from the trash imported as ordinary items",
        ),
        ("archivedDate", "archived items imported as ordinary items"),
    ] {
        if map.remove(key) == Some(Value::Bool(true)) {
            vault.tally(what, 1);
        }
    }
    if take_text(map, "reprompt", vault) == "1" {
        vault.tally("items lose their master password re-prompt", 1);
    }

    let mut url = String::new();
    let mut username = String::new();
    let mut has_data = false;

    let kind = match kind_number.as_str() {
        "1" => {
            let mut login = take_object(map, "login", vault);
            let mut uris = Vec::new();
            for entry in take_array(&mut login, "uris", vault) {
                let Some(mut entry) = object(entry, vault) else {
                    continue;
                };
                let uri = take_text(&mut entry, "uri", vault);
                if !uri.is_empty() {
                    uris.push(uri);
                }
                if entry.remove("match") == Some(Value::Bool(true)) {
                    vault.tally("URL matching rules not imported", 1);
                }
            }
            let data = LoginData {
                username: take_text(&mut login, "username", vault),
                password: take_text(&mut login, "password", vault),
                totp: Some(take_text(&mut login, "totp", vault)).filter(|t| !t.is_empty()),
                uris,
            };
            if login.remove("fido2Credentials") == Some(Value::Bool(true)) {
                vault.tally("items whose passkeys are not imported", 1);
            }
            url = data.uris.first().cloned().unwrap_or_default();
            username = data.username.clone();
            has_data = !(data.username.is_empty()
                && data.password.is_empty()
                && data.uris.is_empty()
                && data.totp.is_none());
            ItemKind::Login(data)
        }
        "2" => ItemKind::SecureNote,
        "3" => {
            let mut card = take_object(map, "card", vault);
            let mut text = |key: &str| take_text(&mut card, key, vault);
            let data = CardData {
                holder: text("cardholderName"),
                number: text("number"),
                exp_month: text("expMonth"),
                exp_year: text("expYear"),
                cvv: text("code"),
                brand: text("brand"),
            };
            has_data = [
                &data.holder,
                &data.number,
                &data.exp_month,
                &data.exp_year,
                &data.cvv,
                &data.brand,
            ]
            .iter()
            .any(|v| !v.is_empty());
            ItemKind::Card(data)
        }
        "4" => {
            let map = take_object(map, "identity", vault);
            let data = identity(map, &mut custom_fields, vault);
            has_data = [
                &data.title,
                &data.first_name,
                &data.last_name,
                &data.email,
                &data.phone,
                &data.address,
            ]
            .iter()
            .any(|v| !v.is_empty());
            ItemKind::Identity(data)
        }
        "5" => {
            let mut key = take_object(map, "sshKey", vault);
            for (field, label) in [
                ("privateKey", "SSH private key"),
                ("publicKey", "SSH public key"),
                ("keyFingerprint", "SSH key fingerprint"),
            ] {
                let value = take_text(&mut key, field, vault);
                if !value.is_empty() {
                    custom_fields.push(CustomField {
                        name: label.to_owned(),
                        value,
                        hidden: true,
                    });
                }
            }
            ItemKind::SecureNote
        }
        other => {
            let other: u32 = other.parse().unwrap_or(0);
            vault.warn(format!(
                "item {number}: unsupported type {other}, imported as a secure note \
                 without its type-specific data"
            ));
            ItemKind::SecureNote
        }
    };

    if !has_data
        && name.trim().is_empty()
        && notes.is_empty()
        && custom_fields.is_empty()
        && history.is_empty()
    {
        return None;
    }
    let mut item = NewItem::new(kind, item_name(name, &url, &username));
    item.favorite = favorite;
    item.notes = notes;
    item.custom_fields = custom_fields;
    item.history = history;
    Some(item)
}

/// Bitwarden field types: 0 text, 1 hidden, 2 boolean, 3 linked (no value).
fn custom_fields(values: Vec<Value>, vault: &mut Builder) -> Vec<CustomField> {
    let mut fields = Vec::new();
    for value in values {
        let Some(mut field) = object(value, vault) else {
            continue;
        };
        let hidden = take_text(&mut field, "type", vault) == "1";
        let name = take_text(&mut field, "name", vault);
        let value = take_text(&mut field, "value", vault);
        if field.remove("linkedId") == Some(Value::Bool(true)) {
            vault.tally("linked custom fields lose their link", 1);
        }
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

/// The model has six identity fields; the others become custom fields.
fn identity(
    mut map: Map<String, Value>,
    custom_fields: &mut Vec<CustomField>,
    vault: &mut Builder,
) -> IdentityData {
    let mut text = |key: &str| take_text(&mut map, key, vault);
    let join = |parts: &[String], separator: &str| {
        let parts: Vec<&str> = parts
            .iter()
            .map(String::as_str)
            .filter(|p| !p.is_empty())
            .collect();
        parts.join(separator)
    };
    let first_name = join(&[text("firstName"), text("middleName")], " ");
    let mut lines = vec![text("address1"), text("address2"), text("address3")];
    lines.push(join(&[text("postalCode"), text("city")], " "));
    lines.push(text("state"));
    lines.push(text("country"));
    let data = IdentityData {
        title: text("title"),
        first_name,
        last_name: text("lastName"),
        email: text("email"),
        phone: text("phone"),
        address: join(&lines, "\n"),
    };
    for (key, label, hidden) in [
        ("company", "Company", false),
        ("username", "Username", false),
        ("ssn", "SSN", true),
        ("passportNumber", "Passport number", true),
        ("licenseNumber", "License number", true),
    ] {
        let value = text(key);
        if !value.is_empty() {
            custom_fields.push(CustomField {
                name: label.to_owned(),
                value,
                hidden,
            });
        }
    }
    data
}
