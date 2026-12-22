//! Unencrypted Bitwarden JSON export.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::marker::PhantomData;

use serde::de::{IgnoredAny, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};

use crate::vault::{CardData, CustomField, IdentityData, ItemKind, LoginData};
use crate::CoreError;

use super::{
    drain_unknown, import_error, item_name, json_error, take_array, take_object, take_text,
    too_many_items, wipe, Builder, NewItem, MAX_ITEMS,
};

/// A JSON array that stops being stored after [`MAX_ITEMS`] elements, so that
/// a file made of millions of tiny elements cannot exhaust memory.
pub(super) struct Bounded<T> {
    pub(super) list: Vec<T>,
    pub(super) overflow: bool,
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Bounded<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct BoundedVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for BoundedVisitor<T> {
            type Value = Bounded<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an array")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut list = Vec::new();
                while list.len() < MAX_ITEMS {
                    match seq.next_element()? {
                        Some(element) => list.push(element),
                        None => {
                            return Ok(Bounded {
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
                Ok(Bounded { list, overflow })
            }
        }

        deserializer.deserialize_seq(BoundedVisitor(PhantomData))
    }
}

#[derive(Deserialize)]
struct Export {
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    folders: Option<Bounded<Value>>,
    items: Bounded<Value>,
    #[serde(flatten)]
    other: BTreeMap<String, IgnoredAny>,
}

/// Item fields that are understood or deliberately not imported.
const KNOWN_ITEM_FIELDS: &[&str] = &[
    "id",
    "organizationId",
    "reprompt",
    "secureNote",
    "sshKey",
    "collectionIds",
    "revisionDate",
    "creationDate",
    "deletedDate",
    "archivedDate",
    "passwordHistory",
    "key",
];

pub(super) fn import(data: &[u8], vault: &mut Builder) -> Result<(), CoreError> {
    let data = data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data);
    let export: Export = serde_json::from_slice(data).map_err(|e| json_error(&e))?;
    if export.encrypted {
        return Err(import_error(
            "encrypted Bitwarden exports are not supported: export as unencrypted JSON",
        ));
    }
    let folders = export.folders.map(|f| (f.list, f.overflow));
    let (folders, folder_overflow) = folders.unwrap_or_default();
    if folder_overflow || export.items.overflow {
        return Err(too_many_items());
    }
    for name in export.other.keys() {
        vault.unknown_field(name);
    }

    let mut folder_ids = HashMap::new();
    for folder in folders {
        let Value::Object(mut folder) = folder else {
            continue;
        };
        let id = take_text(&mut folder, "id");
        if let Some(uuid) = vault.folder_for_path(&take_text(&mut folder, "name"))? {
            folder_ids.insert(id, uuid);
        }
    }

    for (number, value) in (1usize..).zip(export.items.list) {
        let Value::Object(mut map) = value else {
            vault.warn(format!("item {number}: not an object, skipped"));
            continue;
        };
        let folder_key = take_text(&mut map, "folderId");
        let Some(mut item) = convert(number, &mut map, vault) else {
            vault.warn(format!("item {number}: no useful field, skipped"));
            drain_unknown(map, KNOWN_ITEM_FIELDS, vault);
            continue;
        };
        if !folder_key.is_empty() {
            item.folder_id = folder_ids.get(&folder_key).copied();
            if item.folder_id.is_none() {
                vault.warn(format!("item {number}: its folder is not in the file"));
            }
        }
        drain_unknown(map, KNOWN_ITEM_FIELDS, vault);
        vault.add(item)?;
    }
    Ok(())
}

/// `None` if the item holds nothing worth keeping.
fn convert(number: usize, map: &mut Map<String, Value>, vault: &mut Builder) -> Option<NewItem> {
    let kind_number = take_text(map, "type");
    let name = take_text(map, "name");
    let notes = take_text(map, "notes").replace("\r\n", "\n");
    let favorite = take_text(map, "favorite") == "true";
    let mut custom_fields = custom_fields(take_array(map, "fields"));
    let mut url = String::new();
    let mut username = String::new();
    let mut has_data = false;

    let kind = match kind_number.as_str() {
        "1" => {
            let mut login = take_object(map, "login");
            let mut uris = Vec::new();
            for entry in take_array(&mut login, "uris") {
                if let Value::Object(mut entry) = entry {
                    let uri = take_text(&mut entry, "uri");
                    if !uri.is_empty() {
                        uris.push(uri);
                    }
                }
            }
            let data = LoginData {
                username: take_text(&mut login, "username"),
                password: take_text(&mut login, "password"),
                totp: Some(take_text(&mut login, "totp")).filter(|t| !t.is_empty()),
                uris,
            };
            if !take_array(&mut login, "fido2Credentials").is_empty() {
                vault.warn(format!("item {number}: passkeys are not imported"));
            }
            drain_unknown(login, &["passwordRevisionDate"], vault);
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
            let mut card = take_object(map, "card");
            let data = CardData {
                holder: take_text(&mut card, "cardholderName"),
                number: take_text(&mut card, "number"),
                exp_month: take_text(&mut card, "expMonth"),
                exp_year: take_text(&mut card, "expYear"),
                cvv: take_text(&mut card, "code"),
                brand: take_text(&mut card, "brand"),
            };
            drain_unknown(card, &[], vault);
            has_data = [
                &data.holder,
                &data.number,
                &data.exp_month,
                &data.exp_year,
                &data.cvv,
            ]
            .iter()
            .any(|v| !v.is_empty());
            ItemKind::Card(data)
        }
        "4" => {
            let data = identity(take_object(map, "identity"), &mut custom_fields, vault);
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
        other => {
            let other: u32 = other.parse().unwrap_or(0);
            vault.warn(format!(
                "item {number}: unsupported type {other}, imported as a secure note \
                 without its type-specific data"
            ));
            ItemKind::SecureNote
        }
    };
    // Whatever the type did not use is not reported field by field.
    for unused in ["login", "card", "identity"] {
        if let Some(mut value) = map.remove(unused) {
            wipe(&mut value);
        }
    }

    if !has_data && name.trim().is_empty() && notes.is_empty() && custom_fields.is_empty() {
        return None;
    }
    let mut item = NewItem::new(kind, item_name(name, &url, &username));
    item.favorite = favorite;
    item.notes = notes;
    item.custom_fields = custom_fields;
    Some(item)
}

/// Bitwarden field types: 0 text, 1 hidden, 2 boolean, 3 linked (no value).
fn custom_fields(values: Vec<Value>) -> Vec<CustomField> {
    let mut fields = Vec::new();
    for value in values {
        let Value::Object(mut field) = value else {
            continue;
        };
        let hidden = take_text(&mut field, "type") == "1";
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

/// The model has six identity fields; the others become custom fields.
fn identity(
    mut map: Map<String, Value>,
    custom_fields: &mut Vec<CustomField>,
    vault: &mut Builder,
) -> IdentityData {
    let mut text = |key: &str| take_text(&mut map, key);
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
    drain_unknown(map, &[], vault);
    data
}
