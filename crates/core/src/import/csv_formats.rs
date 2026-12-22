//! The CSV exports. Columns are found by header name, never by position.

use crate::vault::{CustomField, ItemKind, LoginData};
use crate::CoreError;

use super::{import_error, item_name, shorten, Builder, NewItem};

/// The header names, in lower case, that each piece of an item may go by.
pub(super) struct Layout {
    title: &'static [&'static str],
    url: &'static [&'static str],
    username: &'static [&'static str],
    password: &'static [&'static str],
    notes: &'static [&'static str],
    totp: &'static [&'static str],
    folder: &'static [&'static str],
    favorite: &'static [&'static str],
    kind: &'static [&'static str],
    /// Bitwarden's `name: value` lines.
    fields: &'static [&'static str],
    /// Columns that are expected and deliberately not imported.
    ignored: &'static [&'static str],
    /// Whether one URL cell can hold several comma-separated URLs.
    comma_separated_urls: bool,
}

const NONE: Layout = Layout {
    title: &[],
    url: &[],
    username: &[],
    password: &[],
    notes: &[],
    totp: &[],
    folder: &[],
    favorite: &[],
    kind: &[],
    fields: &[],
    ignored: &[],
    comma_separated_urls: false,
};

pub(super) const BITWARDEN: Layout = Layout {
    title: &["name"],
    url: &["login_uri"],
    username: &["login_username"],
    password: &["login_password"],
    notes: &["notes"],
    totp: &["login_totp"],
    folder: &["folder"],
    favorite: &["favorite"],
    kind: &["type"],
    fields: &["fields"],
    ignored: &["reprompt"],
    comma_separated_urls: true,
};

pub(super) const CHROME: Layout = Layout {
    title: &["name"],
    url: &["url"],
    username: &["username"],
    password: &["password"],
    notes: &["note", "notes"],
    ..NONE
};

pub(super) const FIREFOX: Layout = Layout {
    url: &["url"],
    username: &["username"],
    password: &["password"],
    ignored: &[
        "httprealm",
        "formactionorigin",
        "guid",
        "timecreated",
        "timelastused",
        "timepasswordchanged",
    ],
    ..NONE
};

pub(super) const ONEPASSWORD: Layout = Layout {
    title: &["title", "name"],
    url: &["url", "website", "urls", "login url"],
    username: &["username", "login username"],
    password: &["password", "login password"],
    notes: &["notes", "notesplain"],
    totp: &["otpauth", "totp", "one-time password"],
    favorite: &["favorite"],
    kind: &["type"],
    ignored: &["archived", "tags", "uuid"],
    ..NONE
};

pub(super) const KEEPASS: Layout = Layout {
    title: &["title", "account"],
    url: &["url", "web site"],
    username: &["username", "login name", "user name"],
    password: &["password"],
    notes: &["notes", "comments"],
    totp: &["totp"],
    folder: &["group"],
    ignored: &["icon", "last modified", "created", "uuid"],
    ..NONE
};

pub(super) fn import(layout: &Layout, data: &[u8], vault: &mut Builder) -> Result<(), CoreError> {
    if data.starts_with(&[0xFF, 0xFE]) || data.starts_with(&[0xFE, 0xFF]) {
        return Err(import_error(
            "UTF-16 is not supported: save the file as UTF-8",
        ));
    }
    let data = data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data);
    let mut reader = csv::ReaderBuilder::new().flexible(true).from_reader(data);
    let names: Vec<String> = reader
        .headers()
        .map_err(|_| import_error("the header row is not valid UTF-8"))?
        .iter()
        .map(|name| {
            name.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
                .to_lowercase()
        })
        .collect();

    let column = |aliases: &[&str]| {
        aliases
            .iter()
            .find_map(|alias| names.iter().position(|name| name == alias))
    };
    let title = column(layout.title);
    let url = column(layout.url);
    let username = column(layout.username);
    let password = column(layout.password);
    let notes = column(layout.notes);
    let totp = column(layout.totp);
    let folder = column(layout.folder);
    let favorite = column(layout.favorite);
    let kind = column(layout.kind);
    let fields = column(layout.fields);
    if [title, url, username, password].iter().all(Option::is_none) {
        return Err(import_error("no recognised column in the header row"));
    }

    let known = [
        layout.title,
        layout.url,
        layout.username,
        layout.password,
        layout.notes,
        layout.totp,
        layout.folder,
        layout.favorite,
        layout.kind,
        layout.fields,
        layout.ignored,
    ];
    for name in &names {
        if !known.iter().any(|list| list.contains(&name.as_str())) {
            vault.warn(format!("unknown column {:?} ignored", shorten(name)));
        }
    }

    // Row numbers count records, the header being row 1.
    for (row, record) in (2usize..).zip(reader.records()) {
        let record = match record {
            Ok(record) => record,
            Err(error) if matches!(error.kind(), csv::ErrorKind::Utf8 { .. }) => {
                vault.warn(format!("row {row}: not valid UTF-8, skipped"));
                continue;
            }
            Err(_) => return Err(import_error(format!("unreadable CSV at row {row}"))),
        };
        if record.len() > names.len() {
            vault.warn(format!("row {row}: values beyond the last column ignored"));
        }
        let get = |index: Option<usize>| index.and_then(|i| record.get(i)).unwrap_or("");

        let useful = [title, url, username, password, notes, totp, fields];
        if useful.iter().all(|&i| get(i).trim().is_empty()) {
            vault.warn(format!("row {row}: no useful field, skipped"));
            continue;
        }

        let uris = split_urls(get(url), layout.comma_separated_urls);
        let first_url = uris.first().map_or("", String::as_str);
        let name = item_name(get(title).to_owned(), first_url, get(username));
        let has_credentials = [url, username, password, totp]
            .iter()
            .any(|&i| !get(i).trim().is_empty());

        let is_login = match get(kind).trim().to_lowercase().as_str() {
            "" | "login" | "password" => true,
            "note" | "secure note" | "securenote" => false,
            other => {
                let typed = matches!(other, "card" | "credit card" | "identity");
                let is_login = has_credentials && !typed;
                if !is_login {
                    vault.warn(format!(
                        "row {row}: record type not supported in CSV, imported as a secure note"
                    ));
                }
                is_login
            }
        };

        let mut custom_fields = parse_fields(get(fields));
        let item_kind = if is_login {
            ItemKind::Login(LoginData {
                username: get(username).to_owned(),
                password: get(password).to_owned(),
                uris,
                totp: Some(get(totp).to_owned()).filter(|t| !t.is_empty()),
            })
        } else {
            // A note has no login fields: keep whatever the row had.
            for (label, index, hidden) in [
                ("URL", url, false),
                ("Username", username, false),
                ("Password", password, true),
                ("TOTP", totp, true),
            ] {
                if !get(index).is_empty() {
                    custom_fields.push(CustomField {
                        name: label.to_owned(),
                        value: get(index).to_owned(),
                        hidden,
                    });
                }
            }
            ItemKind::SecureNote
        };

        let mut item = NewItem::new(item_kind, name);
        item.folder_id = vault.folder_for_path(get(folder))?;
        item.favorite = matches!(
            get(favorite).trim().to_lowercase().as_str(),
            "1" | "true" | "yes"
        );
        item.notes = get(notes).replace("\r\n", "\n");
        item.custom_fields = custom_fields;
        vault.add(item)?;
    }
    Ok(())
}

/// One URL per line. With `commas`, a comma also separates URLs, but only when
/// what follows starts with a scheme (URLs may contain commas themselves).
fn split_urls(cell: &str, commas: bool) -> Vec<String> {
    let mut urls: Vec<String> = Vec::new();
    for line in cell.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if !commas {
            urls.push(line.to_owned());
            continue;
        }
        for (index, part) in line.split(',').enumerate() {
            match urls.last_mut() {
                Some(last) if index > 0 && !starts_with_scheme(part) => {
                    last.push(',');
                    last.push_str(part);
                }
                _ => urls.push(part.to_owned()),
            }
        }
    }
    urls
}

fn starts_with_scheme(text: &str) -> bool {
    text.trim_start()
        .split_once("://")
        .is_some_and(|(scheme, _)| {
            !scheme.is_empty()
                && scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
        })
}

/// `name: value` lines; a line without a colon continues the previous value.
fn parse_fields(cell: &str) -> Vec<CustomField> {
    let mut fields: Vec<CustomField> = Vec::new();
    for line in cell.lines() {
        match (line.split_once(':'), fields.last_mut()) {
            (Some((name, value)), _) => fields.push(CustomField {
                name: name.to_owned(),
                value: value.strip_prefix(' ').unwrap_or(value).to_owned(),
                hidden: false,
            }),
            (None, Some(last)) => {
                last.value.push('\n');
                last.value.push_str(line);
            }
            (None, None) if line.is_empty() => {}
            (None, None) => fields.push(CustomField {
                name: String::new(),
                value: line.to_owned(),
                hidden: false,
            }),
        }
    }
    fields
}
