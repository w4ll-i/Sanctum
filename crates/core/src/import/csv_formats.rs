//! The CSV exports. Columns are found by header name, never by position.
//!
//! KeePass 1.x escapes `"` and `\` with a backslash
//! (<https://keepass.info/help/base/importexport.html>). KeePassXC doubles
//! quotes and starts every group path with the root group's name
//! (`CsvExporter.cpp`).
//!
//! Not confirmed against upstream sources: the 1Password header strings and
//! quote escaping (quotes are taken as doubled), and how Bitwarden writes
//! several URLs or custom fields into one cell.

use crate::vault::{CustomField, ItemKind, LoginData};
use crate::CoreError;

use super::{import_error, item_name, shorten, too_large_item, Builder, NewItem, MAX_PER_ITEM};

/// Most columns a row may have.
const MAX_COLUMNS: usize = 256;

/// Which export's particularities apply.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Dialect {
    Plain,
    OnePassword,
    KeePass,
}

/// The header names, in lower case, that each piece of an item may go by.
pub(super) struct Layout {
    dialect: Dialect,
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
    tags: &'static [&'static str],
    archived: &'static [&'static str],
    /// Firefox's HTTP authentication realm.
    realm: &'static [&'static str],
    /// Bitwarden's master password re-prompt flag.
    reprompt: &'static [&'static str],
    /// Metadata that is expected and deliberately not imported.
    ignored: &'static [&'static str],
    /// Whether one URL cell can hold several comma-separated URLs.
    comma_separated_urls: bool,
}

const NONE: Layout = Layout {
    dialect: Dialect::Plain,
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
    tags: &[],
    archived: &[],
    realm: &[],
    reprompt: &[],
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
    reprompt: &["reprompt"],
    comma_separated_urls: true,
    ..NONE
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
    realm: &["httprealm"],
    ignored: &[
        "formactionorigin",
        "guid",
        "timecreated",
        "timelastused",
        "timepasswordchanged",
    ],
    ..NONE
};

pub(super) const ONEPASSWORD: Layout = Layout {
    dialect: Dialect::OnePassword,
    title: &["title", "name"],
    url: &["url", "website", "urls", "login url"],
    username: &["username", "login username"],
    password: &["password", "login password"],
    notes: &["notes", "notesplain"],
    totp: &["otpauth", "totp", "one-time password"],
    favorite: &["favorite", "favorite status"],
    kind: &["type"],
    tags: &["tags"],
    archived: &["archived", "archived status"],
    ignored: &["uuid"],
    ..NONE
};

pub(super) const KEEPASS: Layout = Layout {
    dialect: Dialect::KeePass,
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

const TRUE: [&str; 3] = ["1", "true", "yes"];

fn is_true(value: &str) -> bool {
    TRUE.contains(&value.trim().to_lowercase().as_str())
}

/// Refuses rows with too many columns, before the parser stores them, and a
/// quoted field still open at the end of the file, which it would accept.
/// With `header_only`, stops at the end of the first row; blank lines before it
/// are skipped, as the csv crate skips them.
fn check_structure(data: &[u8], backslash: bool, header_only: bool) -> Result<(), CoreError> {
    #[derive(Clone, Copy)]
    enum State {
        FieldStart,
        Unquoted,
        Quoted,
        Escaped,
        QuoteSeen,
    }
    let mut state = State::FieldStart;
    let mut columns = 1;
    let mut in_record = false;
    for &byte in data {
        in_record |= !matches!(byte, b'\r' | b'\n');
        state = match (state, byte) {
            (State::FieldStart, b'"') => State::Quoted,
            (State::Quoted, b'\\') if backslash => State::Escaped,
            (State::Quoted, b'"') => State::QuoteSeen,
            (State::Quoted | State::Escaped, _) => State::Quoted,
            (State::QuoteSeen, b'"') if !backslash => State::Quoted,
            (_, b',') => {
                columns += 1;
                if columns > MAX_COLUMNS {
                    return Err(CoreError::Malformed("too many CSV columns".into()));
                }
                State::FieldStart
            }
            (_, b'\r' | b'\n') => {
                if header_only && in_record {
                    return Ok(());
                }
                columns = 1;
                State::FieldStart
            }
            _ => State::Unquoted,
        };
    }
    if matches!(state, State::Quoted | State::Escaped) {
        return Err(import_error("a quoted field is never closed"));
    }
    Ok(())
}

fn header_names(data: &[u8]) -> Result<Vec<String>, CoreError> {
    Ok(csv::Reader::from_reader(data)
        .headers()
        .map_err(|_| import_error("the header row is not valid UTF-8"))?
        .iter()
        .map(|name| {
            name.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
                .to_lowercase()
        })
        .collect())
}

pub(super) fn import(layout: &Layout, data: &[u8], vault: &mut Builder) -> Result<(), CoreError> {
    if data.starts_with(&[0xFF, 0xFE]) || data.starts_with(&[0xFE, 0xFF]) {
        return Err(import_error(
            "UTF-16 is not supported: save the file as UTF-8",
        ));
    }
    // All of them: the csv crate would strip another one itself, and then see
    // different rows than `check_structure` did.
    let mut data = data;
    while let Some(rest) = data.strip_prefix(b"\xef\xbb\xbf") {
        data = rest;
    }
    // The header row alone first, to know the dialect of the rest.
    check_structure(data, false, true)?;
    let names = header_names(data)?;
    let has = |wanted: &[&str]| wanted.iter().all(|w| names.iter().any(|n| n == w));
    let keepass = layout.dialect == Dialect::KeePass;
    let keepass_1 = keepass && has(&["account", "login name", "web site"]);
    let keepass_xc =
        keepass && has(&["group", "title", "totp", "icon", "last modified", "created"]);
    check_structure(data, keepass_1, false)?;
    // KeePassXC before icons and times had this header exactly.
    let old_header = ["group", "title", "username", "password", "url", "notes"];
    let keepass_xc_old = keepass && names.len() == old_header.len() && has(&old_header);

    let mut builder = csv::ReaderBuilder::new();
    builder.flexible(true);
    if keepass_1 {
        builder.escape(Some(b'\\')).double_quote(false);
    }
    let mut reader = builder.from_reader(data);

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
    let tags = column(layout.tags);
    let archived = column(layout.archived);
    let realm = column(layout.realm);
    let reprompt = column(layout.reprompt);
    if [title, url, username, password].iter().all(Option::is_none) {
        return Err(import_error("no recognised column in the header row"));
    }

    let used = [
        title, url, username, password, notes, totp, folder, favorite, kind, fields, tags,
        archived, realm, reprompt,
    ];
    // Columns nothing reads: unknown ones, other aliases, repeated headers.
    let extras: Vec<usize> = (0..names.len())
        .filter(|&i| !used.contains(&Some(i)) && !layout.ignored.contains(&names[i].as_str()))
        .collect();
    let lost = |index: usize| format!("column {:?} not imported", shorten(&names[index]));

    // Without the longer header, a first segment is only the root group if
    // every path starts with it.
    let strip_root =
        keepass_xc || (keepass_xc_old && folder.is_some_and(|i| shares_first_segment(data, i)));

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

        if layout.dialect == Dialect::OnePassword {
            let doubtful = record.iter().filter(|v| v.contains("\\\"")).count();
            if doubtful > 0 {
                vault.tally(
                    "values containing a backslash before a quote, kept as written",
                    doubtful,
                );
            }
        }

        let mut uris = Vec::new();
        split_urls(get(url), layout.comma_separated_urls, &mut uris)?;
        for &index in &extras {
            let value = get(Some(index));
            let name = names[index].as_str();
            if value.trim().is_empty() {
                continue;
            }
            if layout.url.contains(&name) {
                let mut more = Vec::new();
                split_urls(value, layout.comma_separated_urls, &mut more)?;
                for uri in more {
                    if !uris.contains(&uri) {
                        if uris.len() >= MAX_PER_ITEM {
                            return Err(too_large_item());
                        }
                        uris.push(uri);
                    }
                }
            } else {
                vault.tally(lost(index), 1);
            }
        }

        let useful = [title, username, password, notes, totp, fields, tags, realm];
        if uris.is_empty() && useful.iter().all(|&i| get(i).trim().is_empty()) {
            vault.warn(format!("row {row}: no useful field, skipped"));
            continue;
        }
        let commas = uris.iter().filter(|u| u.contains(',')).count();
        if layout.comma_separated_urls && commas > 0 {
            vault.tally("URLs containing a comma, kept as one address", commas);
        }

        let first_url = uris.first().map_or("", String::as_str);
        let name = item_name(get(title).to_owned(), first_url, get(username));
        let has_credentials = !uris.is_empty()
            || [username, password, totp]
                .iter()
                .any(|&i| !get(i).trim().is_empty());

        let is_login = match get(kind).trim().to_lowercase().as_str() {
            "" | "login" | "password" => true,
            "note" | "secure note" | "securenote" => false,
            other => {
                let typed = matches!(other, "card" | "credit card" | "identity");
                let is_login = has_credentials && !typed;
                if is_login {
                    vault.tally("records of another type imported as logins", 1);
                } else {
                    vault.warn(format!(
                        "row {row}: record type not supported in CSV, imported as a secure note"
                    ));
                }
                is_login
            }
        };

        let (mut custom_fields, unmarked) = parse_fields(get(fields))?;
        if unmarked > 0 {
            vault.tally(
                "custom fields whose hidden status is unknown, imported as hidden",
                unmarked,
            );
        }
        let mut add_field = |label: &str, value: &str, hidden: bool| {
            if !value.is_empty() {
                custom_fields.push(CustomField {
                    name: label.to_owned(),
                    value: value.to_owned(),
                    hidden,
                });
            }
        };
        add_field("Tags", get(tags), false);
        add_field("HTTP realm", get(realm), false);
        let item_kind = if is_login {
            ItemKind::Login(LoginData {
                username: get(username).to_owned(),
                password: get(password).to_owned(),
                uris,
                totp: Some(get(totp).to_owned()).filter(|t| !t.is_empty()),
            })
        } else {
            // A note has no login fields: keep whatever the row had.
            for uri in &uris {
                add_field("URL", uri, false);
            }
            add_field("Username", get(username), false);
            add_field("Password", get(password), true);
            add_field("TOTP", get(totp), true);
            ItemKind::SecureNote
        };

        if is_true(get(archived)) {
            vault.tally("archived items imported as ordinary items", 1);
        }
        if get(reprompt).trim() == "1" {
            vault.tally("items lose their master password re-prompt", 1);
        }

        // KeePassXC starts every path with the database's root group.
        let path = match get(folder) {
            path if strip_root => path.split_once('/').map_or("", |(_, rest)| rest),
            path => path,
        };
        let mut item = NewItem::new(item_kind, name);
        item.folder_id = vault.folder_for_path(path)?;
        item.favorite = is_true(get(favorite));
        item.notes = get(notes).replace("\r\n", "\n");
        item.custom_fields = custom_fields;
        vault.add(item)?;
    }
    Ok(())
}

/// Whether every non-empty path in `column` starts with the same segment.
fn shares_first_segment(data: &[u8], column: usize) -> bool {
    let mut reader = csv::ReaderBuilder::new().flexible(true).from_reader(data);
    let mut first: Option<String> = None;
    for record in reader.records().filter_map(Result::ok) {
        let path = record.get(column).unwrap_or("");
        if path.is_empty() {
            continue;
        }
        let segment = path.split('/').next().unwrap_or("");
        if first.get_or_insert_with(|| segment.to_owned()) != segment {
            return false;
        }
    }
    true
}

/// One URL per line. With `commas`, a comma also separates URLs, but only when
/// what follows starts with a scheme (URLs may contain commas themselves).
fn split_urls(cell: &str, commas: bool, urls: &mut Vec<String>) -> Result<(), CoreError> {
    for line in cell.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if !commas {
            urls.push(line.to_owned());
        } else {
            let mut start = 0;
            for (index, _) in line.match_indices(',') {
                if starts_with_scheme(&line[index + 1..]) && index >= start {
                    urls.push(line[start..index].to_owned());
                    start = index + 1;
                }
                if urls.len() > MAX_PER_ITEM {
                    return Err(too_large_item());
                }
            }
            urls.push(line[start..].to_owned());
        }
        if urls.len() > MAX_PER_ITEM {
            return Err(too_large_item());
        }
    }
    Ok(())
}

fn starts_with_scheme(text: &str) -> bool {
    let text = text.trim_start();
    let end = text
        .find(|c: char| !(c.is_ascii_alphanumeric() || "+-.".contains(c)))
        .unwrap_or(text.len());
    end > 0 && text[end..].starts_with("://")
}

/// `name: value` lines. A line without that separator continues the previous
/// value. The export does not say which fields are hidden, so all are imported
/// as hidden; the second result is how many.
fn parse_fields(cell: &str) -> Result<(Vec<CustomField>, usize), CoreError> {
    let mut fields: Vec<CustomField> = Vec::new();
    for line in cell.lines() {
        let (name, value) = match (line.split_once(": "), fields.last_mut()) {
            (Some(pair), _) => pair,
            (None, Some(last)) => {
                last.value.push('\n');
                last.value.push_str(line);
                continue;
            }
            (None, None) if line.is_empty() => continue,
            (None, None) => ("", line),
        };
        if fields.len() >= MAX_PER_ITEM {
            return Err(too_large_item());
        }
        fields.push(CustomField {
            name: name.to_owned(),
            value: value.to_owned(),
            hidden: true,
        });
    }
    let count = fields.len();
    Ok((fields, count))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_header_cap_applies_after_blank_lines() {
        let wide = "x,".repeat(MAX_COLUMNS);
        for lead in ["", "\n", "\r\n", "\n\r\n\r\n\n", "\r"] {
            let data = format!("{lead}{wide}x\n");
            assert!(
                matches!(
                    check_structure(data.as_bytes(), false, true),
                    Err(CoreError::Malformed(_))
                ),
                "{lead:?}"
            );
        }
        // Only the first record is looked at.
        let data = format!("\n\na,b\n{wide}x\n");
        assert!(check_structure(data.as_bytes(), false, true).is_ok());
    }
}
