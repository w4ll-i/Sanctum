//! KeePass 2.x XML export.
//!
//! Document type declarations are refused outright, so no entity can be defined
//! and none is ever expanded beyond the five predefined ones and character
//! references. Entry history, attachments and the recycle bin are not imported.

use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::vault::{CustomField, ItemKind, LoginData};
use crate::CoreError;

use super::{import_error, item_name, Builder, NewItem, MAX_DEPTH};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tag {
    File,
    Meta,
    RecycleBinUuid,
    Root,
    Group,
    GroupName,
    GroupUuid,
    Entry,
    EntryString,
    Key,
    Value,
    Binary,
    Other,
}

impl Tag {
    fn of(parent: Option<Tag>, name: &str) -> Tag {
        match (parent, name) {
            (None, "KeePassFile") => Tag::File,
            (Some(Tag::File), "Meta") => Tag::Meta,
            (Some(Tag::File), "Root") => Tag::Root,
            (Some(Tag::Meta), "RecycleBinUUID") => Tag::RecycleBinUuid,
            (Some(Tag::Root | Tag::Group), "Group") => Tag::Group,
            (Some(Tag::Group), "Name") => Tag::GroupName,
            (Some(Tag::Group), "UUID") => Tag::GroupUuid,
            (Some(Tag::Group), "Entry") => Tag::Entry,
            (Some(Tag::Entry), "String") => Tag::EntryString,
            (Some(Tag::Entry), "Binary") => Tag::Binary,
            (Some(Tag::EntryString), "Key") => Tag::Key,
            (Some(Tag::EntryString), "Value") => Tag::Value,
            _ => Tag::Other,
        }
    }

    fn holds_text(self) -> bool {
        matches!(
            self,
            Tag::RecycleBinUuid | Tag::GroupName | Tag::GroupUuid | Tag::Key | Tag::Value
        )
    }
}

struct Group {
    /// `None` for the root group, which is the database and not a folder.
    folder: Option<Uuid>,
    /// Number of items before this group, and index of its folder item.
    start: usize,
    is_recycle_bin: bool,
}

#[derive(Default)]
struct Entry {
    title: String,
    username: String,
    password: Zeroizing<String>,
    url: String,
    notes: Zeroizing<String>,
    totp: Option<Zeroizing<String>>,
    custom_fields: Vec<CustomField>,
    has_attachment: bool,
}

#[derive(Default)]
struct Field {
    key: String,
    value: Zeroizing<String>,
    /// The export kept the value encrypted.
    encrypted: bool,
    /// KeePass masks this value.
    hidden: bool,
}

struct Parser<'v> {
    vault: &'v mut Builder,
    stack: Vec<Tag>,
    groups: Vec<Group>,
    recycle_bin: String,
    entry: Entry,
    field: Field,
    text: Zeroizing<String>,
    entries: usize,
    attachments: usize,
    saw_file: bool,
}

pub(super) fn import(data: &[u8], vault: &mut Builder) -> Result<(), CoreError> {
    let data = data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data);
    let text = std::str::from_utf8(data).map_err(|_| import_error("the XML is not UTF-8"))?;
    let mut reader = Reader::from_str(text);
    let mut parser = Parser {
        vault,
        stack: Vec::new(),
        groups: Vec::new(),
        recycle_bin: String::new(),
        entry: Entry::default(),
        field: Field::default(),
        text: Zeroizing::default(),
        entries: 0,
        attachments: 0,
        saw_file: false,
    };
    loop {
        let event = reader.read_event().map_err(|_| {
            import_error(format!(
                "malformed XML near byte {}",
                reader.error_position()
            ))
        })?;
        match event {
            Event::Start(start) => parser.open(&start)?,
            Event::Empty(start) => {
                parser.open(&start)?;
                parser.close()?;
            }
            Event::End(_) => parser.close()?,
            Event::Text(t) => parser.push_text(&t.xml10_content()),
            Event::CData(t) => parser.push_text(&t.xml10_content()),
            Event::GeneralRef(reference) => {
                let resolved = reference
                    .resolve_char_ref()
                    .map_err(|_| import_error("invalid character reference"))?;
                match resolved {
                    Some(c) => parser.push_text(c.encode_utf8(&mut [0; 4])),
                    None => parser.push_text(
                        resolve_predefined_entity(&reference)
                            .ok_or_else(|| import_error("undefined XML entity"))?,
                    ),
                }
            }
            Event::DocType(_) => return Err(import_error("DOCTYPE declarations are not accepted")),
            Event::Eof => break,
            Event::Comment(_) | Event::Decl(_) | Event::PI(_) => {}
        }
    }
    if !parser.stack.is_empty() || !parser.saw_file {
        return Err(import_error("not a complete KeePass XML export"));
    }
    if parser.attachments > 0 {
        let count = parser.attachments;
        parser
            .vault
            .warn(format!("attachments of {count} entries are not imported"));
    }
    Ok(())
}

impl Parser<'_> {
    fn open(&mut self, start: &BytesStart<'_>) -> Result<(), CoreError> {
        if self.stack.len() >= MAX_DEPTH {
            return Err(import_error("XML elements are nested too deep"));
        }
        let parent = self.stack.last().copied();
        let name = start.name();
        let tag = Tag::of(parent, name.as_ref());
        match tag {
            Tag::File => self.saw_file = true,
            Tag::Other if parent.is_none() => return Err(import_error("not a KeePass XML export")),
            Tag::Group => {
                let start = self.vault.items.len();
                let folder = match self.groups.last() {
                    None => None,
                    Some(parent) => Some(
                        self.vault
                            .add_folder("Unnamed group".into(), parent.folder)?,
                    ),
                };
                self.groups.push(Group {
                    folder,
                    start,
                    is_recycle_bin: false,
                });
            }
            Tag::Entry => self.entry = Entry::default(),
            Tag::EntryString => self.field = Field::default(),
            Tag::Binary => self.entry.has_attachment = true,
            Tag::Value => {
                for attribute in start.attributes() {
                    let attribute =
                        attribute.map_err(|_| import_error("malformed XML attribute"))?;
                    let is_true = attribute.value.eq_ignore_ascii_case("true");
                    match attribute.key.as_ref() {
                        "Protected" => self.field.encrypted |= is_true,
                        "ProtectInMemory" => self.field.hidden |= is_true,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        if tag.holds_text() {
            self.text = Zeroizing::default();
        }
        self.stack.push(tag);
        Ok(())
    }

    fn push_text(&mut self, text: &str) {
        if self.stack.last().is_some_and(|tag| tag.holds_text()) {
            // Grow through a new wiped buffer: `push_str` alone could leave an
            // unwiped copy behind when it reallocates.
            let needed = self.text.len() + text.len();
            if needed > self.text.capacity() {
                let mut larger = Zeroizing::new(String::with_capacity(needed.saturating_mul(2)));
                larger.push_str(&self.text);
                self.text = larger;
            }
            self.text.push_str(text);
        }
    }

    fn close(&mut self) -> Result<(), CoreError> {
        let Some(tag) = self.stack.pop() else {
            return Err(import_error("unexpected closing tag"));
        };
        match tag {
            Tag::RecycleBinUuid => self.recycle_bin = self.text.trim().to_owned(),
            Tag::GroupUuid => {
                // An all-zero UUID means "no recycle bin".
                let uuid = self.text.trim();
                let is_bin =
                    uuid == self.recycle_bin && uuid.bytes().any(|b| b != b'A' && b != b'=');
                if let Some(group) = self.groups.last_mut() {
                    group.is_recycle_bin = is_bin;
                }
            }
            Tag::GroupName => {
                let folder = self.groups.last().filter(|g| g.folder.is_some());
                if let Some(item) = folder.and_then(|g| self.vault.items.get_mut(g.start)) {
                    item.name = std::mem::take(&mut *self.text);
                }
            }
            Tag::Key => self.field.key = std::mem::take(&mut *self.text),
            Tag::Value => self.field.value = std::mem::take(&mut self.text),
            Tag::EntryString => self.end_field(),
            Tag::Entry => self.end_entry()?,
            Tag::Group => {
                if let Some(group) = self.groups.pop() {
                    if group.is_recycle_bin && group.folder.is_some() {
                        let holds_something = self.vault.items.len() > group.start + 1;
                        self.vault.items.truncate(group.start);
                        if holds_something {
                            self.vault.warn("the recycle bin was not imported");
                        }
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn end_field(&mut self) {
        let mut field = std::mem::take(&mut self.field);
        if field.encrypted {
            let number = self.entries + 1;
            self.vault.warn(format!(
                "entry {number}: field {:?} is encrypted in this file and was not imported",
                super::shorten(&field.key)
            ));
            return;
        }
        let mut value = std::mem::take(&mut *field.value);
        let entry = &mut self.entry;
        match field.key.as_str() {
            "Title" => entry.title = value,
            "UserName" => entry.username = value,
            "Password" => *entry.password = value,
            "URL" => entry.url = value,
            "Notes" => *entry.notes = value,
            "otp" if value.starts_with("otpauth://") => entry.totp = Some(Zeroizing::new(value)),
            _ if value.is_empty() => {}
            _ => entry.custom_fields.push(CustomField {
                name: field.key,
                value: std::mem::take(&mut value),
                hidden: field.hidden,
            }),
        }
    }

    fn end_entry(&mut self) -> Result<(), CoreError> {
        let mut entry = std::mem::take(&mut self.entry);
        self.entries += 1;
        if [&entry.title, &entry.username, &entry.url]
            .iter()
            .all(|v| v.trim().is_empty())
            && entry.password.is_empty()
            && entry.notes.is_empty()
            && entry.totp.is_none()
            && entry.custom_fields.is_empty()
        {
            let number = self.entries;
            self.vault
                .warn(format!("entry {number}: no useful field, skipped"));
            return Ok(());
        }
        self.attachments += usize::from(entry.has_attachment);
        let name = item_name(
            std::mem::take(&mut entry.title),
            &entry.url,
            &entry.username,
        );
        let uris = Some(std::mem::take(&mut entry.url))
            .filter(|u| !u.is_empty())
            .into_iter()
            .collect();
        let mut item = NewItem::new(
            ItemKind::Login(LoginData {
                username: std::mem::take(&mut entry.username),
                password: std::mem::take(&mut *entry.password),
                uris,
                totp: entry.totp.take().map(|mut t| std::mem::take(&mut *t)),
            }),
            name,
        );
        item.folder_id = self.groups.last().and_then(|g| g.folder);
        item.notes = std::mem::take(&mut *entry.notes);
        item.custom_fields = entry.custom_fields;
        self.vault.add(item)?;
        Ok(())
    }
}
