//! KeePass 2.x XML export.
//!
//! Document type declarations are refused outright, so no entity can be defined
//! and none is ever expanded beyond the five predefined ones and character
//! references. From entry history, the previous passwords are kept. Attachments
//! and the recycle bin are not imported. The root group is the database: it
//! makes no folder.

use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;
use std::collections::VecDeque;

use uuid::Uuid;
use zeroize::Zeroizing;

use crate::vault::{CustomField, ItemKind, LoginData, PasswordHistoryEntry};
use crate::CoreError;

use super::{
    import_error, item_name, old_password, parse_time, push_capped, Builder, NewItem, MAX_DEPTH,
    MAX_PER_ITEM,
};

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
    GroupNotes,
    GroupTags,
    Tags,
    OverrideUrl,
    Times,
    Modified,
    Expires,
    History,
    OldEntry,
    AutoType,
    DefaultSequence,
    Association,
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
            (Some(Tag::Group), "Notes") => Tag::GroupNotes,
            (Some(Tag::Group), "Tags") => Tag::GroupTags,
            (Some(Tag::Entry | Tag::OldEntry), "String") => Tag::EntryString,
            (Some(Tag::Entry), "Tags") => Tag::Tags,
            (Some(Tag::Entry), "OverrideURL") => Tag::OverrideUrl,
            (Some(Tag::Entry | Tag::OldEntry), "Times") => Tag::Times,
            (Some(Tag::Times), "LastModificationTime") => Tag::Modified,
            (Some(Tag::Times), "Expires") => Tag::Expires,
            (Some(Tag::Entry), "History") => Tag::History,
            (Some(Tag::History), "Entry") => Tag::OldEntry,
            (Some(Tag::Entry), "AutoType") => Tag::AutoType,
            (Some(Tag::AutoType), "DefaultSequence") => Tag::DefaultSequence,
            (Some(Tag::AutoType), "Association") => Tag::Association,
            (Some(Tag::Entry), "Binary") => Tag::Binary,
            (Some(Tag::EntryString), "Key") => Tag::Key,
            (Some(Tag::EntryString), "Value") => Tag::Value,
            _ => Tag::Other,
        }
    }

    fn holds_text(self) -> bool {
        matches!(
            self,
            Tag::RecycleBinUuid
                | Tag::GroupName
                | Tag::GroupUuid
                | Tag::GroupNotes
                | Tag::GroupTags
                | Tag::Tags
                | Tag::OverrideUrl
                | Tag::Modified
                | Tag::Expires
                | Tag::DefaultSequence
                | Tag::Key
                | Tag::Value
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
    has_auto_type: bool,
    modified: Option<u64>,
    expires: bool,
    history: History,
    /// The older version being read.
    old: (Zeroizing<String>, Option<u64>),
    tags: Vec<String>,
    override_urls: Vec<String>,
}

/// Previous passwords, built as the older versions are read, oldest first.
#[derive(Default)]
struct History {
    seen: bool,
    /// The password of the latest versions read.
    run: Zeroizing<String>,
    /// Replaced passwords with the time they were replaced.
    replaced: VecDeque<(Zeroizing<String>, Option<u64>)>,
    /// Passwords beyond the cap, oldest first.
    left_out: usize,
}

impl History {
    /// A version with `password`, saved at `time`; also the current entry,
    /// last. Versions that keep the password change nothing.
    fn version(&mut self, password: Zeroizing<String>, time: Option<u64>) {
        if *password == *self.run {
            return;
        }
        let replaced = std::mem::replace(&mut self.run, password);
        if replaced.is_empty() {
            return;
        }
        if self.replaced.len() >= MAX_PER_ITEM {
            self.replaced.pop_front();
            self.left_out += 1;
        }
        self.replaced.push_back((replaced, time));
    }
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
    auto_type: usize,
    expiring: usize,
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
        auto_type: 0,
        expiring: 0,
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
    for (what, count) in [
        (
            "entries whose attachments are not imported",
            parser.attachments,
        ),
        (
            "entries whose auto-type settings are not imported",
            parser.auto_type,
        ),
        ("entries whose expiry date is not imported", parser.expiring),
    ] {
        if count > 0 {
            parser.vault.tally(what, count);
        }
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
            Tag::Association => self.entry.has_auto_type = true,
            Tag::OldEntry => self.entry.old = Default::default(),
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
                let name = std::mem::take(&mut *self.text);
                if let Some(item) = self.folder_item().filter(|_| !name.trim().is_empty()) {
                    item.name = name;
                }
            }
            Tag::GroupNotes => {
                let notes = std::mem::take(&mut *self.text);
                match self.folder_item() {
                    Some(item) => item.notes = notes,
                    None if notes.is_empty() => {}
                    None => self.vault.tally("notes of the root group not imported", 1),
                }
            }
            Tag::GroupTags => {
                let tags = std::mem::take(&mut *self.text);
                if !tags.is_empty() {
                    match self.folder_item() {
                        Some(_) => self.add_folder_tags(tags)?,
                        None => self.vault.tally("tags of the root group not imported", 1),
                    }
                }
            }
            Tag::Tags if !self.text.is_empty() => {
                let tags = std::mem::take(&mut *self.text);
                push_capped(&mut self.entry.tags, tags)?;
            }
            Tag::OverrideUrl if !self.text.is_empty() => {
                let url = std::mem::take(&mut *self.text);
                push_capped(&mut self.entry.override_urls, url)?;
            }
            // Times of older versions do not matter: an entry's own does.
            Tag::Expires if self.stack.iter().rev().nth(1) == Some(&Tag::Entry) => {
                self.entry.expires |= self.text.trim().eq_ignore_ascii_case("true");
            }
            Tag::DefaultSequence => self.entry.has_auto_type |= !self.text.trim().is_empty(),
            Tag::Modified => {
                let time = parse_time(&self.text);
                // The stack now ends with `Times`, above the entry it belongs to.
                match self.stack.iter().rev().nth(1) {
                    Some(Tag::OldEntry) => self.entry.old.1 = time,
                    _ => self.entry.modified = time,
                }
            }
            Tag::Key => self.field.key = std::mem::take(&mut *self.text),
            Tag::Value => self.field.value = std::mem::take(&mut self.text),
            Tag::EntryString => self.end_field()?,
            Tag::OldEntry => {
                let (password, time) = std::mem::take(&mut self.entry.old);
                self.entry.history.seen = true;
                self.entry.history.version(password, time);
            }
            Tag::Entry => self.end_entry()?,
            Tag::Group => {
                if let Some(group) = self.groups.pop() {
                    if group.is_recycle_bin && group.folder.is_some() {
                        let removed = self.vault.items.len() - group.start - 1;
                        self.vault.items.truncate(group.start);
                        if removed > 0 {
                            self.vault
                                .tally("items in the recycle bin not imported", removed);
                        }
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// The folder item of the group being read; `None` for the root group.
    fn folder_item(&mut self) -> Option<&mut crate::vault::Item> {
        let group = self.groups.last().filter(|g| g.folder.is_some())?;
        self.vault.items.get_mut(group.start)
    }

    fn add_folder_tags(&mut self, tags: String) -> Result<(), CoreError> {
        match self.groups.last() {
            Some(group) => self
                .vault
                .add_folder_field(group.start, visible("Tags", tags)),
            None => Ok(()),
        }
    }

    fn end_field(&mut self) -> Result<(), CoreError> {
        let mut field = std::mem::take(&mut self.field);
        // In an older version only the password is kept.
        let in_history = self.stack.last() == Some(&Tag::OldEntry);
        if field.encrypted {
            let number = self.entries + 1;
            if in_history {
                self.vault
                    .tally("encrypted values in entry history not imported", 1);
            } else {
                self.vault.warn(format!(
                    "entry {number}: field {:?} is encrypted in this file and was not imported",
                    super::shorten(&field.key)
                ));
            }
            return Ok(());
        }
        let mut value = std::mem::take(&mut *field.value);
        let entry = &mut self.entry;
        if in_history {
            let value = Zeroizing::new(value);
            if field.key == "Password" {
                entry.old.0 = value;
            }
            return Ok(());
        }
        match field.key.as_str() {
            "Title" if entry.title.is_empty() => entry.title = value,
            "UserName" if entry.username.is_empty() => entry.username = value,
            "Password" if entry.password.is_empty() => *entry.password = value,
            "URL" if entry.url.is_empty() => entry.url = value,
            "Notes" if entry.notes.is_empty() => *entry.notes = value,
            "otp" if entry.totp.is_none() && value.starts_with("otpauth://") => {
                entry.totp = Some(Zeroizing::new(value))
            }
            _ if value.is_empty() => {}
            // Other strings, and repeated standard ones.
            key => {
                let hidden = field.hidden || key == "Password";
                let custom = CustomField {
                    name: field.key,
                    value: std::mem::take(&mut value),
                    hidden,
                };
                push_capped(&mut entry.custom_fields, custom)?;
            }
        }
        Ok(())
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
            && entry.tags.is_empty()
            && entry.override_urls.is_empty()
            && entry.history.run.is_empty()
            && entry.history.replaced.is_empty()
        {
            let number = self.entries;
            self.vault
                .warn(format!("entry {number}: no useful field, skipped"));
            return Ok(());
        }
        self.attachments += usize::from(entry.has_attachment);
        self.auto_type += usize::from(entry.has_auto_type);
        self.expiring += usize::from(entry.expires);
        let history = self.history(&mut entry);
        let tags = std::mem::take(&mut entry.tags).into_iter();
        let urls = std::mem::take(&mut entry.override_urls).into_iter();
        for field in tags
            .map(|v| visible("Tags", v))
            .chain(urls.map(|v| visible("Override URL", v)))
        {
            push_capped(&mut entry.custom_fields, field)?;
        }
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
        item.history = history;
        self.vault.add(item)?;
        Ok(())
    }

    /// The previous passwords, dated by when each was replaced.
    fn history(&mut self, entry: &mut Entry) -> Vec<PasswordHistoryEntry> {
        let mut history = std::mem::take(&mut entry.history);
        if !history.seen {
            return Vec::new();
        }
        self.vault.tally(
            "entries with older versions, of which only the passwords are kept",
            1,
        );
        history.version(entry.password.clone(), entry.modified);
        if history.left_out > 0 {
            self.vault.tally(
                "oldest passwords left out of too long histories",
                history.left_out,
            );
        }
        history
            .replaced
            .into_iter()
            .map(|(mut password, time)| {
                old_password(std::mem::take(&mut *password), time, self.vault)
            })
            .collect()
    }
}

fn visible(name: &str, value: String) -> CustomField {
    CustomField {
        name: name.to_owned(),
        value,
        hidden: false,
    }
}
