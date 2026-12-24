//! The vault file: a SQLite database of encrypted records.
//!
//! | Table | Content |
//! |---|---|
//! | `meta` | by name, as JSON: `bundle`, `device` (sealed seed), `device_list`, `clock`, `settings` |
//! | `items` | one row per item: which version is current, `conflict`, change number, `deleted`, size |
//! | `versions` | every kept version of every item, as the JSON of an `EncryptedItem` |
//!
//! **Durability.** A rollback journal (`TRUNCATE`) with `synchronous=FULL`: a
//! commit returns once the disk has it, and an interrupted one is undone at the
//! next opening. Not WAL: between two writes the vault is then a single file, which
//! a copy or a backup tool takes whole. Freed space is overwritten
//! (`secure_delete`).
//!
//! **Creation.** The file is made under another name and renamed when complete, so
//! `vault.db` is never half made.
//!
//! **Versions.** `user_version` is the version of this schema. It is read from the
//! first bytes of the file before SQLite opens it, so that a newer file is
//! refused without a single write, not even to undo a journal.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use rusqlite::{Transaction, TransactionBehavior};
use sanctum_core::import::{MAX_INPUT_BYTES, MAX_ITEMS};
use sanctum_core::sync::merge::StoredItem;
use sanctum_core::vault::EncryptedItem;
use uuid::Uuid;

use crate::AppError;

/// The name of the vault file in its folder.
pub(crate) const FILE: &str = "vault.db";
const NEW_FILE: &str = "vault.db.new";
/// "SANC", in the header of the file.
const APPLICATION_ID: u32 = 0x5341_4E43;
const SCHEMA_VERSION: u32 = 1;
/// Most bytes of encrypted live items: what an encrypted backup can hold (it is
/// base64, four bytes for three, and has a header).
const MAX_VAULT_BYTES: usize = (MAX_INPUT_BYTES - 1024) / 4 * 3 - 1024;

const SCHEMA: &str = "
    CREATE TABLE meta (key TEXT PRIMARY KEY, value BLOB NOT NULL) WITHOUT ROWID;
    CREATE TABLE items (
        id BLOB PRIMARY KEY,
        current BLOB NOT NULL,
        conflict INTEGER NOT NULL,
        seq INTEGER NOT NULL,
        deleted INTEGER NOT NULL,
        size INTEGER NOT NULL
    ) WITHOUT ROWID;
    CREATE TABLE versions (
        id BLOB NOT NULL,
        hlc BLOB NOT NULL,
        record BLOB NOT NULL,
        UNIQUE (id, hlc)
    );";

pub(crate) struct Store {
    db: Connection,
}

/// The current version of an item, as [`Store::current`] reads it.
pub(crate) struct Current {
    pub(crate) conflict: bool,
    /// `None` if the row is damaged.
    pub(crate) record: Option<EncryptedItem>,
}

impl Store {
    /// Whether `folder` has a vault, of a version this code can open. Writes
    /// nothing.
    pub(crate) fn exists(folder: &Path) -> Result<bool, AppError> {
        let path = folder.join(FILE);
        let mut header = [0u8; 100];
        match File::open(&path) {
            Ok(mut file) => {
                if let Err(e) = file.read_exact(&mut header) {
                    if e.kind() != ErrorKind::UnexpectedEof {
                        return Err(e.into());
                    }
                    header = [0; 100];
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.into()),
        }
        let number = |at: usize| u32::from_be_bytes([0, 1, 2, 3].map(|i| header[at + i]));
        if &header[..16] != b"SQLite format 3\0" || number(68) != APPLICATION_ID {
            // A crash can leave a torn first page, which the journal repairs.
            let journal = fs::metadata(journal_of(&path)).map_or(0, |m| m.len());
            return if journal > 0 {
                Ok(true)
            } else {
                Err(AppError::damaged())
            };
        }
        check_version(number(60))?;
        Ok(true)
    }

    /// Opens the vault of `folder`, undoing an interrupted write if there is one.
    pub(crate) fn open(folder: &Path) -> Result<Self, AppError> {
        let store = Self::connect(&folder.join(FILE), OpenFlags::empty())?;
        let number = |pragma| {
            store
                .db
                .pragma_query_value(None, pragma, |row| row.get::<_, i64>(0))
        };
        if number("application_id")? != i64::from(APPLICATION_ID) {
            return Err(AppError::damaged());
        }
        check_version(u32::try_from(number("user_version")?).unwrap_or(0))?;
        let check: String = store
            .db
            .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
        if check != "ok" {
            return Err(AppError::damaged());
        }
        Ok(store)
    }

    /// Creates the vault of `folder` with its first `meta` rows. Never touches an
    /// existing one.
    pub(crate) fn create(folder: &Path, meta: &[(&str, Vec<u8>)]) -> Result<Self, AppError> {
        let (path, new) = (folder.join(FILE), folder.join(NEW_FILE));
        let exists = || AppError::AlreadyExists("There is already a vault here.".into());
        if path.try_exists()? {
            return Err(exists());
        }
        // What an interrupted creation left: nobody ever got to use it.
        for leftover in [&new, &journal_of(&new)] {
            match fs::remove_file(leftover) {
                Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
        // The journal of a vault that is gone would be replayed over the new one.
        let journal = journal_of(&path);
        if journal.try_exists()? {
            fs::rename(&journal, folder.join("vault.db-journal.old"))?;
        }

        let mut store = Self::connect(&new, OpenFlags::SQLITE_OPEN_CREATE)?;
        let write = store.write()?;
        write.tx.execute_batch(SCHEMA)?;
        write
            .tx
            .pragma_update(None, "application_id", APPLICATION_ID)?;
        write
            .tx
            .pragma_update(None, "user_version", SCHEMA_VERSION)?;
        for (key, value) in meta {
            write.set_meta(key, value)?;
        }
        write.commit()?;
        store.db.close().map_err(|(_, e)| e)?;
        // Empty once the file is closed, and of no use under this name.
        let _ = fs::remove_file(journal_of(&new));

        // `rename` replaces its target: checked again, under the lock of the folder.
        if path.try_exists()? {
            return Err(exists());
        }
        fs::rename(&new, &path)?;
        OpenOptions::new().write(true).open(&path)?.sync_all()?;
        #[cfg(unix)]
        File::open(folder)?.sync_all()?;
        Self::open(folder)
    }

    fn connect(path: &Path, extra: OpenFlags) -> Result<Self, AppError> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX | extra;
        let db = Connection::open_with_flags(path, flags)?;
        db.execute_batch(
            "PRAGMA locking_mode = EXCLUSIVE;
             PRAGMA synchronous = FULL;
             PRAGMA secure_delete = ON;
             PRAGMA temp_store = MEMORY;
             PRAGMA trusted_schema = OFF;
             PRAGMA journal_mode = TRUNCATE;",
        )?;
        Ok(Self { db })
    }

    pub(crate) fn meta(&self, key: &str) -> Result<Option<Vec<u8>>, AppError> {
        Ok(self
            .db
            .prepare_cached("SELECT value FROM meta WHERE key = ?1")?
            .query_row([key], |row| row.get(0))
            .optional()?)
    }

    /// The current version of every item, tombstones included.
    pub(crate) fn current(&self) -> Result<Vec<Current>, AppError> {
        let mut query = self.db.prepare(
            "SELECT i.id, i.conflict, v.record FROM items i
             LEFT JOIN versions v ON v.id = i.id AND v.hlc = i.current",
        )?;
        let rows = query.query_map([], |row| {
            let id = Uuid::from_bytes(row.get(0)?);
            let record: Option<Vec<u8>> = row.get(2)?;
            Ok(Current {
                conflict: row.get(1)?,
                record: record.and_then(|json| parse(&json, &id).ok()),
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The items whose current version is a tombstone, with their history. A
    /// damaged one is left out.
    pub(crate) fn deleted(&self) -> Result<Vec<StoredItem>, AppError> {
        let ids: Vec<[u8; 16]> = self
            .db
            .prepare_cached("SELECT id FROM items WHERE deleted = 1")?
            .query_map([], |row| row.get(0))?
            .collect::<Result<_, _>>()?;
        Ok(ids
            .into_iter()
            .filter_map(|id| load(&self.db, &Uuid::from_bytes(id)).ok().flatten())
            .collect())
    }

    pub(crate) fn load(&self, id: &Uuid) -> Result<Option<StoredItem>, AppError> {
        load(&self.db, id)
    }

    /// Whether this id was ever used here, by a deleted item too.
    pub(crate) fn knows(&self, id: &Uuid) -> Result<bool, AppError> {
        Ok(self
            .db
            .prepare_cached("SELECT 1 FROM items WHERE id = ?1")?
            .exists([id.as_bytes()])?)
    }

    /// Starts a transaction; dropped without [`Write::commit`], it changes nothing.
    pub(crate) fn write(&mut self) -> Result<Write<'_>, AppError> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        Ok(Write { tx })
    }

    #[cfg(test)]
    pub(crate) fn db(&self) -> &Connection {
        &self.db
    }
}

pub(crate) struct Write<'a> {
    tx: Transaction<'a>,
}

impl Write<'_> {
    pub(crate) fn set_meta(&self, key: &str, value: &[u8]) -> Result<(), AppError> {
        self.tx
            .prepare_cached("INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)")?
            .execute(params![key, value])?;
        Ok(())
    }

    pub(crate) fn load(&self, id: &Uuid) -> Result<Option<StoredItem>, AppError> {
        load(&self.tx, id)
    }

    /// The number after the last change of any item.
    pub(crate) fn next_seq(&self) -> Result<u64, AppError> {
        let last: i64 = self
            .tx
            .query_row("SELECT ifnull(max(seq), 0) FROM items", [], |row| {
                row.get(0)
            })?;
        Ok(u64::try_from(last).unwrap_or(0).saturating_add(1))
    }

    /// Replaces `before`, what [`Write::load`] gave, by `after`.
    pub(crate) fn save(
        &self,
        before: Option<&StoredItem>,
        after: &StoredItem,
    ) -> Result<(), AppError> {
        let id = after.current.id.as_bytes();
        let has = |item: &StoredItem, version: &EncryptedItem| {
            versions(item).any(|other| other.hlc == version.hlc)
        };
        if let Some(before) = before {
            let mut delete = self
                .tx
                .prepare_cached("DELETE FROM versions WHERE id = ?1 AND hlc = ?2")?;
            for gone in versions(before).filter(|version| !has(after, version)) {
                delete.execute(params![id, gone.hlc.to_bytes()])?;
            }
        }
        let mut insert = self
            .tx
            .prepare_cached("INSERT INTO versions (id, hlc, record) VALUES (?1, ?2, ?3)")?;
        for new in versions(after).filter(|version| !before.is_some_and(|b| has(b, version))) {
            let record = serde_json::to_vec(new)
                .map_err(|_| AppError::Internal("A record cannot be serialized.".into()))?;
            insert.execute(params![id, new.hlc.to_bytes(), record])?;
        }
        self.tx
            .prepare_cached(
                "INSERT OR REPLACE INTO items (id, current, conflict, seq, deleted, size)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?
            .execute(params![
                id,
                after.current.hlc.to_bytes(),
                after.conflict,
                i64::try_from(after.local_seq).unwrap_or(i64::MAX),
                after.current.deleted,
                i64::try_from(after.current.blob.len()).unwrap_or(i64::MAX),
            ])?;
        Ok(())
    }

    /// Refuses a vault that would no longer fit in a backup file.
    pub(crate) fn check_capacity(&self) -> Result<(), AppError> {
        let (count, size): (i64, i64) = self.tx.query_row(
            "SELECT count(*), ifnull(sum(size), 0) FROM items WHERE deleted = 0",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let over = |value: i64, max: usize| usize::try_from(value).map_or(true, |v| v > max);
        if over(count, MAX_ITEMS) || over(size, MAX_VAULT_BYTES) {
            return Err(AppError::Invalid(
                "The vault would be too large to be backed up (100,000 items, about 48 MB).".into(),
            ));
        }
        Ok(())
    }

    /// Removes every version of the deleted items, except their tombstone.
    pub(crate) fn purge_deleted(&self) -> Result<(), AppError> {
        self.tx.execute_batch(
            "DELETE FROM versions WHERE EXISTS (
                 SELECT 1 FROM items i
                 WHERE i.id = versions.id AND i.deleted = 1 AND i.current <> versions.hlc);
             UPDATE items SET conflict = 0 WHERE deleted = 1 AND conflict <> 0;",
        )?;
        Ok(())
    }

    pub(crate) fn commit(self) -> Result<(), AppError> {
        Ok(self.tx.commit()?)
    }
}

fn check_version(version: u32) -> Result<(), AppError> {
    match version {
        SCHEMA_VERSION => Ok(()),
        0 => Err(AppError::damaged()),
        _ => Err(AppError::Unsupported(
            "This vault was made by a newer version of Sanctum. Update Sanctum to open it. \
             Nothing was changed."
                .into(),
        )),
    }
}

fn journal_of(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push("-journal");
    name.into()
}

fn versions(item: &StoredItem) -> impl Iterator<Item = &EncryptedItem> {
    item.history.iter().chain([&item.current])
}

fn parse(json: &[u8], id: &Uuid) -> Result<EncryptedItem, AppError> {
    serde_json::from_slice(json)
        .ok()
        .filter(|record: &EncryptedItem| record.id == *id)
        .ok_or_else(AppError::damaged)
}

/// An item with its history. A damaged version of the history is left out (and
/// left in the file).
fn load(db: &Connection, id: &Uuid) -> Result<Option<StoredItem>, AppError> {
    let row = db
        .prepare_cached("SELECT current, conflict, seq FROM items WHERE id = ?1")?
        .query_row([id.as_bytes()], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, bool>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })
        .optional()?;
    let Some((current_hlc, conflict, seq)) = row else {
        return Ok(None);
    };
    let (mut current, mut history) = (None, Vec::new());
    // The binary form of a timestamp sorts as the timestamp does.
    let mut query =
        db.prepare_cached("SELECT hlc, record FROM versions WHERE id = ?1 ORDER BY hlc")?;
    let mut rows = query.query([id.as_bytes()])?;
    while let Some(row) = rows.next()? {
        let is_current = row.get::<_, Vec<u8>>(0)? == current_hlc;
        match parse(&row.get::<_, Vec<u8>>(1)?, id) {
            Ok(record) if is_current => current = Some(record),
            Ok(record) => history.push(record),
            Err(error) if is_current => return Err(error),
            Err(_) => {}
        }
    }
    Ok(Some(StoredItem {
        current: current.ok_or_else(AppError::damaged)?,
        history,
        conflict,
        local_seq: u64::try_from(seq).unwrap_or(0),
    }))
}

/// The lock of a vault folder, held as long as the application runs. It covers a
/// folder without a vault too.
pub(crate) fn lock_folder(folder: &Path) -> Result<File, AppError> {
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(folder.join("vault.lock"))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(fs::TryLockError::WouldBlock) => Err(AppError::AlreadyExists(
            "Sanctum is already running with this vault.".into(),
        )),
        Err(fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use sanctum_core::vault::ItemKind;

    use super::*;
    use crate::testing::{app, note, options, PASSWORD};
    use crate::App;

    fn notes(app: &App) -> BTreeMap<String, String> {
        let list = app.list().unwrap();
        let read = |id| app.get_item(id).unwrap();
        list.iter()
            .map(|s| (s.name.clone(), read(s.id).notes.clone()))
            .collect()
    }

    fn copy(from: &Path, to: &Path) {
        for entry in fs::read_dir(from).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap();
            if name != "vault.lock" {
                fs::copy(&path, to.join(name)).unwrap();
            }
        }
    }

    /// The power goes out in the middle of a write that has already changed the
    /// file: the files are copied as they are at that moment.
    #[test]
    fn a_write_cut_in_the_middle_is_undone_at_the_next_opening() {
        let (folder, mut app) = app();
        for i in 0..30 {
            let text = format!("{i} ").repeat(5_000);
            app.save_item(note(&format!("note {i}"), &text)).unwrap();
        }
        let before = notes(&app);
        let file = fs::read(folder.path().join(FILE)).unwrap();

        let copies = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let store = app.store.as_mut().unwrap();
        // A tiny cache, so that the pages go to the disk before the commit.
        store.db().execute_batch("PRAGMA cache_size = 5").unwrap();
        let write = store.write().unwrap();
        write
            .tx
            .execute_batch("UPDATE versions SET record = zeroblob(length(record))")
            .unwrap();
        for to in &copies {
            copy(folder.path(), to.path());
        }
        drop(write);
        assert_eq!(notes(&app), before);
        drop(app);

        assert_ne!(fs::read(copies[0].path().join(FILE)).unwrap(), file);
        let mut cut = App::open_with(copies[0].path(), options()).unwrap();
        cut.unlock(PASSWORD).unwrap();
        assert_eq!((notes(&cut), cut.unreadable_items()), (before.clone(), 0));

        // The control: the journal is what saves the vault.
        fs::remove_file(copies[1].path().join("vault.db-journal")).unwrap();
        let mut broken = App::open_with(copies[1].path(), options()).unwrap();
        broken.unlock(PASSWORD).unwrap();
        assert!(broken.unreadable_items() > 0);

        let mut app = App::open_with(folder.path(), options()).unwrap();
        app.unlock(PASSWORD).unwrap();
        assert_eq!(notes(&app), before);
    }

    #[test]
    fn a_full_disk_changes_nothing() {
        let (folder, mut app) = app();
        let saved = app.save_item(note("a", "first")).unwrap();
        let limit = |app: &App, pages: &str| {
            let db = app.store.as_ref().unwrap().db();
            db.query_row(&format!("PRAGMA max_page_count = {pages}"), [], |_| Ok(()))
                .unwrap();
        };
        limit(&app, "1");
        let mut big = saved.clone();
        big.notes = "x".repeat(100_000);
        let error = app.save_item(big.clone()).unwrap_err();
        assert_eq!(error.code(), "io");
        assert!(error.message().contains("full"), "{error}");
        assert_eq!(app.get_item(saved.id).unwrap(), saved);
        assert_eq!(app.list().unwrap()[0].updated_ms, saved.updated_ms);

        limit(&app, "100000");
        app.save_item(big.clone()).unwrap();
        drop(app);
        let mut app = App::open_with(folder.path(), options()).unwrap();
        app.unlock(PASSWORD).unwrap();
        assert_eq!(app.get_item(saved.id).unwrap().notes, big.notes);
    }

    #[test]
    fn a_damaged_item_does_not_take_the_others_with_it() {
        let (_folder, mut app) = app();
        let mut folder = note("folder", "");
        folder.kind = ItemKind::Folder;
        let folder = app.save_item(folder).unwrap();
        let mut inside = note("inside", "text");
        inside.folder_id = Some(folder.id);
        app.save_item(inside).unwrap();
        app.store
            .as_ref()
            .unwrap()
            .db()
            .execute(
                "UPDATE versions SET record = x'7b7d' WHERE id = ?1",
                [folder.id.as_bytes()],
            )
            .unwrap();
        app.lock();
        app.unlock(PASSWORD).unwrap();
        assert_eq!(app.unreadable_items(), 1);
        let list = app.list().unwrap();
        assert_eq!((list.len(), list[0].folder_id), (1, None));
        // It is shown at the root, and can be saved from there.
        let mut item = app.get_item(list[0].id).unwrap();
        item.notes = "edited".into();
        assert_eq!(app.save_item(item).unwrap().folder_id, None);

        let export = app
            .export_vault(crate::ExportMode::Plain, PASSWORD, None)
            .unwrap();
        assert_eq!((export.items, export.skipped), (1, 1));
    }

    #[test]
    fn emptying_the_trash_erases_the_ciphertext() {
        let (folder, mut app) = app();
        let item = app.save_item(note("a", &"text ".repeat(4_000))).unwrap();
        let stored = app.store().unwrap().load(&item.id).unwrap().unwrap();
        // A piece of the record, as it is in the file.
        let record = serde_json::to_vec(&stored.current).unwrap();
        let piece = &record[record.len() - 600..record.len() - 500];
        let in_file = || {
            let file = fs::read(folder.path().join(FILE)).unwrap();
            file.windows(piece.len()).any(|window| window == piece)
        };
        app.delete_item(item.id).unwrap();
        assert!(in_file());
        app.empty_trash().unwrap();
        assert!(!in_file());
        assert!(app.list_trash().unwrap().is_empty());
        assert_eq!(app.restore_item(item.id).unwrap_err().code(), "not_found");
        // The tombstone stays, and is still genuine.
        assert!(app.store().unwrap().knows(&item.id).unwrap());
        app.lock();
        app.unlock(PASSWORD).unwrap();
        assert_eq!(app.unreadable_items(), 0);
    }

    #[test]
    fn a_vault_that_could_not_be_backed_up_is_refused() {
        let (_folder, mut app) = app();
        for i in 0..3 {
            app.save_item(note(&format!("{i}"), &"x".repeat(15 << 20)))
                .unwrap();
        }
        let error = app.save_item(note("3", &"x".repeat(15 << 20))).unwrap_err();
        assert_eq!(error.code(), "invalid");
        assert_eq!(app.list().unwrap().len(), 3);
        // What was accepted can be exported.
        app.save_item(note("3", &"x".repeat((3 << 20) - 10_000)))
            .unwrap();
        let export = app.export_vault(crate::ExportMode::Encrypted, PASSWORD, Some(PASSWORD));
        assert_eq!(export.unwrap().items, 4);
    }

    #[test]
    fn a_clock_from_the_future_is_not_taken_back() {
        let (_folder, mut app) = app();
        let hlc = |app: &App, id| {
            let stored = app.store().unwrap().load(&id).unwrap().unwrap();
            stored.current.hlc
        };
        let now = app.now();
        let real = app.options.clock.clone();
        app.options.clock = std::sync::Arc::new(move || now + 400 * 86_400_000);
        let mut old = app.save_item(note("a", "from the future")).unwrap();
        app.lock();
        app.options.clock = real;
        app.unlock(PASSWORD).unwrap();
        let new = app.save_item(note("b", "now")).unwrap();
        assert!(hlc(&app, new.id).wall_ms < now + 86_400_000);
        // An edit still follows the version from the future.
        let before = hlc(&app, old.id);
        old.notes = "edited".into();
        app.save_item(old.clone()).unwrap();
        assert!(hlc(&app, old.id) > before);
        assert_eq!(app.get_item(old.id).unwrap().notes, "edited");
    }
}
