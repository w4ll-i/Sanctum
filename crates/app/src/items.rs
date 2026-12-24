//! Items, folders and the trash.

use sanctum_core::import::MAX_PER_ITEM;
use sanctum_core::sync::merge::{unresolved_heads, StoredItem};
use sanctum_core::vault::{
    decrypt_item, EncryptedItem, Icon, Item, ItemKind, PasswordHistoryEntry, MAX_CUSTOM_ICON_BYTES,
};
use uuid::Uuid;

use crate::app::{new_id, App, Change};
use crate::totp::Totp;
use crate::types::{ItemType, Summary};
use crate::{AppError, TotpCode};

/// Most old passwords kept in an item: as many as an import can bring. The oldest
/// goes first.
const MAX_HISTORY: usize = MAX_PER_ITEM;

impl App {
    /// Folders included, trash excluded, in no particular order.
    pub fn list(&self) -> Result<Vec<Summary>, AppError> {
        let session = self.session()?;
        let tree = session.tree();
        let placed = session.summaries.values().map(|summary| {
            let mut summary = summary.clone();
            // An unreadable folder must not hide what it holds.
            summary.folder_id = summary.folder_id.filter(|id| tree.has(id));
            summary
        });
        Ok(placed.collect())
    }

    /// The whole item, secrets included, except the private key of a passkey: the
    /// interface has no use for it.
    pub fn get_item(&self, id: Uuid) -> Result<Item, AppError> {
        let (_, mut item) = self.read(&id)?;
        let tree = self.session()?.tree();
        item.folder_id = item.folder_id.filter(|id| tree.has(id));
        Ok(for_interface(item))
    }

    /// Creates an item (nil id) or replaces one, and returns it as saved.
    ///
    /// - The id of a new item, the dates and the password history are set here:
    ///   what `item` says of them is ignored. A replaced password goes to the front
    ///   of the history, which holds 256.
    /// - Empty URLs are left out. Nothing else is altered, or trimmed.
    /// - Saving an item without a change writes nothing.
    /// - A conflict stays flagged, unless [`App::conflict_versions`] has shown all
    ///   of it since the last change: then the item saved settles it.
    ///
    /// `unsupported` for a passkey: they can be listed, moved and deleted only.
    pub fn save_item(&mut self, mut item: Item) -> Result<Item, AppError> {
        self.session()?;
        let invalid = |text: &'static str| Err(AppError::Invalid(text.into()));
        if let ItemKind::Login(login) = &mut item.kind {
            login.uris.retain(|uri| !uri.trim().is_empty());
            login.totp = login.totp.take().filter(|totp| !totp.trim().is_empty());
            if login.uris.len() > MAX_PER_ITEM {
                return invalid("An item can have at most 256 addresses.");
            }
        }
        if item.custom_fields.len() > MAX_PER_ITEM {
            return invalid("An item can have at most 256 custom fields.");
        }
        if item.name.trim().is_empty() {
            return invalid("The item needs a name.");
        }
        if !item.icon.as_ref().is_none_or(valid_icon) {
            return invalid("This icon cannot be used.");
        }

        let old = if item.id.is_nil() {
            None
        } else {
            Some(self.read(&item.id)?.1)
        };
        if matches!(item.kind, ItemKind::Passkey(_)) {
            return Err(AppError::Unsupported(
                "Passkeys cannot be created or edited in this version.".into(),
            ));
        }
        let now = self.now();
        match &old {
            None => {
                item.id = new_id()?;
                item.created_ms = now;
                item.password_history.clear();
            }
            Some(old) => {
                if ItemType::of(&old.kind) != ItemType::of(&item.kind) {
                    return invalid("The type of an item cannot change.");
                }
                item.created_ms = old.created_ms;
                item.password_history.clone_from(&old.password_history);
                if let Some(password) = replaced_password(old, &item) {
                    let entry = PasswordHistoryEntry {
                        password: password.to_owned(),
                        changed_ms: now,
                    };
                    item.password_history.insert(0, entry);
                    item.password_history.truncate(MAX_HISTORY);
                }
            }
        }
        let totp = |item: &Item| match &item.kind {
            ItemKind::Login(login) => login.totp.clone().map(zeroize::Zeroizing::new),
            _ => None,
        };
        if let Some(key) = totp(&item) {
            // One that an import brought does not block an edit of the rest.
            if old.as_ref().and_then(totp).as_ref() != Some(&key) {
                Totp::parse(&key)?;
            }
        }
        if old.as_ref().map(|old| old.folder_id) != Some(item.folder_id) {
            let folder = (item.kind == ItemKind::Folder).then_some(item.id);
            let tree = self.session()?.tree();
            tree.check_move(folder, item.folder_id)?;
        }

        if let Some(old) = &old {
            item.updated_ms = old.updated_ms;
            let settles = self.session()?.shown_conflicts.contains_key(&item.id);
            if item == *old && !settles {
                return Ok(item);
            }
        }
        item.updated_ms = now;
        self.apply(vec![Change::Put(item.clone())])?;
        Ok(item)
    }

    /// The other versions of an item in conflict, newest first; empty without a
    /// conflict. Having called this, the next save or deletion of the item settles
    /// the conflict. For the synchronization to come: nothing in a standalone vault
    /// makes a conflict.
    pub fn conflict_versions(&mut self, id: Uuid) -> Result<Vec<Item>, AppError> {
        let (stored, _) = self.read(&id)?;
        let heads = unresolved_heads(&stored);
        let account = self.session()?.account.clone();
        let versions = stored.history.iter().rev();
        let items = versions
            .filter(|version| heads.contains(&version.hlc) && !version.deleted)
            .map(|version| decrypt_item(account.account_key(), version).map(for_interface))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| AppError::damaged())?;
        if !heads.is_empty() {
            self.session_mut()?.shown_conflicts.insert(id, heads);
        }
        Ok(items)
    }

    /// Does not change the date of the item.
    pub fn set_favorite(&mut self, id: Uuid, favorite: bool) -> Result<(), AppError> {
        let (_, mut item) = self.read(&id)?;
        if item.favorite == favorite {
            return Ok(());
        }
        item.favorite = favorite;
        self.apply(vec![Change::Put(item)])
    }

    /// Moves items and folders, all or none. `None` is the root. Does not change
    /// their date.
    pub fn move_items(&mut self, ids: &[Uuid], folder_id: Option<Uuid>) -> Result<(), AppError> {
        let session = self.session()?;
        let mut folders = Vec::new();
        for id in ids {
            let summary = session.summaries.get(id).ok_or_else(AppError::no_item)?;
            if summary.item_type == ItemType::Folder {
                folders.push(*id);
            }
        }
        session.tree().check_move(folders, folder_id)?;
        self.relocate(ids.iter().copied(), folder_id)
            .and_then(|changes| self.apply(changes))
    }

    /// Puts an item in the trash. What a folder holds moves to its parent.
    pub fn delete_item(&mut self, id: Uuid) -> Result<(), AppError> {
        let session = self.session()?;
        let summary = session.summaries.get(&id).ok_or_else(AppError::no_item)?;
        let mut changes = Vec::new();
        if summary.item_type == ItemType::Folder {
            let tree = session.tree();
            let parent = summary.folder_id.filter(|id| tree.has(id));
            let inside = session.summaries.values();
            let inside: Vec<Uuid> = inside
                .filter(|s| s.folder_id == Some(id))
                .map(|s| s.id)
                .collect();
            changes = self.relocate(inside.into_iter(), parent)?;
        }
        changes.push(Change::Delete(id));
        self.apply(changes)
    }

    /// The deleted items that can still be restored, last deleted first.
    pub fn list_trash(&self) -> Result<Vec<Summary>, AppError> {
        let key = self.session()?.account.account_key();
        let mut deleted = self.store()?.deleted()?;
        deleted.sort_by_key(|stored| std::cmp::Reverse(stored.current.hlc));
        let items = deleted
            .iter()
            .filter_map(last_live)
            .filter_map(|record| decrypt_item(key, record).ok());
        Ok(items.map(|item| Summary::of(&item, false)).collect())
    }

    /// Takes an item out of the trash, to its folder, or to the root if that is
    /// gone. What a deleted folder held is not moved back into it.
    pub fn restore_item(&mut self, id: Uuid) -> Result<(), AppError> {
        let session = self.session()?;
        let stored = self.store()?.load(&id)?;
        let record = stored
            .as_ref()
            .filter(|stored| stored.current.deleted)
            .and_then(last_live)
            .ok_or_else(AppError::no_item)?;
        let mut item =
            decrypt_item(session.account.account_key(), record).map_err(|_| AppError::damaged())?;
        let folder = (item.kind == ItemKind::Folder).then_some(id);
        let place = session.tree().check_move(folder, item.folder_id);
        if place.is_err() {
            item.folder_id = None;
        }
        self.apply(vec![Change::Put(item)])
    }

    /// Erases the content of the deleted items for good. Their ids stay, marked as
    /// deleted, for the synchronization to come.
    pub fn empty_trash(&mut self) -> Result<(), AppError> {
        let (store, _) = self.parts()?;
        let write = store.write()?;
        write.purge_deleted()?;
        write.commit()
    }

    /// `not_found` if the item has no key, `invalid` or `unsupported` if the one
    /// it has cannot be used.
    pub fn totp_code(&self, id: Uuid) -> Result<TotpCode, AppError> {
        let (_, item) = self.read(&id)?;
        match &item.kind {
            ItemKind::Login(login) => match &login.totp {
                Some(key) => Ok(Totp::parse(key)?.code(self.now())),
                None => Err(no_totp()),
            },
            _ => Err(no_totp()),
        }
    }

    /// The changes that put `ids` in `folder_id`, for those that are not there.
    fn relocate(
        &self,
        ids: impl Iterator<Item = Uuid>,
        folder_id: Option<Uuid>,
    ) -> Result<Vec<Change>, AppError> {
        let mut changes = Vec::new();
        for id in ids {
            let (_, mut item) = self.read(&id)?;
            if item.folder_id != folder_id {
                item.folder_id = folder_id;
                changes.push(Change::Put(item));
            }
        }
        Ok(changes)
    }
}

fn no_totp() -> AppError {
    AppError::NotFound("This item has no one-time code.".into())
}

/// The last version before the deletion.
fn last_live(stored: &StoredItem) -> Option<&EncryptedItem> {
    stored.history.iter().rev().find(|version| !version.deleted)
}

fn replaced_password<'a>(old: &'a Item, new: &Item) -> Option<&'a str> {
    match (&old.kind, &new.kind) {
        (ItemKind::Login(old), ItemKind::Login(new)) => {
            (!old.password.is_empty() && old.password != new.password).then_some(&old.password)
        }
        _ => None,
    }
}

/// A plain name for a builtin icon, a common image for a custom one: both end up
/// in the page.
pub(crate) fn valid_icon(icon: &Icon) -> bool {
    match icon {
        Icon::Builtin(name) => {
            (1..=32).contains(&name.len())
                && name
                    .bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
        }
        Icon::Custom { mime, data } => {
            let images = ["image/png", "image/jpeg", "image/webp", "image/gif"];
            images.contains(&mime.as_str()) && data.len() <= MAX_CUSTOM_ICON_BYTES
        }
    }
}

/// An item as the interface may see it: without the private key of a passkey.
fn for_interface(mut item: Item) -> Item {
    if let ItemKind::Passkey(passkey) = &mut item.kind {
        zeroize::Zeroize::zeroize(&mut passkey.private_key_pkcs8);
    }
    item
}

#[cfg(test)]
mod tests {
    use sanctum_core::identity::DeviceId;
    use sanctum_core::sync::hlc::HlcClock;
    use sanctum_core::sync::merge::{apply_local, edit_hlc, ItemStore, MemoryStore};
    use sanctum_core::vault::{encrypt_item, PasskeyData};

    use super::*;
    use crate::testing::{app, note};

    /// Another device edits the first version of `id` while this one edits it too.
    fn concurrent_edit(app: &mut App, id: Uuid) {
        let now = app.now();
        let (store, session) = app.parts().unwrap();
        let before = store.load(&id).unwrap().unwrap();
        let first = before.history.first().unwrap();
        let key = session.account.account_key();
        let mut item = decrypt_item(key, first).unwrap();
        item.notes = "their edit".into();
        let mut clock = HlcClock::new(DeviceId([9; 16]));
        let hlc = edit_hlc(&mut clock, Some(&first.hlc), now);
        let theirs = encrypt_item(key, &item, hlc, Some(first.hlc), &[]).unwrap();
        let mut memory = MemoryStore::new();
        memory.put(before.clone());
        apply_local(&mut memory, theirs);
        let after = memory.get(&id).unwrap();
        let write = store.write().unwrap();
        write.save(Some(&before), &after).unwrap();
        write.commit().unwrap();
    }

    #[test]
    fn a_conflict_is_settled_only_once_it_was_shown() {
        let (_folder, mut app) = app();
        let mut item = app.save_item(note("a", "first")).unwrap();
        item.notes = "my edit".into();
        app.save_item(item.clone()).unwrap();
        concurrent_edit(&mut app, item.id);

        let conflict = |app: &App| app.list().unwrap()[0].conflict;
        let notes = |items: Vec<Item>| -> Vec<String> {
            items.iter().map(|item| item.notes.clone()).collect()
        };
        // Not shown: an edit leaves the flag, and the other version.
        item.notes = "second edit".into();
        app.save_item(item.clone()).unwrap();
        assert!(conflict(&app));
        let shown = notes(app.conflict_versions(item.id).unwrap());
        assert_eq!(shown.len(), 1);
        assert_ne!(shown[0], "second edit");

        // Shown: even the same content, saved again, is a decision.
        app.save_item(item.clone()).unwrap();
        assert!(!conflict(&app));
        assert!(app.conflict_versions(item.id).unwrap().is_empty());
        assert_eq!(app.get_item(item.id).unwrap().notes, "second edit");
    }

    /// Both ways of reading a whole item go through `for_interface`.
    #[test]
    fn the_private_key_of_a_passkey_is_removed() {
        let mut item = note("key", "");
        item.kind = ItemKind::Passkey(PasskeyData {
            rp_id: "example.com".into(),
            rp_name: String::new(),
            user_handle: vec![1],
            user_name: "ann".into(),
            credential_id: vec![2],
            private_key_pkcs8: vec![3; 32],
            alg: -7,
            sign_count: 0,
        });
        let ItemKind::Passkey(shown) = for_interface(item).kind.clone() else {
            panic!("the type changed");
        };
        assert!(shown.private_key_pkcs8.is_empty());
        assert_eq!(
            (shown.credential_id.as_slice(), shown.user_name.as_str()),
            (&[2][..], "ann")
        );
    }
}
