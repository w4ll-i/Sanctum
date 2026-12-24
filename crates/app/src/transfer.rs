//! Imports, backups and exports. The shell reads and writes the files.

use std::collections::HashMap;
use std::fmt;

use sanctum_core::account;
use sanctum_core::backup::{self, Backup};
use sanctum_core::import::{import, import_sanctum_v1, ImportFormat as CoreFormat, ImportResult};
use sanctum_core::vault::{decrypt_item, Item, ItemKind};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::account::check_new_password;
use crate::app::{new_id, App, Change, Finish, Job};
use crate::items::valid_icon;
use crate::types::{ExportMode, ImportFormat, ImportPreview};
use crate::AppError;

/// Parsed items that wait for [`App::import_commit`]. They wipe themselves when
/// dropped.
pub(crate) struct PendingImport {
    items: Vec<Item>,
    /// Their ids mean something.
    is_backup: bool,
}

/// A file to write, as [`App::export_vault`] makes it.
pub struct Export {
    pub data: Zeroizing<Vec<u8>>,
    /// How many items it holds, folders included.
    pub items: usize,
    /// How many could not be decrypted and are **not** in it: tell the user.
    pub skipped: usize,
}

impl fmt::Debug for Export {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Export")
            .field("items", &self.items)
            .field("skipped", &self.skipped)
            .finish_non_exhaustive()
    }
}

impl App {
    /// Reads a file and keeps its items aside until [`App::import_commit`] or
    /// [`App::import_cancel`]. An earlier pending import is dropped.
    ///
    /// `wrong_password` also means that the file needs a password and `password`
    /// is `None`.
    pub fn import_open(
        &mut self,
        format: ImportFormat,
        data: &[u8],
        password: Option<&str>,
    ) -> Result<ImportPreview, AppError> {
        self.import_open_job(format, data, password)?.run(self)
    }

    /// See [`Job`]. Slow for `sanctum_v1`, `sanctum_backup` and large files.
    pub fn import_open_job<'a>(
        &self,
        format: ImportFormat,
        data: &'a [u8],
        password: Option<&'a str>,
    ) -> Result<Job<'a, ImportPreview>, AppError> {
        self.session()?;
        let now = self.now();
        Ok(self.job(move || {
            let ImportResult {
                mut items,
                mut warnings,
            } = parse(format, data, password, now)?;
            let mut icons = 0;
            for item in &mut items {
                if !item.icon.as_ref().is_none_or(valid_icon) {
                    item.icon = None;
                    icons += 1;
                }
            }
            if icons > 0 {
                warnings.push(format!("icons not imported (count: {icons})"));
            }
            let folders = count_folders(&items);
            let preview = ImportPreview {
                items: items.len() - folders,
                folders,
                warnings,
            };
            let pending = PendingImport {
                items,
                is_backup: format == ImportFormat::SanctumBackup,
            };
            Ok(Box::new(move |app: &mut App| {
                app.session_mut()?.import = Some(pending);
                Ok(preview)
            }) as Finish<'a, _>)
        }))
    }

    /// Adds the pending items, all or none, and returns how many were added,
    /// without the folders.
    ///
    /// From a backup, an item keeps its id if it is free. One that is here with the
    /// same content is skipped. One that is here with another content, or that was
    /// deleted here, is added under a new id; links to folders follow. The
    /// dates do not count as content; the folder does.
    ///
    /// A folder nested too deep, or inside itself, goes to the root.
    ///
    /// The pending import is gone afterwards, even after an error.
    pub fn import_commit(&mut self) -> Result<usize, AppError> {
        let import = self.session_mut()?.import.take();
        let PendingImport {
            mut items,
            is_backup,
        } = import.ok_or_else(|| AppError::NotFound("There is nothing to import.".into()))?;
        if is_backup {
            items = self.without_duplicates(items)?;
        }
        self.session()?.tree().arrange(&mut items);
        let added = items.len() - count_folders(&items);
        if !items.is_empty() {
            self.apply(items.into_iter().map(Change::Put).collect())?;
        }
        Ok(added)
    }

    /// Never fails: without a pending import there is nothing to do.
    pub fn import_cancel(&mut self) {
        if let Some(session) = &mut self.session {
            session.import = None;
        }
    }

    /// The whole vault as a backup file, trash excluded. `password` is the master
    /// password. `export_password` is needed in encrypted mode (12 characters), and
    /// ignored in plain mode.
    pub fn export_vault(
        &mut self,
        mode: ExportMode,
        password: &str,
        export_password: Option<&str>,
    ) -> Result<Export, AppError> {
        self.export_vault_job(mode, password, export_password)?
            .run(self)
    }

    /// See [`Job`].
    pub fn export_vault_job<'a>(
        &self,
        mode: ExportMode,
        password: &'a str,
        export_password: Option<&'a str>,
    ) -> Result<Job<'a, Export>, AppError> {
        let session = self.session()?;
        let encrypt_with = match (mode, export_password) {
            (ExportMode::Plain, _) => None,
            (ExportMode::Encrypted, Some(password)) => {
                check_new_password(password)?;
                Some(password)
            }
            (ExportMode::Encrypted, None) => {
                return Err(AppError::Invalid(
                    "An encrypted export needs a password.".into(),
                ))
            }
        };
        let (bundle, kdf) = (self.bundle()?, self.options.kdf);
        let account = session.account.clone();
        let records = self.store()?.current()?;
        Ok(self.job(move || {
            account::unlock(password, &bundle)?;
            let (mut items, mut skipped) = (Vec::with_capacity(records.len()), 0);
            for current in records {
                match current.record {
                    Some(record) if record.deleted => {}
                    Some(record) => match decrypt_item(account.account_key(), &record) {
                        Ok(item) => items.push(item),
                        Err(_) => skipped += 1,
                    },
                    None => skipped += 1,
                }
            }
            let data = match encrypt_with {
                None => backup::write_plain(&items),
                Some(password) => {
                    backup::write_encrypted(&items, password, kdf).map(Zeroizing::new)
                }
            };
            let export = Export {
                data: data.map_err(AppError::from_input)?,
                items: items.len(),
                skipped,
            };
            Ok(Box::new(move |_: &mut App| Ok(export)) as Finish<'a, _>)
        }))
    }

    /// The items of a backup that are to be added, with their final ids and links.
    fn without_duplicates(&self, items: Vec<Item>) -> Result<Vec<Item>, AppError> {
        let (store, session) = (self.store()?, self.session()?);
        let mut ids: HashMap<Uuid, Uuid> = HashMap::with_capacity(items.len());
        let mut added = Vec::with_capacity(items.len());
        for mut item in items {
            let old = item.id;
            if session.summaries.contains_key(&old) && same_content(&self.read(&old)?.1, &item) {
                ids.insert(old, old);
                continue;
            }
            if store.knows(&old)? {
                item.id = new_id()?;
            }
            ids.insert(old, item.id);
            added.push(item);
        }
        for item in &mut added {
            item.folder_id = item.folder_id.map(|id| *ids.get(&id).unwrap_or(&id));
        }
        Ok(added)
    }
}

fn count_folders(items: &[Item]) -> usize {
    let folders = items.iter().filter(|item| item.kind == ItemKind::Folder);
    folders.count()
}

fn same_content(a: &Item, b: &Item) -> bool {
    a.kind == b.kind
        && a.name == b.name
        && a.folder_id == b.folder_id
        && a.favorite == b.favorite
        && a.icon == b.icon
        && a.notes == b.notes
        && a.custom_fields == b.custom_fields
        && a.password_history == b.password_history
}

fn parse(
    format: ImportFormat,
    data: &[u8],
    password: Option<&str>,
    now: u64,
) -> Result<ImportResult, AppError> {
    let needs_password = || AppError::WrongPassword("This file needs its password.".into());
    let core = match format {
        ImportFormat::BitwardenJson => CoreFormat::BitwardenJson,
        ImportFormat::BitwardenCsv => CoreFormat::BitwardenCsv,
        ImportFormat::ChromeCsv => CoreFormat::ChromeCsv,
        ImportFormat::FirefoxCsv => CoreFormat::FirefoxCsv,
        ImportFormat::OnePasswordCsv => CoreFormat::OnePasswordCsv,
        ImportFormat::KeePassXml => CoreFormat::KeePassXml,
        ImportFormat::KeePassCsv => CoreFormat::KeePassCsv,
        ImportFormat::SanctumV1 => {
            let password = password.ok_or_else(needs_password)?;
            return import_sanctum_v1(data, password, now).map_err(AppError::from_import);
        }
        ImportFormat::SanctumBackup => {
            return match backup::read(data, password).map_err(AppError::from_import)? {
                Backup::Items(items) => Ok(ImportResult {
                    items,
                    warnings: Vec::new(),
                }),
                Backup::PasswordRequired => Err(needs_password()),
            };
        }
    };
    import(core, data, now).map_err(AppError::from_import)
}
