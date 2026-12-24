//! The application state: a folder, its vault file, and the unlocked session.

use std::collections::HashMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use sanctum_core::account::{open_device_seed, AccountBundle, UnlockedAccount};
use sanctum_core::generator;
use sanctum_core::identity::DeviceId;
use sanctum_core::kdf::KdfParams;
use sanctum_core::sync::hlc::{Hlc, HlcClock, MAX_DRIFT_MS};
use sanctum_core::sync::merge::{apply_local, edit_hlc, unresolved_heads, ItemStore, StoredItem};
use sanctum_core::vault::{
    decrypt_item, encrypt_item, tombstone, verify_item, EncryptedItem, Item,
};
use serde::de::DeserializeOwned;
use serde::Serialize;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::folders::Tree;
use crate::health::BreachCheck;
use crate::store::{self, Store};
use crate::transfer::PendingImport;
use crate::types::{PassphraseOptions, PasswordOptions, Settings, State, Status, Summary};
use crate::AppError;

/// Names of the rows of `meta`.
pub(crate) const BUNDLE: &str = "bundle";
pub(crate) const DEVICE_ID: &str = "device_id";
pub(crate) const DEVICE_SEED: &str = "device_seed";
pub(crate) const DEVICE_LIST: &str = "device_list";
pub(crate) const CLOCK: &str = "clock";
pub(crate) const SETTINGS: &str = "settings";

/// What an [`App`] takes from outside.
#[derive(Clone)]
pub struct Options {
    /// The cost of the passwords set from now on. The default,
    /// [`KdfParams::DESKTOP`], is the one to ship.
    pub kdf: KdfParams,
    /// The time, in milliseconds since the Unix epoch.
    pub clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    /// The name of this device in the signed device list. **It is readable in the
    /// vault file.**
    pub device_name: String,
    /// What [`Status::version`] says.
    pub version: String,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            kdf: KdfParams::DESKTOP,
            clock: Arc::new(|| {
                let now = SystemTime::now().duration_since(UNIX_EPOCH);
                now.map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            }),
            device_name: "Sanctum desktop".into(),
            version: env!("CARGO_PKG_VERSION").into(),
        }
    }
}

/// One vault folder, locked or not. Methods are the commands of the contract.
pub struct App {
    pub(crate) folder: PathBuf,
    pub(crate) options: Options,
    /// `None` until the vault is created.
    pub(crate) store: Option<Store>,
    settings: Settings,
    pub(crate) session: Option<Session>,
    /// Raised by every lock: a job started before it must not finish after.
    epoch: u64,
    active_ms: u64,
    /// Last field: released once the vault file is closed.
    _lock: File,
}

/// What exists only while the vault is unlocked.
pub(crate) struct Session {
    pub(crate) account: Arc<UnlockedAccount>,
    device: DeviceId,
    clock: HlcClock,
    pub(crate) summaries: HashMap<Uuid, Summary>,
    unreadable: usize,
    /// The conflicting versions that were shown, by item.
    pub(crate) shown_conflicts: HashMap<Uuid, Vec<Hlc>>,
    pub(crate) import: Option<PendingImport>,
    pub(crate) breaches: Option<BreachCheck>,
}

impl Session {
    pub(crate) fn tree(&self) -> Tree {
        Tree::of(self.summaries.values())
    }

    /// A copy of the clock, to stamp a write with: it replaces the original once
    /// the write is on the disk.
    pub(crate) fn draft_clock(&self) -> HlcClock {
        HlcClock::restore(self.device, self.clock.last())
    }

    pub(crate) fn set_clock(&mut self, clock: HlcClock) {
        self.clock = clock;
    }

    pub(crate) fn device(&self) -> DeviceId {
        self.device
    }
}

/// One change of [`App::apply`].
#[allow(clippy::large_enum_variant)] // Nearly all of them are `Put`.
pub(crate) enum Change {
    Put(Item),
    Delete(Uuid),
}

impl App {
    /// Opens a folder, created if needed, with or without a vault in it.
    ///
    /// # Errors
    ///
    /// `io` if another process has it open, or the vault is damaged;
    /// `unsupported` if the vault is of a newer version, which is left untouched.
    /// There is no `App` then: the shell shows the message and stops.
    pub fn open(folder: &Path) -> Result<Self, AppError> {
        Self::open_with(folder, Options::default())
    }

    /// [`App::open`] with other [`Options`].
    pub fn open_with(folder: &Path, options: Options) -> Result<Self, AppError> {
        fs::create_dir_all(folder)?;
        let lock = store::lock_folder(folder)?;
        let store = if Store::exists(folder)? {
            Some(Store::open(folder)?)
        } else {
            None
        };
        // Unreadable settings are no reason to refuse the vault.
        let settings = match &store {
            Some(store) => store.meta(SETTINGS)?,
            None => None,
        };
        let settings = settings.and_then(|json| serde_json::from_slice(&json).ok());
        Ok(Self {
            folder: folder.to_owned(),
            options,
            store,
            settings: settings.unwrap_or_default(),
            session: None,
            epoch: 0,
            active_ms: 0,
            _lock: lock,
        })
    }

    pub fn status(&self) -> Status {
        Status {
            state: match (&self.store, &self.session) {
                (None, _) => State::New,
                (_, None) => State::Locked,
                (_, Some(_)) => State::Unlocked,
            },
            vault_path: self.folder.join(store::FILE).display().to_string(),
            version: self.options.version.clone(),
        }
    }

    /// Wipes the keys, the summaries, a pending import and a breach check. Any
    /// [`Job`] still running will fail. Never fails, and can be repeated.
    pub fn lock(&mut self) {
        self.session = None;
        self.epoch += 1;
    }

    pub fn get_settings(&self) -> Settings {
        self.settings.clone()
    }

    /// While the vault is locked, only the language and the theme can change:
    /// the others protect it. Before there is a vault, settings are kept in memory
    /// and stored with it.
    pub fn set_settings(&mut self, settings: Settings) -> Result<(), AppError> {
        settings.validate()?;
        if let Some(store) = &mut self.store {
            let harmless = Settings {
                language: settings.language,
                theme: settings.theme,
                ..self.settings.clone()
            };
            if self.session.is_none() && settings != harmless {
                return Err(AppError::Locked);
            }
            let write = store.write()?;
            write.set_meta(SETTINGS, &to_json(&settings)?)?;
            write.commit()?;
        }
        self.settings = settings;
        Ok(())
    }

    /// Notes that the user is there.
    pub fn activity(&mut self) {
        self.active_ms = self.now();
    }

    /// Locks if nothing happened for `auto_lock_minutes`; whether it did. The
    /// shell calls it every few seconds and sends the event `locked` on `true`.
    pub fn lock_if_idle(&mut self) -> bool {
        let now = self.now();
        // The clock of the system went back.
        self.active_ms = self.active_ms.min(now);
        let limit = u64::from(self.settings.auto_lock_minutes) * 60_000;
        let idle = self.session.is_some() && limit > 0 && now - self.active_ms >= limit;
        if idle {
            self.lock();
        }
        idle
    }

    /// How many items could not be decrypted at unlock (a damaged or altered
    /// file). They are in no list, and [`App::export_vault`] leaves them out.
    pub fn unreadable_items(&self) -> usize {
        self.session.as_ref().map_or(0, |s| s.unreadable)
    }

    pub fn generate_password(&self, o: &PasswordOptions) -> Result<Zeroizing<String>, AppError> {
        generator::generate_password(&generator::PasswordOptions {
            length: o.length,
            lower: o.lower,
            upper: o.upper,
            digits: o.digits,
            symbols: o.symbols,
            avoid_ambiguous: o.exclude_ambiguous,
        })
        .map_err(AppError::from_input)
    }

    pub fn generate_passphrase(
        &self,
        o: &PassphraseOptions,
    ) -> Result<Zeroizing<String>, AppError> {
        generator::generate_passphrase(&generator::PassphraseOptions {
            words: o.words,
            separator: o.separator.clone(),
            capitalize: o.capitalize,
            include_number: o.include_number,
        })
        .map_err(AppError::from_input)
    }

    /// 0 (very weak) to 4 (very strong).
    pub fn score_password(&self, password: &str) -> u8 {
        generator::score_password(password)
    }

    // -----------------------------------------------------------------------
    // For the other modules
    // -----------------------------------------------------------------------

    pub(crate) fn now(&self) -> u64 {
        (self.options.clock)()
    }

    pub(crate) fn settings(&self) -> &Settings {
        &self.settings
    }

    pub(crate) fn store(&self) -> Result<&Store, AppError> {
        self.store
            .as_ref()
            .ok_or_else(|| AppError::NotFound("There is no vault yet.".into()))
    }

    pub(crate) fn session(&self) -> Result<&Session, AppError> {
        self.session.as_ref().ok_or(AppError::Locked)
    }

    pub(crate) fn session_mut(&mut self) -> Result<&mut Session, AppError> {
        self.session.as_mut().ok_or(AppError::Locked)
    }

    /// The store and the session, to write.
    pub(crate) fn parts(&mut self) -> Result<(&mut Store, &mut Session), AppError> {
        match (&mut self.store, &mut self.session) {
            (Some(store), Some(session)) => Ok((store, session)),
            _ => Err(AppError::Locked),
        }
    }

    pub(crate) fn bundle(&self) -> Result<AccountBundle, AppError> {
        self.json(BUNDLE)
    }

    /// A row of `meta` that a vault always has.
    pub(crate) fn json<T: DeserializeOwned>(&self, key: &str) -> Result<T, AppError> {
        let json = self.store()?.meta(key)?.ok_or_else(AppError::damaged)?;
        serde_json::from_slice(&json).map_err(|_| AppError::damaged())
    }

    /// Unlocks with an account that a password or a recovery key has opened:
    /// decrypts every item for its summary.
    pub(crate) fn open_session(&mut self, account: UnlockedAccount) -> Result<(), AppError> {
        let now = self.now();
        let store = self.store()?;
        let raw = |key| store.meta(key)?.ok_or_else(AppError::damaged);
        let id: [u8; 16] = raw(DEVICE_ID)?
            .try_into()
            .map_err(|_| AppError::damaged())?;
        let device = DeviceId(id);
        open_device_seed(&account, &device, &raw(DEVICE_SEED)?).map_err(|_| AppError::damaged())?;

        // A saved clock far ahead comes from a system clock that was wrong: taken
        // back, it would date every change in the future for good. Edits still go
        // after the version they follow.
        let clock = match self.json::<Hlc>(CLOCK) {
            Ok(last) if last.wall_ms <= now.saturating_add(MAX_DRIFT_MS) => {
                HlcClock::restore(device, last)
            }
            _ => HlcClock::new(device),
        };

        let mut summaries = HashMap::new();
        let mut unreadable = 0;
        for current in store.current()? {
            let Some(record) = current.record else {
                unreadable += 1;
                continue;
            };
            if record.deleted {
                unreadable += usize::from(verify_item(account.account_key(), &record).is_err());
                continue;
            }
            match decrypt_item(account.account_key(), &record) {
                Ok(item) => {
                    summaries.insert(item.id, Summary::of(&item, current.conflict));
                }
                Err(_) => unreadable += 1,
            }
        }
        self.session = Some(Session {
            account: Arc::new(account),
            device,
            clock,
            summaries,
            unreadable,
            shown_conflicts: HashMap::new(),
            import: None,
            breaches: None,
        });
        self.activity();
        Ok(())
    }

    /// The live item `id` with its record.
    pub(crate) fn read(&self, id: &Uuid) -> Result<(StoredItem, Item), AppError> {
        let session = self.session()?;
        let stored = self
            .store()?
            .load(id)?
            .filter(|stored| !stored.current.deleted)
            .ok_or_else(AppError::no_item)?;
        let item = decrypt_item(session.account.account_key(), &stored.current)
            .map_err(|_| AppError::damaged())?;
        Ok((stored, item))
    }

    /// Every live item that can be read.
    pub(crate) fn read_all(&self) -> Result<Vec<Item>, AppError> {
        let key = self.session()?.account.account_key();
        let records = self.store()?.current()?;
        let live = records
            .into_iter()
            .filter_map(|current| current.record.filter(|record| !record.deleted));
        Ok(live
            .filter_map(|record| decrypt_item(key, &record).ok())
            .collect())
    }

    /// Writes all the changes in one transaction, then updates the summaries and
    /// the clock. On an error, nothing has changed, on the disk or in memory.
    pub(crate) fn apply(&mut self, changes: Vec<Change>) -> Result<(), AppError> {
        let now = self.now();
        let (store, session) = self.parts()?;
        let account = Arc::clone(&session.account);
        let key = account.account_key();
        let mut clock = session.draft_clock();
        let mut summaries = Vec::with_capacity(changes.len());
        let mut grows = false;

        let write = store.write()?;
        let mut seq = write.next_seq()?;
        for change in &changes {
            let id = match change {
                Change::Put(item) => item.id,
                Change::Delete(id) => *id,
            };
            let before = write.load(&id)?;
            let current = before.as_ref().map(|stored| stored.current.hlc);
            // A conflict is settled only by somebody who was shown all of it.
            let heads = before.as_ref().map(unresolved_heads).unwrap_or_default();
            let seen = session.shown_conflicts.get(&id) == Some(&heads);
            let merged = if seen { heads } else { Vec::new() };
            let hlc = edit_hlc(&mut clock, current.as_ref(), now);
            let record = match change {
                Change::Put(item) => {
                    encrypt_item(key, item, hlc, current, &merged).map_err(AppError::from_input)?
                }
                Change::Delete(_) => tombstone(key, id, hlc, current, &merged)?,
            };
            let mut merge = OneItem {
                item: before.clone(),
                seq,
            };
            apply_local(&mut merge, record);
            seq = merge.seq;
            let after = merge.item.ok_or_else(AppError::damaged)?;
            write.save(before.as_ref(), &after)?;
            let summary = match change {
                Change::Put(item) => {
                    grows = true;
                    Some(Summary::of(item, after.conflict))
                }
                Change::Delete(_) => None,
            };
            summaries.push((id, summary));
        }
        if grows {
            write.check_capacity()?;
        }
        write.set_meta(CLOCK, &to_json(&clock.last())?)?;
        write.commit()?;

        session.set_clock(clock);
        for (id, summary) in summaries {
            session.shown_conflicts.remove(&id);
            match summary {
                Some(summary) => session.summaries.insert(id, summary),
                None => session.summaries.remove(&id),
            };
        }
        Ok(())
    }

    pub(crate) fn job<'a, R>(
        &self,
        work: impl FnOnce() -> Result<Finish<'a, R>, AppError> + Send + 'a,
    ) -> Job<'a, R> {
        Job {
            epoch: self.epoch,
            work: Box::new(work),
        }
    }
}

/// The [`ItemStore`] of a merge of one item.
struct OneItem {
    item: Option<StoredItem>,
    seq: u64,
}

impl ItemStore for OneItem {
    fn get(&self, _: &Uuid) -> Option<StoredItem> {
        self.item.clone()
    }

    fn put(&mut self, item: StoredItem) {
        self.item = Some(item);
    }

    fn next_seq(&mut self) -> u64 {
        let seq = self.seq;
        self.seq = self.seq.saturating_add(1);
        seq
    }

    fn changed_since(&self, _: u64) -> Vec<EncryptedItem> {
        Vec::new()
    }
}

pub(crate) type Finish<'a, R> = Box<dyn FnOnce(&mut App) -> Result<R, AppError> + Send + 'a>;
type Work<'a, R> = Box<dyn FnOnce() -> Result<Finish<'a, R>, AppError> + Send + 'a>;

/// A slow operation that has read what it needs from the [`App`], and will write
/// its result back in one short step (see the crate documentation).
#[must_use = "a job does nothing until it runs"]
pub struct Job<'a, R> {
    epoch: u64,
    work: Work<'a, R>,
}

impl<R> Job<'_, R> {
    /// Runs the job with the `App` borrowed.
    pub fn run(self, app: &mut App) -> Result<R, AppError> {
        let finish = (self.work)()?;
        Self::finish(self.epoch, finish, app)
    }

    /// Runs the job, holding the mutex only for the last step.
    pub fn run_shared(self, app: &Mutex<App>) -> Result<R, AppError> {
        let finish = (self.work)()?;
        let mut app = app.lock().unwrap_or_else(PoisonError::into_inner);
        Self::finish(self.epoch, finish, &mut app)
    }

    fn finish(epoch: u64, finish: Finish<'_, R>, app: &mut App) -> Result<R, AppError> {
        if app.epoch != epoch {
            return Err(AppError::Locked);
        }
        finish(app)
    }
}

pub(crate) fn to_json(value: &impl Serialize) -> Result<Vec<u8>, AppError> {
    serde_json::to_vec(value)
        .map_err(|_| AppError::Internal("A value cannot be serialized.".into()))
}

/// A random (version 4) id.
pub(crate) fn new_id() -> Result<Uuid, AppError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|_| AppError::Internal("The random generator is unavailable.".into()))?;
    Ok(uuid::Builder::from_random_bytes(bytes).into_uuid())
}
