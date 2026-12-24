//! The master password, the recovery key, and what follows them: the signed
//! device list and its root.
//!
//! Every operation writes the account bundle, the device list and the clock in one
//! transaction, so the file always opens with exactly one password.

use sanctum_core::account::{
    self, devlist_root, open_device_seed, seal_device_seed, AccountBundle,
};
use sanctum_core::devices::{DeviceList, SignedDeviceOp};
use sanctum_core::identity::{DeviceIdentity, DevicePublic};
use sanctum_core::sync::hlc::{Hlc, HlcClock};
use sanctum_core::CoreError;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::app::{to_json, App, Finish, Job};
use crate::app::{BUNDLE, CLOCK, DEVICE_ID, DEVICE_LIST, DEVICE_SEED, SETTINGS};
use crate::store::Store;
use crate::AppError;

/// Fewest characters of a new master password, or of the password of a backup.
const MIN_PASSWORD_CHARS: usize = 12;
/// Most bytes of a new password.
const MAX_PASSWORD_BYTES: usize = 1024;

pub(crate) fn check_new_password(password: &str) -> Result<(), AppError> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(AppError::Invalid(
            "The password must have at least 12 characters.".into(),
        ));
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(AppError::Invalid("The password is too long.".into()));
    }
    Ok(())
}

/// What rebuilds a [`DeviceList`].
#[derive(Serialize, Deserialize)]
struct SavedList {
    list_id: [u8; 16],
    root: DevicePublic,
    ops: Vec<SignedDeviceOp>,
}

impl SavedList {
    fn of(list: &DeviceList) -> Self {
        Self {
            list_id: list.list_id(),
            root: list.pinned_root().clone(),
            ops: list.ops().to_vec(),
        }
    }
}

impl App {
    /// Creates the vault and unlocks it. The password needs 12 characters.
    pub fn create_vault(&mut self, password: &str) -> Result<(), AppError> {
        self.create_vault_job(password)?.run(self)
    }

    /// See [`Job`].
    pub fn create_vault_job<'a>(&self, password: &'a str) -> Result<Job<'a, ()>, AppError> {
        check_new_password(password)?;
        if self.store.is_some() {
            return Err(AppError::AlreadyExists(
                "There is already a vault here.".into(),
            ));
        }
        let (kdf, name, now) = (
            self.options.kdf,
            self.options.device_name.clone(),
            self.now(),
        );
        Ok(self.job(move || {
            let (bundle, account) = account::create_account(password, kdf)?;
            let root = devlist_root(password, &bundle)?;
            let device = DeviceIdentity::generate();
            let id = device.public().id();
            let mut clock = HlcClock::new(id);
            let list = genesis(&root, &bundle, &device, &name, clock.tick(now))?;
            let mut rows = vec![
                (BUNDLE, to_json(&bundle)?),
                (DEVICE_ID, id.0.to_vec()),
                (DEVICE_SEED, seal_device_seed(&account, &device)),
                (DEVICE_LIST, to_json(&SavedList::of(&list))?),
                (CLOCK, to_json(&clock.last())?),
            ];
            Ok(Box::new(move |app: &mut App| {
                rows.push((SETTINGS, to_json(app.settings())?));
                if app.store.is_some() {
                    return Err(AppError::AlreadyExists(
                        "There is already a vault here.".into(),
                    ));
                }
                app.store = Some(Store::create(&app.folder, &rows)?);
                app.open_session(account)
            }) as Finish<'a, ()>)
        }))
    }

    pub fn unlock(&mut self, password: &str) -> Result<(), AppError> {
        self.unlock_job(password)?.run(self)
    }

    /// See [`Job`].
    pub fn unlock_job<'a>(&self, password: &'a str) -> Result<Job<'a, ()>, AppError> {
        let bundle = self.bundle()?;
        Ok(self.job(move || {
            let account = account::unlock(password, &bundle)?;
            Ok(Box::new(move |app: &mut App| {
                app.expect_bundle(&bundle)?;
                // Unlocked twice: the first session is as good.
                match app.session {
                    Some(_) => Ok(()),
                    None => app.open_session(account),
                }
            }) as Finish<'a, ()>)
        }))
    }

    /// Changes the master password, and the root of the device list with it. The
    /// recovery key stays valid. The new password needs 12 characters.
    pub fn change_password(&mut self, password: &str, new_password: &str) -> Result<(), AppError> {
        self.change_password_job(password, new_password)?.run(self)
    }

    /// See [`Job`]. Derives four keys: about four times as long as an unlock.
    pub fn change_password_job<'a>(
        &self,
        password: &'a str,
        new_password: &'a str,
    ) -> Result<Job<'a, ()>, AppError> {
        let account = self.session()?.account.clone();
        check_new_password(new_password)?;
        let (bundle, kdf) = (self.bundle()?, self.options.kdf);
        Ok(self.job(move || {
            let (new_bundle, new_account) =
                account::change_password(&account, &bundle, password, new_password, kdf)?;
            let old_root = devlist_root(password, &bundle)?;
            let new_root = devlist_root(new_password, &new_bundle)?;
            Ok(Box::new(move |app: &mut App| {
                app.expect_bundle(&bundle)?;
                let mut clock = app.session()?.draft_clock();
                let hlc = clock.tick(app.now());
                let rotated = app.device_list(&bundle).and_then(|mut list| {
                    list.rotate_root(&old_root, &new_root, hlc).ok()?;
                    Some(list)
                });
                let list = match rotated {
                    Some(list) => list,
                    // Damaged or compromised: only a new list can follow, and it
                    // is no reason to refuse the new password.
                    None => app.new_list(&new_root, &new_bundle, &account, hlc)?,
                };
                app.write_account(&new_bundle, Some(&list), &clock)?;
                let session = app.session_mut()?;
                session.account = new_account.into();
                session.set_clock(clock);
                Ok(())
            }) as Finish<'a, ()>)
        }))
    }

    /// Makes a recovery key, to be shown once. An earlier one stops working.
    pub fn create_recovery_key(&mut self, password: &str) -> Result<Zeroizing<String>, AppError> {
        self.create_recovery_key_job(password)?.run(self)
    }

    /// See [`Job`].
    pub fn create_recovery_key_job<'a>(
        &self,
        password: &'a str,
    ) -> Result<Job<'a, Zeroizing<String>>, AppError> {
        let account = self.session()?.account.clone();
        let bundle = self.bundle()?;
        Ok(self.job(move || {
            let mut new_bundle = bundle.clone();
            let code = account::add_recovery_key(&account, &mut new_bundle, password)?;
            Ok(Box::new(move |app: &mut App| {
                app.expect_bundle(&bundle)?;
                let clock = app.session()?.draft_clock();
                app.write_account(&new_bundle, None, &clock)?;
                Ok(code)
            }) as Finish<'a, _>)
        }))
    }

    /// Proves the master password again, before something that depends on it. See
    /// [`Job`].
    pub fn check_password_job<'a>(&self, password: &'a str) -> Result<Job<'a, ()>, AppError> {
        self.session()?;
        let bundle = self.bundle()?;
        Ok(self.job(move || {
            account::unlock(password, &bundle)?;
            Ok(Box::new(|_: &mut App| Ok(())) as Finish<'a, _>)
        }))
    }

    /// Also answers while the vault is locked.
    pub fn has_recovery_key(&self) -> Result<bool, AppError> {
        Ok(self.bundle()?.recovery_wrapped_account_key.is_some())
    }

    /// Sets a new master password with the recovery key, and unlocks. The key
    /// stays valid. The device list starts again.
    pub fn recover(&mut self, recovery_code: &str, new_password: &str) -> Result<(), AppError> {
        self.recover_job(recovery_code, new_password)?.run(self)
    }

    /// See [`Job`].
    pub fn recover_job<'a>(
        &self,
        recovery_code: &'a str,
        new_password: &'a str,
    ) -> Result<Job<'a, ()>, AppError> {
        let bundle = self.bundle()?;
        if bundle.recovery_wrapped_account_key.is_none() {
            return Err(AppError::NotFound("This vault has no recovery key.".into()));
        }
        check_new_password(new_password)?;
        let kdf = self.options.kdf;
        Ok(self.job(move || {
            // The file is the only place that knows a generation.
            let (new_bundle, account) =
                account::recover(recovery_code, &bundle, None, new_password, kdf).map_err(|e| {
                    match e {
                        CoreError::WrongPassword => {
                            AppError::WrongPassword("Wrong recovery key.".into())
                        }
                        other => other.into(),
                    }
                })?;
            let root = devlist_root(new_password, &new_bundle)?;
            Ok(Box::new(move |app: &mut App| {
                app.expect_bundle(&bundle)?;
                // Checks the whole vault before anything is written.
                app.open_session(account)?;
                let mut clock = app.session()?.draft_clock();
                let hlc = clock.tick(app.now());
                let account = app.session()?.account.clone();
                let written = app
                    .new_list(&root, &new_bundle, &account, hlc)
                    .and_then(|list| app.write_account(&new_bundle, Some(&list), &clock));
                if let Err(error) = written {
                    app.lock();
                    return Err(error);
                }
                app.session_mut()?.set_clock(clock);
                Ok(())
            }) as Finish<'a, ()>)
        }))
    }

    // -----------------------------------------------------------------------
    // Internals
    // -----------------------------------------------------------------------

    /// The account did not change since a job read `bundle`.
    fn expect_bundle(&self, bundle: &AccountBundle) -> Result<(), AppError> {
        if self.bundle()? != *bundle {
            return Err(AppError::Internal(
                "The account has just been changed. Try again.".into(),
            ));
        }
        Ok(())
    }

    fn write_account(
        &mut self,
        bundle: &AccountBundle,
        list: Option<&DeviceList>,
        clock: &HlcClock,
    ) -> Result<(), AppError> {
        let (store, _) = self.parts()?;
        let write = store.write()?;
        write.set_meta(BUNDLE, &to_json(bundle)?)?;
        if let Some(list) = list {
            write.set_meta(DEVICE_LIST, &to_json(&SavedList::of(list))?)?;
        }
        write.set_meta(CLOCK, &to_json(&clock.last())?)?;
        write.commit()
    }

    fn device_list(&self, bundle: &AccountBundle) -> Option<DeviceList> {
        let saved: SavedList = self.json(DEVICE_LIST).ok()?;
        Some(DeviceList::from_ops(
            bundle.account_id,
            saved.list_id,
            saved.root,
            saved.ops,
        ))
    }

    /// A new device list with this device only.
    fn new_list(
        &self,
        root: &DeviceIdentity,
        bundle: &AccountBundle,
        account: &account::UnlockedAccount,
        hlc: Hlc,
    ) -> Result<DeviceList, AppError> {
        let sealed = self
            .store()?
            .meta(DEVICE_SEED)?
            .ok_or_else(AppError::damaged)?;
        let device = open_device_seed(account, &self.session()?.device(), &sealed)?;
        genesis(root, bundle, &device, &self.options.device_name, hlc)
    }
}

fn genesis(
    root: &DeviceIdentity,
    bundle: &AccountBundle,
    device: &DeviceIdentity,
    name: &str,
    hlc: Hlc,
) -> Result<DeviceList, AppError> {
    let (list, _) = DeviceList::genesis(root, bundle.account_id, device.public(), name, hlc)?;
    Ok(list)
}

#[cfg(test)]
mod tests {
    use sanctum_core::devices::{DeviceOp, ListStatus};

    use super::*;
    use crate::testing::{app, options, OTHER_PASSWORD, PASSWORD};

    fn list(app: &App) -> DeviceList {
        app.device_list(&app.bundle().unwrap()).unwrap()
    }

    fn trusts(app: &App, password: &str) {
        let list = list(app);
        assert_eq!(list.status(), ListStatus::Ok);
        let root = devlist_root(password, &app.bundle().unwrap()).unwrap();
        assert_eq!(list.current_root(), Some(&root.public()));
        assert!(list.is_authorized(&app.session().unwrap().device()));
        assert_eq!(list.active().len(), 1);
    }

    #[test]
    fn the_device_list_follows_the_password() {
        let (_folder, mut app) = app();
        trusts(&app, PASSWORD);
        let (id, device) = (list(&app).list_id(), app.session().unwrap().device());

        app.change_password(PASSWORD, OTHER_PASSWORD).unwrap();
        trusts(&app, OTHER_PASSWORD);
        assert_eq!(list(&app).list_id(), id);
        let ops = list(&app).ops().to_vec();
        assert!(matches!(ops[1].op, DeviceOp::RotateRoot { .. }));
        assert!(ops[1].hlc > ops[0].hlc);

        // A recovery starts a new list, for the same device.
        let code = app.create_recovery_key(OTHER_PASSWORD).unwrap();
        app.recover(&code, PASSWORD).unwrap();
        trusts(&app, PASSWORD);
        assert_ne!(list(&app).list_id(), id);
        assert_eq!(app.session().unwrap().device(), device);
    }

    #[test]
    fn a_damaged_device_list_does_not_block_a_new_password() {
        let (_folder, mut app) = app();
        let write = app.store.as_mut().unwrap().write().unwrap();
        write.set_meta(DEVICE_LIST, b"{}").unwrap();
        write.commit().unwrap();
        app.change_password(PASSWORD, OTHER_PASSWORD).unwrap();
        trusts(&app, OTHER_PASSWORD);
    }

    /// The transaction of a new password, interrupted before its commit.
    #[test]
    fn a_password_change_cut_before_the_commit_keeps_the_old_password() {
        let (folder, mut app) = app();
        let bundle = app.bundle().unwrap();
        let account = app.session().unwrap().account.clone();
        let (new_bundle, _) =
            account::change_password(&account, &bundle, PASSWORD, OTHER_PASSWORD, bundle.kdf)
                .unwrap();
        let (store, _) = app.parts().unwrap();
        let write = store.write().unwrap();
        write
            .set_meta(BUNDLE, &to_json(&new_bundle).unwrap())
            .unwrap();
        drop(write);
        drop(app);

        let mut app = App::open_with(folder.path(), options()).unwrap();
        assert_eq!(app.unlock(OTHER_PASSWORD), Err(AppError::wrong_password()));
        app.unlock(PASSWORD).unwrap();
        trusts(&app, PASSWORD);
    }
}
