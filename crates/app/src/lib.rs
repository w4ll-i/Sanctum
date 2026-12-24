//! The logic of the Sanctum desktop app: one encrypted vault in one folder, and
//! every operation on it. No window, no network, no clipboard: the shell
//! (`apps/desktop`) has those, and exposes the methods of [`App`] as commands.
//!
//! The JSON of every type here is the contract of
//! `docs/design/2026-12-24-desktop-app.md`.
//!
//! # Slow operations
//!
//! Deriving a key from a password takes about half a second and hundreds of
//! megabytes, on purpose. The methods that do it exist in two forms:
//!
//! - [`App::unlock`] and the like do everything, with the `App` borrowed;
//! - [`App::unlock_job`] and the like return a [`Job`], to run without holding the
//!   mutex that the shell keeps the `App` in:
//!
//! ```no_run
//! # use std::sync::{Mutex, PoisonError};
//! # use sanctum_app::{App, AppError};
//! fn unlock(app: &Mutex<App>, password: &str) -> Result<(), AppError> {
//!     let job = app
//!         .lock()
//!         .unwrap_or_else(PoisonError::into_inner)
//!         .unlock_job(password)?;
//!     // `status` and `lock` answer meanwhile.
//!     job.run_shared(app)
//! }
//! ```
//!
//! If the vault is locked while a job runs, the job fails with
//! [`AppError::Locked`] and changes nothing.
//!
//! # Secrets in memory
//!
//! While the vault is unlocked, the crate holds the account key and one
//! [`Summary`] per item. Items are decrypted when they are needed and wiped after.
//! [`App::lock`] wipes all of it, with a pending import and a breach check. What a
//! method returns belongs to the caller. Wiping is best effort, as described in
//! `sanctum_core::vault::model`.

#![forbid(unsafe_code)]

mod account;
mod app;
mod error;
mod folders;
mod health;
mod items;
mod store;
#[cfg(test)]
mod testing;
mod totp;
mod transfer;
mod types;

pub use app::{App, Job, Options};
pub use error::AppError;
pub use sanctum_core::kdf::KdfParams;
pub use sanctum_core::vault::{Icon, Item, ItemKind};
pub use totp::TotpCode;
pub use transfer::Export;
pub use types::{
    BreachProgress, BreachReport, Breached, ExportMode, Health, ImportFormat, ImportPreview,
    ItemType, Language, PassphraseOptions, PasswordOptions, Settings, State, Status, Summary,
    Theme,
};
