//! The types of the contract with the interface.

use std::fmt;

use sanctum_core::vault::{Icon, Item, ItemKind};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::AppError;

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum ItemType {
    Login,
    Passkey,
    Card,
    SecureNote,
    Identity,
    Folder,
}

impl ItemType {
    pub(crate) fn of(kind: &ItemKind) -> Self {
        match kind {
            ItemKind::Login(_) => Self::Login,
            ItemKind::Passkey(_) => Self::Passkey,
            ItemKind::Card(_) => Self::Card,
            ItemKind::SecureNote => Self::SecureNote,
            ItemKind::Identity(_) => Self::Identity,
            ItemKind::Folder => Self::Folder,
        }
    }
}

/// What a list shows of an item: no password, note, field or full card number.
#[derive(Serialize, Clone, PartialEq)]
pub struct Summary {
    pub id: Uuid,
    #[serde(rename = "type")]
    pub item_type: ItemType,
    pub name: String,
    /// The user name of a login or passkey, the last four digits of a card, the
    /// name on an identity; empty for the others.
    pub subtitle: String,
    pub folder_id: Option<Uuid>,
    pub favorite: bool,
    pub icon: Option<Icon>,
    /// The first URL of a login.
    pub uri: Option<String>,
    pub has_totp: bool,
    pub updated_ms: u64,
    pub conflict: bool,
}

impl Summary {
    pub(crate) fn of(item: &Item, conflict: bool) -> Self {
        let (subtitle, uri, has_totp) = match &item.kind {
            ItemKind::Login(login) => (
                login.username.clone(),
                login.uris.first().cloned(),
                login.totp.is_some(),
            ),
            ItemKind::Passkey(passkey) => (passkey.user_name.clone(), None, false),
            ItemKind::Card(card) => (card_subtitle(&card.number, &card.holder), None, false),
            ItemKind::Identity(identity) => {
                let names = [&identity.first_name, &identity.last_name];
                let names: Vec<&str> = names.iter().map(|n| n.trim()).collect();
                (names.join(" ").trim().to_owned(), None, false)
            }
            ItemKind::SecureNote | ItemKind::Folder => (String::new(), None, false),
        };
        Self {
            id: item.id,
            item_type: ItemType::of(&item.kind),
            name: item.name.clone(),
            subtitle,
            folder_id: item.folder_id,
            favorite: item.favorite,
            icon: item.icon.clone(),
            uri,
            has_totp,
            updated_ms: item.updated_ms,
            conflict,
        }
    }
}

/// The last four digits, of a number long enough for them not to give it away.
fn card_subtitle(number: &str, holder: &str) -> String {
    let digits = number.chars().filter(char::is_ascii_digit);
    let count = digits.clone().count();
    if count < 12 {
        return holder.to_owned();
    }
    let last: String = digits.skip(count - 4).collect();
    format!("•••• {last}")
}

impl fmt::Debug for Summary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Not the texts: they come from the vault.
        f.debug_struct("Summary")
            .field("id", &self.id)
            .field("item_type", &self.item_type)
            .field("folder_id", &self.folder_id)
            .field("updated_ms", &self.updated_ms)
            .field("conflict", &self.conflict)
            .finish_non_exhaustive()
    }
}

impl Drop for Summary {
    fn drop(&mut self) {
        self.name.zeroize();
        self.subtitle.zeroize();
        self.uri.zeroize();
    }
}

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum State {
    New,
    Locked,
    Unlocked,
}

#[derive(Serialize, Clone, PartialEq, Eq, Debug)]
pub struct Status {
    pub state: State,
    pub vault_path: String,
    pub version: String,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    Auto,
    Fr,
    En,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Theme {
    Auto,
    Light,
    Dark,
}

/// Stored in the vault file, not encrypted: they are needed before unlocking.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(default)]
pub struct Settings {
    pub language: Language,
    pub theme: Theme,
    /// 0 is never.
    pub auto_lock_minutes: u32,
    /// 0 is never.
    pub clipboard_seconds: u32,
    pub breach_check: bool,
    pub close_to_tray: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            language: Language::Auto,
            theme: Theme::Auto,
            auto_lock_minutes: 10,
            clipboard_seconds: 30,
            breach_check: true,
            close_to_tray: false,
        }
    }
}

impl Settings {
    /// At most a day and an hour.
    pub(crate) fn validate(&self) -> Result<(), AppError> {
        if self.auto_lock_minutes > 24 * 60 || self.clipboard_seconds > 3600 {
            return Err(AppError::Invalid("This delay is too long.".into()));
        }
        Ok(())
    }
}

#[derive(Deserialize, Clone, Debug)]
pub struct PasswordOptions {
    /// 8 to 128.
    pub length: usize,
    pub lower: bool,
    pub upper: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
}

#[derive(Deserialize, Clone, Debug)]
pub struct PassphraseOptions {
    /// 3 to 20.
    pub words: usize,
    /// At most 8 characters.
    pub separator: String,
    pub capitalize: bool,
    pub include_number: bool,
}

/// The ids of the logins to look at.
#[derive(Serialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct Health {
    /// Score under 2.
    pub weak: Vec<Uuid>,
    /// Groups of two or more that share a password.
    pub reused: Vec<Vec<Uuid>>,
    /// Password unchanged for a year or more.
    pub old: Vec<Uuid>,
}

/// The payload of the event `breach-progress`, in requests.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
pub struct BreachProgress {
    pub done: usize,
    pub total: usize,
}

#[derive(Serialize, Clone, PartialEq, Eq, Debug)]
pub struct Breached {
    pub id: Uuid,
    /// How many times the password was seen in breaches.
    pub count: u64,
}

/// `checked` and `failed` count logins; together they are all the logins that
/// have a password.
#[derive(Serialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct BreachReport {
    /// The most seen first.
    pub found: Vec<Breached>,
    pub checked: usize,
    pub failed: usize,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum ImportFormat {
    BitwardenJson,
    BitwardenCsv,
    ChromeCsv,
    FirefoxCsv,
    #[serde(rename = "onepassword_csv")]
    OnePasswordCsv,
    #[serde(rename = "keepass_xml")]
    KeePassXml,
    #[serde(rename = "keepass_csv")]
    KeePassCsv,
    SanctumV1,
    SanctumBackup,
}

/// `items` does not count the folders.
#[derive(Serialize, Clone, PartialEq, Eq, Debug)]
pub struct ImportPreview {
    pub items: usize,
    pub folders: usize,
    pub warnings: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum ExportMode {
    Encrypted,
    Plain,
}
