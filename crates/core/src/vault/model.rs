//! Vault item model: what a decrypted item looks like.
//!
//! An [`Item`] is the plaintext that [`crate::vault::encrypt_item`] serializes
//! to JSON and seals. Folders are items too ([`ItemKind::Folder`]), so renaming
//! or moving a folder synchronizes exactly like any other change.
//!
//! # Unknown fields are refused
//!
//! Reading an item rejects any field the model does not have, at every level.
//! An item is rewritten as a whole when it is saved, so a field that was
//! ignored on reading (a typo of a client, or data written by a newer version)
//! would be lost without a word. A field added to the model later needs
//! `#[serde(default)]` (or to be an `Option`) so that older items still read,
//! and older versions of the app will refuse the newer items rather than strip
//! them.
//!
//! # Secret hygiene
//!
//! Every type that carries a secret (password, TOTP seed, passkey private key,
//! card number and CVV, hidden custom field, old password, notes) wipes those
//! fields from memory when dropped (`ZeroizeOnDrop`), and its `Debug` output
//! prints them as `***`. Non-secret fields (names, URIs, ids, timestamps) are
//! left alone and stay visible in `Debug`.
//!
//! The wipe covers what these structs own. It cannot reach copies the caller
//! makes (a cloned `String`, a UI text widget, ...).
//!
//! `Item::zeroize()` (and the `Zeroize` impl of every type that holds a secret) wipes the
//! secret fields explicitly, without dropping the value: the secrets inside
//! [`ItemKind`], the notes, and every custom field and history entry (those
//! two vectors are wiped element by element, then emptied).
//!
//! # Limit: best effort
//!
//! Serialization to and from JSON goes through serde and `serde_json`, which
//! this crate does not control. While an item is being deserialized they can
//! leave short-lived heap copies that nobody wipes: `serde_json` keeps a
//! scratch buffer for strings that contain escape sequences, and serde buffers
//! the fields of an internally tagged enum such as [`ItemKind`] in a generic
//! tree before building the struct. Those copies are freed, not zeroed. What
//! this crate does guarantee is that the buffers it owns (the plaintext JSON,
//! the base64 text of binary fields, the finished structs) are wiped.

use core::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Largest accepted custom icon image: 64 KiB.
pub const MAX_CUSTOM_ICON_BYTES: usize = 64 * 1024;

/// Stands in for a secret in `Debug` output.
struct Redacted;

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

/// `Some(***)` or `None`: whether a secret is present, but not what it is.
fn redact_opt<T>(value: &Option<T>) -> Option<Redacted> {
    value.as_ref().map(|_| Redacted)
}

// ---------------------------------------------------------------------------
// Item
// ---------------------------------------------------------------------------

/// A decrypted vault item.
///
/// `created_ms` and `updated_ms` are Unix-epoch milliseconds supplied by the
/// caller (the core never reads the clock).
#[derive(Serialize, Deserialize, Clone, PartialEq, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Item {
    #[zeroize(skip)]
    pub id: Uuid,
    /// The kind of item and its kind-specific data.
    pub kind: ItemKind,
    #[zeroize(skip)]
    pub name: String,
    /// The folder item that contains this item, if any.
    #[zeroize(skip)]
    pub folder_id: Option<Uuid>,
    #[zeroize(skip)]
    pub favorite: bool,
    #[zeroize(skip)]
    pub icon: Option<Icon>,
    /// Free-form notes (secret).
    pub notes: String,
    pub custom_fields: Vec<CustomField>,
    pub password_history: Vec<PasswordHistoryEntry>,
    #[zeroize(skip)]
    pub created_ms: u64,
    #[zeroize(skip)]
    pub updated_ms: u64,
}

impl fmt::Debug for Item {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Item")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("name", &self.name)
            .field("folder_id", &self.folder_id)
            .field("favorite", &self.favorite)
            .field("icon", &self.icon)
            .field("notes", &Redacted)
            .field("custom_fields", &self.custom_fields)
            .field("password_history", &self.password_history)
            .field("created_ms", &self.created_ms)
            .field("updated_ms", &self.updated_ms)
            .finish()
    }
}

/// The kind of an item, with its kind-specific data.
///
/// In JSON the kind is an internal `"type"` tag: `login`, `passkey`, `card`,
/// `secure_note`, `identity` or `folder`.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ItemKind {
    Login(LoginData),
    Passkey(PasskeyData),
    Card(CardData),
    /// A note with no data of its own: the text is [`Item::notes`].
    #[serde(deserialize_with = "no_data")]
    SecureNote,
    Identity(IdentityData),
    Folder(FolderData),
}

/// serde ignores extra fields next to the tag of a unit variant, even with
/// `deny_unknown_fields`: read what is left as an empty structure instead.
fn no_data<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<(), D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct NoData {}
    NoData::deserialize(deserializer).map(|NoData {}| ())
}

impl Zeroize for ItemKind {
    /// Wipes the secret fields of the payload; the variant itself is kept.
    fn zeroize(&mut self) {
        match self {
            ItemKind::Login(data) => data.zeroize(),
            ItemKind::Passkey(data) => data.zeroize(),
            ItemKind::Card(data) => data.zeroize(),
            ItemKind::Identity(data) => data.zeroize(),
            ItemKind::SecureNote | ItemKind::Folder(_) => {}
        }
    }
}

// Every payload that holds a secret wipes it when dropped, so dropping an `ItemKind` does too.
impl ZeroizeOnDrop for ItemKind {}

// ---------------------------------------------------------------------------
// Kind-specific data
// ---------------------------------------------------------------------------

/// A website or application login.
#[derive(Serialize, Deserialize, Clone, PartialEq, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct LoginData {
    #[zeroize(skip)]
    pub username: String,
    /// Secret.
    pub password: String,
    #[zeroize(skip)]
    pub uris: Vec<String>,
    /// TOTP seed or `otpauth://` URI (secret).
    pub totp: Option<String>,
}

impl fmt::Debug for LoginData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginData")
            .field("username", &self.username)
            .field("password", &Redacted)
            .field("uris", &self.uris)
            .field("totp", &redact_opt(&self.totp))
            .finish()
    }
}

/// A WebAuthn passkey (discoverable credential).
///
/// The byte fields are base64url strings in JSON.
///
/// `Clone` and `PartialEq` are derived on purpose although the private key is a
/// secret: a clone wipes itself on drop like the original, and the (non
/// constant-time) comparison is an accepted trade-off for a model type.
#[derive(Serialize, Deserialize, Clone, PartialEq, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct PasskeyData {
    #[zeroize(skip)]
    pub rp_id: String,
    #[zeroize(skip)]
    pub rp_name: String,
    #[serde(with = "crate::encoding::base64_bytes")]
    #[zeroize(skip)]
    pub user_handle: Vec<u8>,
    #[zeroize(skip)]
    pub user_name: String,
    #[serde(with = "crate::encoding::base64_bytes")]
    #[zeroize(skip)]
    pub credential_id: Vec<u8>,
    /// PKCS#8 private key (secret).
    #[serde(with = "crate::encoding::base64_bytes")]
    pub private_key_pkcs8: Vec<u8>,
    /// COSE algorithm identifier (for example `-7` for ES256).
    #[zeroize(skip)]
    pub alg: i32,
    #[zeroize(skip)]
    pub sign_count: u32,
}

impl fmt::Debug for PasskeyData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyData")
            .field("rp_id", &self.rp_id)
            .field("rp_name", &self.rp_name)
            .field("user_handle", &self.user_handle)
            .field("user_name", &self.user_name)
            .field("credential_id", &self.credential_id)
            .field("private_key_pkcs8", &Redacted)
            .field("alg", &self.alg)
            .field("sign_count", &self.sign_count)
            .finish()
    }
}

/// A payment card.
#[derive(Serialize, Deserialize, Clone, PartialEq, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct CardData {
    #[zeroize(skip)]
    pub holder: String,
    /// Card number (secret).
    pub number: String,
    #[zeroize(skip)]
    pub exp_month: String,
    #[zeroize(skip)]
    pub exp_year: String,
    /// Security code (secret).
    pub cvv: String,
    #[zeroize(skip)]
    pub brand: String,
}

impl fmt::Debug for CardData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CardData")
            .field("holder", &self.holder)
            .field("number", &Redacted)
            .field("exp_month", &self.exp_month)
            .field("exp_year", &self.exp_year)
            .field("cvv", &Redacted)
            .field("brand", &self.brand)
            .finish()
    }
}

/// Personal identity details (form-fill data).
///
/// All of it is personal data: every field is wiped on drop and redacted in
/// `Debug`.
#[derive(Serialize, Deserialize, Clone, PartialEq, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct IdentityData {
    pub title: String,
    pub first_name: String,
    pub last_name: String,
    pub email: String,
    pub phone: String,
    pub address: String,
}

impl fmt::Debug for IdentityData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityData")
            .field("title", &Redacted)
            .field("first_name", &Redacted)
            .field("last_name", &Redacted)
            .field("email", &Redacted)
            .field("phone", &Redacted)
            .field("address", &Redacted)
            .finish()
    }
}

/// A folder. Folders are items, so they synchronize like any other item.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct FolderData {
    /// The enclosing folder, if nested.
    pub parent_id: Option<Uuid>,
}

// ---------------------------------------------------------------------------
// Shared parts
// ---------------------------------------------------------------------------

/// An item icon.
///
/// In JSON: `{"builtin": "<name>"}` or
/// `{"custom": {"mime": "<type>", "data": "<base64url>"}}`.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Icon {
    /// One of the icons shipped with the application, by name.
    Builtin(String),
    /// A user-supplied image of at most [`MAX_CUSTOM_ICON_BYTES`] bytes;
    /// [`crate::vault::encrypt_item`] rejects anything larger.
    Custom {
        mime: String,
        #[serde(with = "crate::encoding::base64_bytes")]
        data: Vec<u8>,
    },
}

/// A user-defined extra field.
#[derive(Serialize, Deserialize, Clone, PartialEq, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct CustomField {
    #[zeroize(skip)]
    pub name: String,
    /// The value (secret, whether or not `hidden` is set).
    pub value: String,
    /// Whether a UI should mask the value by default.
    #[zeroize(skip)]
    pub hidden: bool,
}

impl fmt::Debug for CustomField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomField")
            .field("name", &self.name)
            .field("value", &Redacted)
            .field("hidden", &self.hidden)
            .finish()
    }
}

/// A previous password of a login.
#[derive(Serialize, Deserialize, Clone, PartialEq, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct PasswordHistoryEntry {
    /// The old password (secret).
    pub password: String,
    /// When it was replaced, in Unix-epoch milliseconds.
    #[zeroize(skip)]
    pub changed_ms: u64,
}

impl fmt::Debug for PasswordHistoryEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordHistoryEntry")
            .field("password", &Redacted)
            .field("changed_ms", &self.changed_ms)
            .finish()
    }
}
