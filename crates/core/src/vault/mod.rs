//! The vault: item model and per-item encrypted envelope.

pub mod envelope;
pub mod model;

pub use envelope::{
    decrypt_item, encrypt_item, rewrap_item_key, tombstone, verify_item, EncryptedItem,
};
pub use model::{
    CardData, CustomField, FolderData, Icon, IdentityData, Item, ItemKind, LoginData, PasskeyData,
    PasswordHistoryEntry, MAX_CUSTOM_ICON_BYTES,
};
