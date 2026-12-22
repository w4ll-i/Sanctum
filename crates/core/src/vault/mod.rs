//! The vault: item model and per-item encrypted envelope.

pub mod envelope;
pub mod model;

pub use envelope::{
    decrypt_item, encrypt_item, reencrypt_item, tombstone, verify_item, EncryptedItem,
    MAX_ITEM_BLOB_BYTES, MAX_ITEM_PLAINTEXT_BYTES,
};
pub use model::{
    CardData, CustomField, Icon, IdentityData, Item, ItemKind, LoginData, PasskeyData,
    PasswordHistoryEntry, MAX_CUSTOM_ICON_BYTES,
};
