//! Sanctum v2 core.
#![forbid(unsafe_code)]

pub mod account;
pub mod aead;
pub mod error;
pub mod kdf;
pub mod secret;

pub use error::CoreError;
pub use secret::SecretKey32;
