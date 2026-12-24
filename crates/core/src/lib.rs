//! Sanctum v2 core.
#![forbid(unsafe_code)]

pub mod account;
pub mod aead;
pub mod backup;
pub mod devices;
mod encoding;
pub mod error;
pub mod generator;
pub mod identity;
pub mod import;
pub mod kdf;
pub mod pairing;
pub mod secret;
pub mod sync;
pub mod vault;

pub use error::CoreError;
pub use secret::SecretKey32;

/// Compiles and runs the example of the README with the doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
