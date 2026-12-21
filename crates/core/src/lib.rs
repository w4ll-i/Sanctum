//! Sanctum v2 core.
#![forbid(unsafe_code)]

pub mod error;
pub mod secret;

pub use error::CoreError;
pub use secret::SecretKey32;
