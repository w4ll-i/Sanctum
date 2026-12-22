//! Error type shared by every public function of the core.

use thiserror::Error;

/// Every failure the core can report.
///
/// Public functions never panic on external input: they return this type
/// instead. Messages are deliberately terse and never contain secret
/// material. In particular [`CoreError::Decrypt`] does not say *why*
/// decryption failed (bad key, tampered data, wrong AAD, ...).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CoreError {
    /// Key-derivation parameters are outside the accepted range (below the
    /// security floor or above the ceiling).
    #[error("key derivation parameters are outside the accepted range")]
    WeakKdfParams,
    /// The master password does not unlock the account.
    #[error("wrong password")]
    WrongPassword,
    /// The generation of an account bundle is too far from the one the caller
    /// knows for a recovery to build on it (see
    /// [`account::recover`](crate::account::recover)).
    #[error("the generation of the account bundle cannot be trusted")]
    UntrustedGeneration,
    /// Authenticated decryption failed.
    #[error("decryption failed")]
    Decrypt,
    /// Input bytes do not form a valid structure of the expected format.
    #[error("malformed data: {0}")]
    Malformed(String),
    /// A signature did not verify.
    #[error("invalid signature")]
    InvalidSignature,
    /// The signer is not authorized to perform this operation.
    #[error("unauthorized")]
    Unauthorized,
    /// A device-pairing session timed out.
    #[error("pairing session expired")]
    PairingExpired,
    /// The two sides of a pairing session do not agree.
    #[error("pairing session mismatch")]
    PairingMismatch,
    /// Importing data from another password manager failed.
    #[error("import failed: {0}")]
    Import(String),
}
