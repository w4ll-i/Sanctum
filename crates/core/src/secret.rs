//! Fixed-size secret key container.

use core::fmt;

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A 32-byte secret key.
///
/// - The bytes are wiped from memory when the value is dropped.
/// - It is neither `Clone` nor `Copy`: duplicating key material is explicit
///   (`SecretKey32::from_bytes(*key.expose())`).
/// - `Debug` never prints the bytes.
/// - Equality is constant-time.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretKey32([u8; 32]);

impl SecretKey32 {
    /// Wraps existing key bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Generates a fresh key from the operating-system CSPRNG.
    ///
    /// # Panics
    ///
    /// Panics if the OS random number generator is unavailable. Continuing
    /// without secure randomness would be unsafe, and no external input can
    /// trigger this.
    pub fn random() -> Self {
        let mut key = Self([0u8; 32]);
        getrandom::fill(&mut key.0).expect("OS random number generator unavailable");
        key
    }

    /// Borrows the raw key bytes.
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }

    /// An all-zero key, to be filled in place with [`SecretKey32::as_mut_bytes`].
    ///
    /// Together they let a derivation function write its output straight into
    /// the final key, without an intermediate buffer (or a by-value copy of the
    /// array) that would leave unwiped key bytes behind.
    pub(crate) fn zeroed() -> Self {
        Self([0u8; 32])
    }

    /// Mutably borrows the raw key bytes, for in-place initialization.
    pub(crate) fn as_mut_bytes(&mut self) -> &mut [u8; 32] {
        &mut self.0
    }
}

impl fmt::Debug for SecretKey32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey32(***)")
    }
}

impl PartialEq for SecretKey32 {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for SecretKey32 {}
