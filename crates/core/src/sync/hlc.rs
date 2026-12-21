//! Hybrid logical clock timestamps.
//!
//! An [`Hlc`] orders the versions of a vault item across devices without
//! trusting any single wall clock: wall time first, then a counter that breaks
//! ties between events within the same millisecond, then the device id so that
//! two devices can never produce equal timestamps.

use serde::{Deserialize, Serialize};

use crate::identity::DeviceId;

/// A hybrid logical clock timestamp.
///
/// Ordering is lexicographic in the field order: `wall_ms`, then `counter`,
/// then `device`.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Hlc {
    /// Wall-clock time, in milliseconds since the Unix epoch.
    pub wall_ms: u64,
    /// Logical counter, to order events that share the same `wall_ms`.
    pub counter: u32,
    /// The device that produced the timestamp.
    pub device: DeviceId,
}

impl Hlc {
    /// Length of [`Hlc::to_bytes`].
    pub const ENCODED_LEN: usize = 8 + 4 + 16;

    /// Canonical binary encoding, used as authenticated data:
    /// `wall_ms` (u64 big-endian) `||` `counter` (u32 big-endian) `||` the 16
    /// device-id bytes.
    ///
    /// Big-endian means that comparing two encodings byte by byte gives the same
    /// answer as comparing the timestamps.
    pub fn to_bytes(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[..8].copy_from_slice(&self.wall_ms.to_be_bytes());
        out[8..12].copy_from_slice(&self.counter.to_be_bytes());
        out[12..].copy_from_slice(&self.device.0);
        out
    }
}
