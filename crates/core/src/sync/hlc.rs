//! Hybrid logical clock timestamps.
//!
//! An [`Hlc`] orders the versions of a vault item across devices without
//! trusting any single wall clock: wall time first, then a counter that breaks
//! ties between events within the same millisecond, then the device id so that
//! two devices can never produce equal timestamps.
//!
//! An [`HlcClock`] produces such timestamps for one device. It follows the
//! algorithm of Kulkarni et al., *Logical Physical Clocks* (2014): the logical
//! clock never goes back, even when the system clock does, and a timestamp that
//! was received from another device is always ordered before the next one
//! produced locally.
//!
//! The clock never reads the system time: callers pass `now_ms` in. That keeps
//! `sanctum-core` free of any clock access and makes the clock fully
//! deterministic (and testable).

use serde::{Deserialize, Serialize};

use crate::identity::DeviceId;
use crate::CoreError;

/// How far ahead of the local system clock a received timestamp may be, in
/// milliseconds (one day).
///
/// [`HlcClock::observe`] adopts the wall time of the timestamps it receives, so
/// a single timestamp from the far future (a misconfigured device, or a
/// malicious one) would otherwise drag the clock into the future for good.
pub const MAX_DRIFT_MS: u64 = 86_400_000;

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

/// The hybrid logical clock of one device.
///
/// Holds the last timestamp it produced or observed; the next one is always
/// strictly greater, except at the absolute maximum (see below). The clock keeps
/// its own [`DeviceId`] in every timestamp it produces: observing a remote
/// timestamp never adopts the remote device.
///
/// To resume after a restart, persist [`HlcClock::last`] and hand it back to
/// [`HlcClock::restore`].
///
/// The clock is deliberately neither `Copy` nor `Clone`: two copies of a
/// generator would emit identical timestamps.
///
/// # Counter overflow
///
/// If the counter would pass `u32::MAX`, the wall time advances by one
/// millisecond and the counter restarts at 0: the new timestamp is still
/// greater, and nothing panics.
///
/// # End of time
///
/// Timestamps are strictly increasing everywhere except at the absolute
/// maximum, `(u64::MAX, u32::MAX)`. There, nothing is left to advance, so the
/// clock holds: it stays at that value (never decreases, never panics). That
/// is some 584 million years away, unless a corrupt state is restored (see
/// [`HlcClock::restore`]).
#[derive(Debug)]
pub struct HlcClock {
    last: Hlc,
}

impl HlcClock {
    /// A fresh clock for `device`, at wall time 0 and counter 0.
    pub fn new(device: DeviceId) -> Self {
        Self {
            last: Hlc {
                wall_ms: 0,
                counter: 0,
                device,
            },
        }
    }

    /// Resume a clock from the last timestamp it had reached (see
    /// [`HlcClock::last`]), for instance after a restart.
    ///
    /// The clock always stamps with `device`, whatever `last.device` says.
    ///
    /// `last` is trusted as is: this module cannot tell a legitimate timestamp
    /// from a corrupt or tampered one. A persisted `last` that is far ahead of
    /// the system clock would drag every later [`HlcClock::tick`] into the
    /// future (the drift guard of [`HlcClock::observe`] does not apply here), so
    /// callers must sanity-check it against the system clock (for instance
    /// against [`MAX_DRIFT_MS`]) before restoring it.
    pub fn restore(device: DeviceId, last: Hlc) -> Self {
        Self {
            last: Hlc { device, ..last },
        }
    }

    /// The last timestamp this clock produced or observed.
    ///
    /// After [`HlcClock::observe`], this is the merged stamp (the wall time and
    /// counter that follow both the local clock and the remote timestamp),
    /// carrying this clock's own device id, not the remote one.
    pub fn last(&self) -> Hlc {
        self.last
    }

    /// Timestamp a local event (the "send" rule).
    ///
    /// The result is strictly greater than every timestamp this clock produced
    /// before, whatever `now_ms` is, including when the system clock went back.
    /// The only exception is the absolute maximum, where the clock holds (see
    /// the type documentation).
    pub fn tick(&mut self, now_ms: u64) -> Hlc {
        let wall_ms = self.last.wall_ms.max(now_ms);
        let (wall_ms, counter) = if wall_ms == self.last.wall_ms {
            next_counter(wall_ms, self.last.counter)
        } else {
            (wall_ms, 0)
        };
        self.advance(wall_ms, counter)
    }

    /// Take a timestamp received from another device into account (the
    /// "receive" rule), so that the next [`HlcClock::tick`] is ordered after it.
    ///
    /// # Errors
    ///
    /// [`CoreError::Malformed`] (`"clock skew"`) if `remote.wall_ms` is more than
    /// [`MAX_DRIFT_MS`] ahead of `now_ms`. The clock is left untouched, so a
    /// bogus timestamp from the far future cannot drag it forward.
    pub fn observe(&mut self, remote: &Hlc, now_ms: u64) -> Result<(), CoreError> {
        if remote.wall_ms > now_ms.saturating_add(MAX_DRIFT_MS) {
            return Err(CoreError::Malformed("clock skew".into()));
        }
        let (local_wall, local_counter) = (self.last.wall_ms, self.last.counter);
        let wall_ms = local_wall.max(remote.wall_ms).max(now_ms);
        let (wall_ms, counter) = match (wall_ms == local_wall, wall_ms == remote.wall_ms) {
            // Both walls are at the front: continue after the larger counter.
            (true, true) => next_counter(wall_ms, local_counter.max(remote.counter)),
            (true, false) => next_counter(wall_ms, local_counter),
            (false, true) => next_counter(wall_ms, remote.counter),
            // The system clock is alone in the lead: a new millisecond.
            (false, false) => (wall_ms, 0),
        };
        self.advance(wall_ms, counter);
        Ok(())
    }

    fn advance(&mut self, wall_ms: u64, counter: u32) -> Hlc {
        self.last = Hlc {
            wall_ms,
            counter,
            device: self.last.device,
        };
        self.last
    }
}

/// The `(wall_ms, counter)` that follows `(wall_ms, counter)`; on counter
/// overflow, the next millisecond. At `(u64::MAX, u32::MAX)` there is no
/// successor: the input is returned unchanged, so the result is never smaller.
pub(crate) fn next_counter(wall_ms: u64, counter: u32) -> (u64, u32) {
    match (counter.checked_add(1), wall_ms.checked_add(1)) {
        (Some(counter), _) => (wall_ms, counter),
        (None, Some(wall_ms)) => (wall_ms, 0),
        (None, None) => (wall_ms, counter),
    }
}
