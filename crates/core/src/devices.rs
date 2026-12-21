//! The signed list of devices allowed to act on an account.
//!
//! The list is an append-only log of **operations**, each signed by the device
//! that made it: `Add` a device (its public keys and a name) or `Revoke` one.
//! Nobody has to be trusted to keep the list (not the relay server, which only
//! stores the log): every device checks every signature and replays the log
//! itself, and gets the same answer as every other device that has the same
//! operations, whatever order they arrived in.
//!
//! # What is signed
//!
//! ```text
//! message   = "sanctum/v2/devop" || json
//! json      = serde_json of the array [account_id, op, hlc, signer]
//! signature = DeviceIdentity::sign(message)   (Ed25519 and ML-DSA-65, both required)
//! ```
//!
//! `account_id` binds the operation to one account (it cannot be replayed on
//! another one), `signer` and `hlc` are part of the message (it cannot be
//! re-attributed or re-dated); `hlc.device` must be the signer. The JSON is the
//! compact output of `serde_json` for these types: struct fields in declaration
//! order, byte strings in URL-safe base64 without padding, UUIDs hyphenated. It
//! is deterministic, and parsing an operation and serializing it again gives the
//! same bytes; both are pinned by tests, since the bytes are what the signatures
//! cover.
//!
//! # Which keys check a signature
//!
//! A [`DeviceId`] is the first 128 bits of the hash of the device's keys, so an
//! `Add` that carries a [`DevicePublic`] tells everyone which keys belong to its
//! id. Two different key sets with the same id would take a collision, about
//! 2^64 work for 128 bits: out of reach today, and the list does not rely on it
//! more than it must. **An id is bound to the keys of the earliest verified
//! `Add` for that id, in replay order** (see below), never to the first one that
//! happened to arrive. A verified `Add` of the same id with other keys is
//! ignored, and so is any operation whose signature verifies only under those
//! other keys. The list remembers under which keys each operation was verified,
//! and recomputes the binding whenever an `Add` is stored, so an `Add` that
//! arrives late but sorts earlier takes the id over, on every device alike.
//!
//! Having valid keys is **not** being authorized: anybody can sign an `Add` of
//! themselves.
//!
//! An operation whose signer's keys are not known yet is held as *pending* (see
//! [`DeviceList::pending`]) and checked when they are: operations of the log do
//! not have to arrive in causal order. Only verified operations bind keys, so
//! which operations end up verified, pending or dropped depends on the set of
//! operations alone (apart from the corner cases listed under *Limits*).
//!
//! # Revocation
//!
//! A `Revoke` names the device and **honors** a list of that device's
//! operations: the SHA-512/256 digests ([`SignedDeviceOp::digest`]) of the
//! operations the revoker knew about and accepts. [`DeviceList::sign_revoke`]
//! fills the list in from the operations of that device that the revoker's own
//! list holds.
//!
//! An operation signed by a revoked device counts only if the revocation that
//! revoked it honors it. Its `hlc` does not matter, and that is the point: a
//! signer chooses the `hlc` of its operations, so a stolen device could
//! otherwise sign new operations (add a device of the thief's, say) dated from
//! before its revocation. The operations of the thief that the revoker never saw
//! are not on the list, and are dropped.
//!
//! Dropping an operation drops what depended on it: a device added by a dropped
//! `Add` is not authorized, so what it signed is dropped as well, and so on.
//!
//! # Who is authorized
//!
//! The operations whose signature is valid are replayed from the beginning, in
//! the order *(`hlc`, then the bytes of the signed message)*: a total order, the
//! same on every device.
//!
//! - The list is created with its **genesis**: the id of the first device. The
//!   first operation of the replay that counts is that device's `Add` of
//!   itself, signed by itself ([`DeviceList::genesis`] makes it). Operations
//!   before it, or with no genesis operation at all, authorize nobody.
//! - After that, an operation counts only if its signer is a device that has
//!   been added at that point of the replay and, if it has been revoked, only if
//!   the revocation honors the operation.
//! - `Revoke` is permanent: a revoked id can never be added again, by anyone.
//!   (To use the hardware again, make a new identity.) A revocation that comes
//!   first in the replay also blocks a later `Add` of that id. When a device is
//!   revoked several times, the earliest revocation that counts, in replay
//!   order, is the one that decides what is honored.
//! - Adding a device that is already in the list changes nothing: the first
//!   `Add` (name included) stands.
//!
//! The replay is sequential, but a revocation also reaches back: the operations
//! of the revoked device that it does not honor are removed, wherever they sit
//! in the order, and the replay starts again without them until nothing changes.
//! A revocation whose own signer loses its authority that way (it honored too
//! little of what that signer owed its rights to) is void: it is removed, as if
//! it were not in the log.
//!
//! Two devices that revoke each other do not both disappear: the earlier
//! revocation wins, and the loser's revocation is ignored since its signer was
//! revoked by then and nobody honored it.
//!
//! # Limits
//!
//! - **Honor what you know.** A revocation that honors nothing of a device
//!   drops everything that device did, the devices it added included. Use
//!   [`DeviceList::sign_revoke`]. What the revoker has not received yet is
//!   dropped too, and has to be done again.
//! - **Contradicting revocations are still decided by `hlc`**, which signers
//!   date themselves. Honoring closes the hole where a revoked device adds
//!   devices or revokes on, but two revocations that cancel each other out
//!   (each signed by a device the other one revokes) are resolved by replay
//!   order, and a thief who still holds an *authorized* device can try to win
//!   such a race by backdating. The real cut-off for a revoked device is the
//!   account-key rotation that follows a revocation.
//! - **What is refused is not reconsidered.** An operation refused when it
//!   arrives (bad signature under the keys bound at that moment), and a pending
//!   one that fails when its signer becomes known, are not kept. They would only
//!   verify later if the binding of an id changed, which takes a hash collision.
//! - **The list is bounded in one place only.** At most [`MAX_PENDING_OPS`]
//!   pending operations are kept (the smallest in replay order; the others are
//!   dropped, and come back if they are inserted again). Every operation with a
//!   valid signature is kept, and a stranger can sign as many as they like, so
//!   the caller (the sync layer) must bound what it takes from the relay.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512_256};
use uuid::Uuid;

use crate::identity::{DeviceId, DeviceIdentity, DevicePublic, HybridSignature};
use crate::sync::hlc::Hlc;
use crate::CoreError;

/// Prefix of every signed message (see the module documentation).
const MESSAGE_PREFIX: &[u8] = b"sanctum/v2/devop";

/// The longest device name, in characters (not bytes).
pub const MAX_NAME_CHARS: usize = 64;

/// How many pending operations a [`DeviceList`] keeps.
pub const MAX_PENDING_OPS: usize = 256;

/// What an operation does.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub enum DeviceOp {
    /// Authorize `device` (its public keys), under a name for people to
    /// recognize it by, at most [`MAX_NAME_CHARS`] characters.
    Add { device: DevicePublic, name: String },
    /// Revoke the device with this id, for good. `honored` lists the
    /// [digests](SignedDeviceOp::digest) of the operations of that device that
    /// keep counting (see the module documentation).
    Revoke {
        device: DeviceId,
        #[serde(with = "crate::encoding::base64_array_list")]
        honored: Vec<[u8; 32]>,
    },
}

/// A [`DeviceOp`] with its context and its signature.
///
/// Build one with [`sign_op`] (or [`DeviceList::sign_revoke`]);
/// [`DeviceList::insert`] checks it.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct SignedDeviceOp {
    /// The account this operation belongs to.
    pub account_id: Uuid,
    /// What it does.
    pub op: DeviceOp,
    /// When it was made; orders the replay. Its `device` must be the signer.
    pub hlc: Hlc,
    /// The device that made and signed it.
    pub signer: DeviceId,
    /// The signature, over everything above (see the module documentation).
    pub sig: HybridSignature,
}

impl SignedDeviceOp {
    /// The digest that a `Revoke` lists to honor this operation: SHA-512/256 of
    /// the signed message (the signature is not part of it).
    pub fn digest(&self) -> [u8; 32] {
        Sha512_256::digest(message_of(self)).into()
    }
}

/// The bytes the signature of an operation covers.
fn signed_message(account_id: Uuid, op: &DeviceOp, hlc: &Hlc, signer: &DeviceId) -> Vec<u8> {
    let mut message = MESSAGE_PREFIX.to_vec();
    // Serializing these types into memory cannot fail: no maps with non-string
    // keys, no floats, and every `Serialize` impl involved is infallible.
    serde_json::to_writer(&mut message, &(account_id, op, hlc, signer))
        .expect("serializing a device operation cannot fail");
    message
}

fn message_of(op: &SignedDeviceOp) -> Vec<u8> {
    signed_message(op.account_id, &op.op, &op.hlc, &op.signer)
}

fn sign_as(
    identity: &DeviceIdentity,
    signer: DeviceId,
    account_id: Uuid,
    op: DeviceOp,
    hlc: Hlc,
) -> SignedDeviceOp {
    let sig = identity.sign(&signed_message(account_id, &op, &hlc, &signer));
    SignedDeviceOp {
        account_id,
        op,
        hlc,
        signer,
        sig,
    }
}

/// Signs `op` as `identity`: the result's `signer` is the id of `identity`.
///
/// Nothing is checked here (not the name, not the device record, not whether
/// `identity` is authorized, not that `hlc.device` is the signer): that is
/// [`DeviceList::insert`]'s job, on every device that receives the operation.
/// `hlc` should come from this device's clock. To revoke a device, prefer
/// [`DeviceList::sign_revoke`], which fills in what the revocation honors.
///
/// # Panics
///
/// Never in practice; see [`DeviceIdentity::sign`].
pub fn sign_op(
    identity: &DeviceIdentity,
    account_id: Uuid,
    op: DeviceOp,
    hlc: Hlc,
) -> SignedDeviceOp {
    sign_as(identity, identity.public().id(), account_id, op, hlc)
}

/// The order of the replay: `hlc`, then the bytes of the signed message.
///
/// `Equal` means the same account, operation, `hlc` and signer: the same
/// operation (two valid signatures of it would be interchangeable).
fn replay_order(a: &SignedDeviceOp, b: &SignedDeviceOp) -> Ordering {
    a.hlc
        .cmp(&b.hlc)
        // The `hlc` carries a device id, so ties are rare: the bytes are only
        // built then.
        .then_with(|| message_of(a).cmp(&message_of(b)))
}

/// The order of the pending operations: the replay order, then the signature
/// (two operations with the same message and different signatures, a good one
/// and a bad one, must both be kept apart).
fn pending_order(a: &SignedDeviceOp, b: &SignedDeviceOp) -> Ordering {
    replay_order(a, b)
        .then_with(|| a.sig.ed25519.cmp(&b.sig.ed25519))
        .then_with(|| a.sig.mldsa65.cmp(&b.sig.mldsa65))
}

/// What can be checked about an operation without any other context.
fn check_format(op: &SignedDeviceOp) -> Result<(), CoreError> {
    if op.hlc.device != op.signer {
        return Err(CoreError::Malformed(
            "hlc does not belong to the signer".into(),
        ));
    }
    if let DeviceOp::Add { device, name } = &op.op {
        device.validate()?;
        if name.chars().count() > MAX_NAME_CHARS {
            return Err(CoreError::Malformed("device name is too long".into()));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The replay
// ---------------------------------------------------------------------------

/// What the replay keeps about a stored (verified) operation.
#[derive(Clone, Debug)]
struct Meta {
    signer: DeviceId,
    /// Fingerprint of the keys the signature was verified under.
    signed_with: [u8; 32],
    /// [`SignedDeviceOp::digest`].
    digest: [u8; 32],
    /// For an `Add`: the id and the fingerprint of the device it adds.
    adds: Option<(DeviceId, [u8; 32])>,
}

/// The fingerprint of the keys bound to `id`, if any: those of the `Add` that
/// binds it.
fn bound_fingerprint(
    meta: &[Meta],
    bound: &BTreeMap<DeviceId, usize>,
    id: &DeviceId,
) -> Option<[u8; 32]> {
    let index = *bound.get(id)?;
    meta[index].adds.map(|(_, fingerprint)| fingerprint)
}

/// Binds every device id to the keys of the earliest `Add` of that id (`meta` is
/// in replay order) whose own signature was verified under the keys bound to its
/// signer. Returns, for each id, the index of that `Add`.
///
/// It starts from the earliest `Add` of each id as if all stood, then removes
/// the `Add`s that this binding does not support, until it is stable. Without a
/// conflict (the only case that happens) it is stable at once. The bound on the
/// rounds only exists so that the loop ends whatever the input; the result is a
/// function of `meta` in any case.
fn bind(meta: &[Meta]) -> BTreeMap<DeviceId, usize> {
    let mut bound = BTreeMap::new();
    for (index, entry) in meta.iter().enumerate() {
        if let Some((id, _)) = entry.adds {
            bound.entry(id).or_insert(index);
        }
    }
    for _ in 0..=meta.len() {
        let mut next = BTreeMap::new();
        for (index, entry) in meta.iter().enumerate() {
            let Some((id, _)) = entry.adds else { continue };
            if bound_fingerprint(meta, &bound, &entry.signer) == Some(entry.signed_with) {
                next.entry(id).or_insert(index);
            }
        }
        if next == bound {
            break;
        }
        bound = next;
    }
    bound
}

/// Which operations count at all, given the binding: the signature was verified
/// under the keys now bound to the signer, and an `Add` adds the keys now bound
/// to that id.
fn usable(meta: &[Meta], bound: &BTreeMap<DeviceId, usize>) -> Vec<bool> {
    meta.iter()
        .map(|entry| {
            bound_fingerprint(meta, bound, &entry.signer) == Some(entry.signed_with)
                && entry
                    .adds
                    .is_none_or(|(id, fp)| bound_fingerprint(meta, bound, &id) == Some(fp))
        })
        .collect()
}

/// The outcome of one sequential pass over the operations.
struct Pass {
    /// Device id -> index of the `Add` that added it (revoked ones included).
    added: BTreeMap<DeviceId, usize>,
    /// Device id -> index of the earliest counting `Revoke` of it.
    revoked: BTreeMap<DeviceId, usize>,
    /// `(revoke, op)`: `op` counted in this pass, but the revocation `revoke`
    /// (which comes later) does not honor it.
    cuts: Vec<(usize, usize)>,
}

/// The operations to replay, with what the replay needs to know about them.
struct Replay<'a> {
    ops: &'a [SignedDeviceOp],
    meta: &'a [Meta],
    /// See [`usable`].
    usable: Vec<bool>,
    /// For a `Revoke`, the digests it honors.
    honored: Vec<BTreeSet<[u8; 32]>>,
    genesis: DeviceId,
}

impl Replay<'_> {
    /// One pass, in replay order, without the operations in `void` (revocations
    /// found void) and `dropped` (operations a counting revocation does not
    /// honor).
    fn pass(&self, void: &BTreeSet<usize>, dropped: &BTreeSet<usize>) -> Pass {
        let mut pass = Pass {
            added: BTreeMap::new(),
            revoked: BTreeMap::new(),
            cuts: Vec::new(),
        };
        let mut counted = vec![false; self.ops.len()];
        for (i, (op, entry)) in self.ops.iter().zip(self.meta).enumerate() {
            if !self.usable[i] || void.contains(&i) || dropped.contains(&i) {
                continue;
            }
            // Added, and, if revoked, honored by the revocation.
            let authorized = pass.added.contains_key(&op.signer)
                && pass
                    .revoked
                    .get(&op.signer)
                    .is_none_or(|&r| self.honored[r].contains(&entry.digest));
            match &op.op {
                DeviceOp::Add { .. } => {
                    let Some((id, _)) = entry.adds else { continue };
                    let is_genesis = id == self.genesis && op.signer == self.genesis;
                    if (authorized || is_genesis)
                        && !pass.added.contains_key(&id)
                        && !pass.revoked.contains_key(&id)
                    {
                        pass.added.insert(id, i);
                        counted[i] = true;
                    }
                }
                DeviceOp::Revoke { device, .. } => {
                    if !authorized {
                        continue;
                    }
                    counted[i] = true;
                    if pass.revoked.contains_key(device) {
                        continue;
                    }
                    pass.revoked.insert(*device, i);
                    for (j, other) in self.ops[..i].iter().enumerate() {
                        if counted[j]
                            && other.signer == *device
                            && !self.honored[i].contains(&self.meta[j].digest)
                        {
                            pass.cuts.push((i, j));
                        }
                    }
                }
            }
        }
        pass
    }

    /// Repeats [`pass`](Self::pass) with the operations that counting
    /// revocations do not honor taken out, until no revocation reaches back any
    /// further. Returns the last pass, and the revocations that took something
    /// out on the way.
    fn settle(&self, void: &BTreeSet<usize>) -> (Pass, BTreeSet<usize>) {
        let mut dropped = BTreeSet::new();
        let mut sources = BTreeSet::new();
        loop {
            let pass = self.pass(void, &dropped);
            if pass.cuts.is_empty() {
                return (pass, sources);
            }
            // Each pass takes out at least one operation that counted, and
            // dropped operations never count: this ends.
            for &(revoke, op) in &pass.cuts {
                sources.insert(revoke);
                dropped.insert(op);
            }
        }
    }

    /// The final pass: [`settle`](Self::settle), then every revocation that took
    /// something out but does not count any more (it dropped its own signer's
    /// authority) is declared void, and the whole thing starts again.
    fn run(&self) -> Pass {
        let mut void = BTreeSet::new();
        loop {
            let (pass, sources) = self.settle(&void);
            let stale: Vec<usize> = sources
                .into_iter()
                .filter(|source| !pass.revoked.values().any(|effective| effective == source))
                .collect();
            if stale.is_empty() {
                return pass;
            }
            // Void revocations are skipped by `pass`, so they are never
            // sources again: `void` grows each round.
            void.extend(stale);
        }
    }
}

// ---------------------------------------------------------------------------
// The list
// ---------------------------------------------------------------------------

/// The signed list of devices of one account (see the module documentation).
#[derive(Clone, Debug)]
pub struct DeviceList {
    account_id: Uuid,
    /// The id of the device the list starts from.
    genesis: DeviceId,
    /// The operations whose signature is valid, in replay order.
    ops: Vec<SignedDeviceOp>,
    /// What is known about each of `ops`.
    meta: Vec<Meta>,
    /// Well-formed operations whose signer's keys are not known yet, in the
    /// order of [`pending_order`]; at most [`MAX_PENDING_OPS`].
    pending: Vec<SignedDeviceOp>,
    /// Device id -> index in `ops` of the `Add` that binds its keys (see
    /// [`bind`]).
    bound: BTreeMap<DeviceId, usize>,
    /// The outcome of the replay: the authorized devices, by id.
    members: BTreeMap<DeviceId, (DevicePublic, String)>,
}

impl DeviceList {
    fn empty(account_id: Uuid, genesis: DeviceId) -> Self {
        Self {
            account_id,
            genesis,
            ops: Vec::new(),
            meta: Vec::new(),
            pending: Vec::new(),
            bound: BTreeMap::new(),
            members: BTreeMap::new(),
        }
    }

    /// Starts the list of a new account with this device: returns the list
    /// (this device is its genesis, and the only authorized device) and the
    /// self-signed `Add` that every other device needs in order to rebuild it.
    /// `hlc` should come from this device's clock.
    ///
    /// # Errors
    ///
    /// [`CoreError::Malformed`] if `name` is longer than [`MAX_NAME_CHARS`]
    /// characters, or `hlc.device` is not this device.
    pub fn genesis(
        identity: &DeviceIdentity,
        account_id: Uuid,
        name: &str,
        hlc: Hlc,
    ) -> Result<(DeviceList, SignedDeviceOp), CoreError> {
        let device = identity.public();
        let id = device.id();
        let op = sign_as(
            identity,
            id,
            account_id,
            DeviceOp::Add {
                device,
                name: name.to_owned(),
            },
            hlc,
        );
        let mut list = Self::empty(account_id, id);
        list.insert(op.clone())?;
        Ok((list, op))
    }

    /// Rebuilds the list of the account `account_id` that starts from the
    /// device `genesis`, from the operations received (in any order).
    ///
    /// Operations that do not pass [`insert`](Self::insert) (another account,
    /// malformed, `hlc` of another device, bad signature) are **dropped
    /// silently**, so that one bad record cannot stop a device from loading the
    /// list; nothing here panics on any input. Operations whose signer is
    /// unknown are kept as [pending](Self::pending). With no valid genesis
    /// operation (an `Add` of `genesis` signed by `genesis`), nobody is
    /// authorized.
    pub fn from_ops(account_id: Uuid, genesis: DeviceId, ops: Vec<SignedDeviceOp>) -> DeviceList {
        let mut list = Self::empty(account_id, genesis);
        for op in ops {
            // Dropped on purpose: see above.
            let _ = list.add(op);
        }
        list.replay();
        list
    }

    /// Adds an operation to the list.
    ///
    /// Inserting the same operation again (same signer, `hlc` and content) does
    /// nothing. The order of the insertions does not matter: an operation whose
    /// signer is not known yet is held as [pending](Self::pending) and judged
    /// when it becomes known.
    ///
    /// Being accepted does not make an operation count: that is up to the
    /// replay (the signer must be authorized, see the module documentation).
    ///
    /// # Errors
    ///
    /// - [`CoreError::Malformed`] if the operation belongs to another account,
    ///   its `hlc` is not the signer's, or it is an `Add` of an invalid device
    ///   record or with a name longer than [`MAX_NAME_CHARS`] characters.
    /// - [`CoreError::InvalidSignature`] if the signer's keys are known and the
    ///   signature does not verify. (From an unknown signer the same bad
    ///   signature is only noticed later, and the operation dropped then.)
    ///
    /// Nothing is modified on error. `Ok` does not mean that the operation was
    /// kept: a pending operation beyond [`MAX_PENDING_OPS`] may be dropped.
    pub fn insert(&mut self, op: SignedDeviceOp) -> Result<(), CoreError> {
        if self.add(op)? {
            self.replay();
        }
        Ok(())
    }

    /// Signs the revocation of `device` as `identity`, honoring the operations
    /// signed by `device` that this list holds (see the module documentation).
    /// Insert the result with [`insert`](Self::insert) and send it on.
    /// `hlc` should come from this device's clock.
    ///
    /// Look at the operations of `device` before revoking it if it is
    /// suspected of being stolen: what the list holds is honored, and what is
    /// not in it yet is dropped.
    pub fn sign_revoke(
        &self,
        identity: &DeviceIdentity,
        device: DeviceId,
        hlc: Hlc,
    ) -> SignedDeviceOp {
        let mut honored: Vec<[u8; 32]> = self
            .meta
            .iter()
            .filter(|entry| entry.signer == device)
            .map(|entry| entry.digest)
            .collect();
        honored.sort_unstable();
        honored.dedup();
        sign_op(
            identity,
            self.account_id,
            DeviceOp::Revoke { device, honored },
            hlc,
        )
    }

    /// Is this device authorized, at the end of the replay?
    pub fn is_authorized(&self, id: &DeviceId) -> bool {
        self.members.contains_key(id)
    }

    /// The authorized devices with their names, sorted by device id.
    pub fn active(&self) -> Vec<(DevicePublic, String)> {
        self.members.values().cloned().collect()
    }

    /// The operations with a valid signature, in replay order (by `hlc`). This
    /// includes operations that do not count (from a signer that was not
    /// authorized, for instance, or not honored by a revocation): the replay
    /// decides.
    pub fn ops(&self) -> &[SignedDeviceOp] {
        &self.ops
    }

    /// Well-formed operations that wait for the keys of their signer, that is
    /// for a verified `Add` of the signer to show up, in replay order (then by
    /// signature), at most [`MAX_PENDING_OPS`]. They do not count, and are not
    /// in [`ops`](Self::ops); a device that persists the log should keep them
    /// too, or fetch the whole log again.
    pub fn pending(&self) -> &[SignedDeviceOp] {
        &self.pending
    }

    /// Checks and stores `op` (as verified or as pending), without replaying.
    /// `true` if the set of verified operations changed.
    ///
    /// Nothing is modified when this fails.
    fn add(&mut self, op: SignedDeviceOp) -> Result<bool, CoreError> {
        if op.account_id != self.account_id {
            return Err(CoreError::Malformed(
                "operation belongs to another account".into(),
            ));
        }
        check_format(&op)?;

        let Some(keys) = self.signer_keys(&op) else {
            self.hold(op);
            return Ok(false);
        };
        keys.verify(&message_of(&op), &op.sig)?;
        let signed_with = keys.fingerprint();

        if !self.accept(op, signed_with) {
            return Ok(false);
        }
        self.resolve_pending();
        Ok(true)
    }

    /// The keys that `op` is to be checked with, if they are known: those bound
    /// to its signer, or, for a device that adds itself, the ones in `op`.
    fn signer_keys<'a>(&'a self, op: &'a SignedDeviceOp) -> Option<&'a DevicePublic> {
        if let DeviceOp::Add { device, .. } = &op.op {
            if device.id() == op.signer {
                return Some(device);
            }
        }
        self.bound_keys(&op.signer).map(|(keys, _)| keys)
    }

    /// The keys bound to `id`, with their fingerprint.
    fn bound_keys(&self, id: &DeviceId) -> Option<(&DevicePublic, [u8; 32])> {
        let &index = self.bound.get(id)?;
        match (&self.ops[index].op, self.meta[index].adds) {
            (DeviceOp::Add { device, .. }, Some((_, fingerprint))) => Some((device, fingerprint)),
            _ => None,
        }
    }

    /// Stores an operation whose signature has been verified under the keys with
    /// this fingerprint. `false` if it was already there.
    fn accept(&mut self, op: SignedDeviceOp, signed_with: [u8; 32]) -> bool {
        let adds = match &op.op {
            DeviceOp::Add { device, .. } => Some((device.id(), device.fingerprint())),
            DeviceOp::Revoke { .. } => None,
        };
        let entry = Meta {
            signer: op.signer,
            signed_with,
            digest: op.digest(),
            adds,
        };
        self.accept_entry(op, entry)
    }

    /// Puts a verified operation in its place and updates the binding of keys.
    fn accept_entry(&mut self, op: SignedDeviceOp, entry: Meta) -> bool {
        let Err(at) = self
            .ops
            .binary_search_by(|stored| replay_order(stored, &op))
        else {
            return false;
        };
        let binds = entry.adds.is_some();
        self.ops.insert(at, op);
        self.meta.insert(at, entry);
        if binds {
            // An `Add` that sorts before the one that binds an id takes it over.
            self.bound = bind(&self.meta);
        } else {
            for index in self.bound.values_mut() {
                if *index >= at {
                    *index += 1;
                }
            }
        }
        true
    }

    /// Keeps `op` until its signer's keys are known.
    fn hold(&mut self, op: SignedDeviceOp) {
        if let Err(at) = self
            .pending
            .binary_search_by(|held| pending_order(held, &op))
        {
            self.pending.insert(at, op);
            // The largest go: the same ones on every device.
            self.pending.truncate(MAX_PENDING_OPS);
        }
    }

    /// Judges the pending operations whose signer's keys are known: the valid
    /// ones are accepted, the others dropped. Accepting an `Add` can make more
    /// keys known, hence the repetition until nothing moves.
    fn resolve_pending(&mut self) {
        loop {
            let mut accepted = false;
            for op in std::mem::take(&mut self.pending) {
                let judged = self.bound_keys(&op.signer).map(|(keys, fingerprint)| {
                    (keys.verify(&message_of(&op), &op.sig).is_ok(), fingerprint)
                });
                match judged {
                    // Still unknown: it keeps its place (the order is kept).
                    None => self.pending.push(op),
                    Some((true, fingerprint)) => accepted |= self.accept(op, fingerprint),
                    Some((false, _)) => {}
                }
            }
            if !accepted {
                return;
            }
        }
    }

    /// Recomputes `members` from `ops` (see the module documentation).
    fn replay(&mut self) {
        let replay = Replay {
            ops: &self.ops,
            meta: &self.meta,
            usable: usable(&self.meta, &self.bound),
            honored: self
                .ops
                .iter()
                .map(|op| match &op.op {
                    DeviceOp::Revoke { honored, .. } => honored.iter().copied().collect(),
                    DeviceOp::Add { .. } => BTreeSet::new(),
                })
                .collect(),
            genesis: self.genesis,
        };
        let pass = replay.run();
        self.members = pass
            .added
            .iter()
            .filter(|(id, _)| !pass.revoked.contains_key(id))
            .filter_map(|(id, &index)| match &self.ops[index].op {
                DeviceOp::Add { device, name } => Some((*id, (device.clone(), name.clone()))),
                DeviceOp::Revoke { .. } => None,
            })
            .collect();
    }
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use super::*;

    fn dummy_signature() -> HybridSignature {
        HybridSignature {
            ed25519: vec![],
            mldsa65: vec![],
        }
    }

    fn revoke_op(honored: Vec<[u8; 32]>) -> SignedDeviceOp {
        SignedDeviceOp {
            account_id: Uuid::from_u128(1),
            op: DeviceOp::Revoke {
                device: DeviceId([2; 16]),
                honored,
            },
            hlc: Hlc {
                wall_ms: 5,
                counter: 1,
                device: DeviceId([3; 16]),
            },
            signer: DeviceId([3; 16]),
            sig: dummy_signature(),
        }
    }

    /// The exact bytes that are signed, for a fixed operation. If this test
    /// has to change, every signature ever made over a device operation stops
    /// verifying: that is a format break, not a refactoring.
    #[test]
    fn signed_message_layout_is_pinned() {
        assert_eq!(
            message_of(&revoke_op(vec![])),
            br#"sanctum/v2/devop["00000000-0000-0000-0000-000000000001",{"Revoke":{"device":"AgICAgICAgICAgICAgICAg","honored":[]}},{"wall_ms":5,"counter":1,"device":"AwMDAwMDAwMDAwMDAwMDAw"},"AwMDAwMDAwMDAwMDAwMDAw"]"#
        );
        assert_eq!(
            message_of(&revoke_op(vec![[4; 32], [5; 32]])),
            br#"sanctum/v2/devop["00000000-0000-0000-0000-000000000001",{"Revoke":{"device":"AgICAgICAgICAgICAgICAg","honored":["BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ","BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU"]}},{"wall_ms":5,"counter":1,"device":"AwMDAwMDAwMDAwMDAwMDAw"},"AwMDAwMDAwMDAwMDAwMDAw"]"#
        );

        let add = SignedDeviceOp {
            op: DeviceOp::Add {
                device: DevicePublic {
                    x25519: [4; 32],
                    mlkem768_ek: vec![5],
                    ed25519: [6; 32],
                    mldsa65_vk: vec![7],
                },
                name: "n\u{e9}".into(),
            },
            ..revoke_op(vec![])
        };
        assert_eq!(
            message_of(&add),
            "sanctum/v2/devop[\"00000000-0000-0000-0000-000000000001\",\
             {\"Add\":{\"device\":{\"x25519\":\"BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ\",\
             \"mlkem768_ek\":\"BQ\",\
             \"ed25519\":\"BgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgY\",\
             \"mldsa65_vk\":\"Bw\"},\"name\":\"n\u{e9}\"}},\
             {\"wall_ms\":5,\"counter\":1,\"device\":\"AwMDAwMDAwMDAwMDAwMDAw\"},\
             \"AwMDAwMDAwMDAwMDAwMDAw\"]"
                .as_bytes()
        );
    }

    #[test]
    fn digest_is_sha512_256_of_the_signed_message() {
        let op = revoke_op(vec![[4; 32]]);
        let expected: [u8; 32] = Sha512_256::digest(message_of(&op)).into();
        assert_eq!(op.digest(), expected);
        // The signature is not part of it.
        let mut resigned = op.clone();
        resigned.sig.ed25519 = vec![1, 2, 3];
        assert_eq!(resigned.digest(), op.digest());
        // Anything that is signed changes it, the honored list included.
        assert_ne!(revoke_op(vec![[5; 32]]).digest(), op.digest());
    }

    #[test]
    fn honored_digests_must_have_32_bytes() {
        let json = serde_json::to_string(&revoke_op(vec![[4; 32]])).unwrap();
        let parsed: SignedDeviceOp = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, revoke_op(vec![[4; 32]]));

        // 31 bytes, 33 bytes, not base64, not a string.
        for bad in [
            "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBA",
            "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
            "!!",
        ] {
            let broken = json.replace("BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ", bad);
            assert!(serde_json::from_str::<SignedDeviceOp>(&broken).is_err());
        }
        let numbers = json.replace(
            "[\"BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ\"]",
            "[[4,4,4]]",
        );
        assert!(serde_json::from_str::<SignedDeviceOp>(&numbers).is_err());
    }

    /// Whoever receives an operation as JSON must rebuild the very bytes that
    /// were signed.
    #[test]
    fn parsing_and_serializing_again_gives_the_same_signed_bytes() {
        let identity = DeviceIdentity::from_seed(Zeroizing::new([9; 32]));
        let other = DeviceIdentity::from_seed(Zeroizing::new([10; 32]));
        let hlc = Hlc {
            wall_ms: 1_800_000_000_000,
            counter: 7,
            device: identity.public().id(),
        };
        for op in [
            DeviceOp::Add {
                device: other.public(),
                name: "t\u{e9}l\u{e9}phone \"perso\" \\ \u{1f511}".into(),
            },
            DeviceOp::Revoke {
                device: other.public().id(),
                honored: vec![],
            },
            DeviceOp::Revoke {
                device: other.public().id(),
                honored: vec![[0; 32], [0xFF; 32], [7; 32]],
            },
        ] {
            let signed = sign_op(&identity, Uuid::from_u128(0xACC0), op, hlc);
            let json = serde_json::to_string(&signed).unwrap();
            let parsed: SignedDeviceOp = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, signed);
            assert_eq!(message_of(&parsed), message_of(&signed));
            // ... and through the pretty-printed form, too.
            let pretty = serde_json::to_string_pretty(&signed).unwrap();
            let reparsed: SignedDeviceOp = serde_json::from_str(&pretty).unwrap();
            assert_eq!(message_of(&reparsed), message_of(&signed));

            identity
                .public()
                .verify(&message_of(&parsed), &parsed.sig)
                .unwrap();
        }
    }

    // -----------------------------------------------------------------------
    // Key binding when two key sets claim the same id
    // -----------------------------------------------------------------------
    //
    // An id is a hash of the keys, so two different `DevicePublic` with the same
    // id cannot be made. These tests build the state by hand: operations with
    // made-up ids and signatures, stored with `accept_entry` (which does not
    // check anything) as if they had been verified.

    const ACCOUNT: Uuid = Uuid::from_u128(0xACC0);

    fn fake_id(byte: u8) -> DeviceId {
        DeviceId([byte; 16])
    }

    fn real_public(seed: u8) -> DevicePublic {
        DeviceIdentity::from_seed(Zeroizing::new([seed; 32])).public()
    }

    /// A stored operation: `signer_byte` adds `device` (made-up id `id_byte`,
    /// made-up fingerprint `fp_byte`) at `wall_ms`; the signature is taken to
    /// have been verified under the keys with fingerprint `signed_with`.
    fn stored_add(
        signer_byte: u8,
        signed_with: u8,
        device: &DevicePublic,
        (id_byte, fp_byte): (u8, u8),
        wall_ms: u64,
    ) -> (SignedDeviceOp, Meta) {
        let op = SignedDeviceOp {
            account_id: ACCOUNT,
            op: DeviceOp::Add {
                device: device.clone(),
                name: format!("{id_byte}/{fp_byte}"),
            },
            hlc: Hlc {
                wall_ms,
                counter: 0,
                device: fake_id(signer_byte),
            },
            signer: fake_id(signer_byte),
            sig: dummy_signature(),
        };
        let meta = Meta {
            signer: fake_id(signer_byte),
            signed_with: [signed_with; 32],
            digest: op.digest(),
            adds: Some((fake_id(id_byte), [fp_byte; 32])),
        };
        (op, meta)
    }

    fn permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
        if items.len() <= 1 {
            return vec![items.to_vec()];
        }
        let mut all = Vec::new();
        for i in 0..items.len() {
            let mut rest = items.to_vec();
            let first = rest.remove(i);
            for mut tail in permutations(&rest) {
                tail.insert(0, first.clone());
                all.push(tail);
            }
        }
        all
    }

    #[test]
    fn conflicting_device_public_for_same_id_resolves_by_order_not_arrival() {
        let (genesis, shared, k1, k2, t, u) = (
            real_public(1),
            fake_id(9),
            real_public(21),
            real_public(22),
            real_public(23),
            real_public(24),
        );
        // Id 1 is the genesis device; id 9 is claimed by two key sets, K1
        // (fingerprint 0xA1) and K2 (0xA2).
        let entries = [
            // [1] the genesis: self-signed.
            stored_add(1, 1, &genesis, (1, 1), 1),
            // [3] K2 is added at 3, the earliest Add of id 9: it is the binding.
            stored_add(1, 1, &k2, (9, 0xA2), 3),
            // [4] a device added by id 9 under K2: it stands.
            stored_add(9, 0xA2, &u, (8, 8), 4),
            // [5] K1 is added at 5: a verified Add, but of the losing keys.
            stored_add(1, 1, &k1, (9, 0xA1), 5),
            // [6] a device added by id 9 under K1: it only verified under the
            // conflicting keys, so it is ignored.
            stored_add(9, 0xA1, &t, (7, 7), 6),
        ];

        let mut outcomes = Vec::new();
        for order in permutations(&entries) {
            let mut list = DeviceList::empty(ACCOUNT, fake_id(1));
            for (op, meta) in &order {
                assert!(list.accept_entry(op.clone(), meta.clone()));
            }
            list.replay();

            // The binding of id 9 is the K2 Add, however it arrived.
            let binding = &list.ops[list.bound[&shared]];
            assert_eq!(binding, &entries[1].0);
            assert_eq!(list.bound_keys(&shared).unwrap().0, &k2);
            outcomes.push(list.members);
        }
        let ids: Vec<_> = outcomes[0].keys().copied().collect();
        // Genesis, K2's device (id 9) and the device K2 added; not the one added
        // under K1.
        assert_eq!(ids, vec![fake_id(1), fake_id(8), fake_id(9)]);
        assert_eq!(outcomes[0][&shared].0, k2);
        assert!(outcomes.iter().all(|members| members == &outcomes[0]));
    }

    #[test]
    fn an_add_signed_under_losing_keys_binds_nothing() {
        let meta = |signer: u8, signed_with: u8, adds: (u8, u8)| Meta {
            signer: fake_id(signer),
            signed_with: [signed_with; 32],
            digest: [0; 32],
            adds: Some((fake_id(adds.0), [adds.1; 32])),
        };
        // In replay order.
        let metas = [
            meta(1, 1, (1, 1)),    // [0] genesis
            meta(9, 0xA1, (5, 5)), // [1] id 9 (under K1) adds device 5: the earliest Add of 5
            meta(1, 1, (9, 0xA2)), // [2] K2 binds id 9
            meta(1, 1, (9, 0xA1)), // [3] K1: later, loses
            meta(1, 1, (5, 6)),    // [4] G adds device 5 with other keys
        ];
        let bound = bind(&metas);
        assert_eq!(bound[&fake_id(9)], 2);
        // Device 5 is bound by the Add that is supported, not the earliest one.
        assert_eq!(bound[&fake_id(5)], 4);
        assert_eq!(usable(&metas, &bound), vec![true, false, true, false, true]);
    }
}
