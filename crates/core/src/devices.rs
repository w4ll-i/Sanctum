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
//! re-attributed or re-dated). The JSON is the compact output of `serde_json`
//! for these types: struct fields in declaration order, byte strings in
//! URL-safe base64 without padding, UUIDs hyphenated. It is deterministic, and
//! parsing an operation and serializing it again gives the same bytes; both are
//! pinned by tests, since the bytes are what the signatures cover.
//!
//! # Which keys check a signature
//!
//! A [`DeviceId`] is the hash of the device's keys, so an `Add` operation that
//! carries a [`DevicePublic`] tells everyone, unforgeably, which keys belong to
//! its id. That is where [`DeviceList`] gets the keys to check a signature:
//! from the `device` of any `Add` whose own signature it has verified (an `Add`
//! signed by the very device it adds carries its own keys). Having valid keys
//! is **not** being authorized: anybody can sign an `Add` of themselves.
//!
//! An operation whose signer's keys are not known yet is held as *pending* (see
//! [`DeviceList::pending`]) and checked when they are: operations of the log do
//! not have to arrive in causal order. Only verified operations teach keys, so
//! which operations end up verified, pending or dropped depends on the set of
//! operations alone.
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
//!   been added and not revoked *at that point of the replay*.
//! - `Revoke` is permanent: a revoked id can never be added again, by anyone.
//!   (To use the hardware again, make a new identity.) A revocation that comes
//!   first in the replay also blocks a later `Add` of that id.
//! - Adding a device that is already in the list changes nothing: the first
//!   `Add` (name included) stands.
//!
//! So two devices that revoke each other do not both disappear: the earlier
//! revocation wins, and the loser's revocation is ignored since its signer was
//! revoked by then.
//!
//! # Limits
//!
//! - **Revocation is not retroactive.** What a device did while it was
//!   authorized stays valid. In particular revoking a device does not revoke
//!   the devices it added: revoke them too if it was compromised.
//! - **Time is not trusted, but it is signed by the signer.** A revoked device
//!   that still holds its keys can sign an operation with an `hlc` from *before*
//!   its revocation, and the replay will honor it. The device list alone
//!   cannot prevent this (there is no trusted clock); it is the account-key
//!   rotation that follows a revocation which cuts a revoked device off.
//!   `hlc.device` is not required to be the signer.
//! - **The list is not bounded.** It keeps every operation with a valid
//!   signature (and, as pending, every well-formed one with an unknown
//!   signer); bounding what is accepted from the relay is up to the caller.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::identity::{DeviceId, DeviceIdentity, DevicePublic, HybridSignature};
use crate::sync::hlc::Hlc;
use crate::CoreError;

/// Prefix of every signed message (see the module documentation).
const MESSAGE_PREFIX: &[u8] = b"sanctum/v2/devop";

/// The longest device name, in characters (not bytes).
pub const MAX_NAME_CHARS: usize = 64;

/// What an operation does.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub enum DeviceOp {
    /// Authorize `device` (its public keys), under a name for people to
    /// recognize it by, at most [`MAX_NAME_CHARS`] characters.
    Add { device: DevicePublic, name: String },
    /// Revoke the device with this id, for good.
    Revoke { device: DeviceId },
}

/// A [`DeviceOp`] with its context and its signature.
///
/// Build one with [`sign_op`]; [`DeviceList::insert`] checks it.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct SignedDeviceOp {
    /// The account this operation belongs to.
    pub account_id: Uuid,
    /// What it does.
    pub op: DeviceOp,
    /// When it was made; orders the replay.
    pub hlc: Hlc,
    /// The device that made and signed it.
    pub signer: DeviceId,
    /// The signature, over everything above (see the module documentation).
    pub sig: HybridSignature,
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
/// `identity` is authorized): that is [`DeviceList::insert`]'s job, on every
/// device that receives the operation. `hlc` should come from this device's
/// clock.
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

/// What can be checked about an operation without any other context.
fn check_format(op: &DeviceOp) -> Result<(), CoreError> {
    if let DeviceOp::Add { device, name } = op {
        device.validate()?;
        if name.chars().count() > MAX_NAME_CHARS {
            return Err(CoreError::Malformed("device name is too long".into()));
        }
    }
    Ok(())
}

/// The signed list of devices of one account (see the module documentation).
#[derive(Clone, Debug)]
pub struct DeviceList {
    account_id: Uuid,
    /// The id of the device the list starts from.
    genesis: DeviceId,
    /// The operations whose signature is valid, in replay order.
    ops: Vec<SignedDeviceOp>,
    /// Well-formed operations whose signer's keys are not known yet.
    pending: Vec<SignedDeviceOp>,
    /// The keys of every device that appears in a verified `Add` (in `ops`):
    /// what signatures are checked with.
    keys: BTreeMap<DeviceId, DevicePublic>,
    /// The outcome of the replay: the authorized devices, by id.
    members: BTreeMap<DeviceId, (DevicePublic, String)>,
}

impl DeviceList {
    fn empty(account_id: Uuid, genesis: DeviceId) -> Self {
        Self {
            account_id,
            genesis,
            ops: Vec::new(),
            pending: Vec::new(),
            keys: BTreeMap::new(),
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
    /// characters.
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
    /// malformed, bad signature) are **dropped silently**, so that one bad
    /// record cannot stop a device from loading the list; nothing here panics
    /// on any input. Operations whose signer is unknown are kept as
    /// [pending](Self::pending). With no valid genesis operation (an `Add` of
    /// `genesis` signed by `genesis`), nobody is authorized.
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
    ///   or is an `Add` of an invalid device record or with a name longer than
    ///   [`MAX_NAME_CHARS`] characters.
    /// - [`CoreError::InvalidSignature`] if the signer's keys are known and the
    ///   signature does not verify. (From an unknown signer the same bad
    ///   signature is only noticed later, and the operation dropped then.)
    pub fn insert(&mut self, op: SignedDeviceOp) -> Result<(), CoreError> {
        if self.add(op)? {
            self.replay();
        }
        Ok(())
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
    /// authorized, for instance): the replay decides.
    pub fn ops(&self) -> &[SignedDeviceOp] {
        &self.ops
    }

    /// Well-formed operations that wait for the keys of their signer, that is
    /// for a verified `Add` of the signer to show up, in the order they came.
    /// They do not count, and are not in [`ops`](Self::ops); a device that
    /// persists the log should keep them too, or fetch the whole log again.
    pub fn pending(&self) -> &[SignedDeviceOp] {
        &self.pending
    }

    /// Checks and stores `op` (as verified or as pending), without replaying.
    /// `true` if the set of verified operations changed.
    fn add(&mut self, op: SignedDeviceOp) -> Result<bool, CoreError> {
        if op.account_id != self.account_id {
            return Err(CoreError::Malformed(
                "operation belongs to another account".into(),
            ));
        }
        check_format(&op.op)?;

        let verified = match self.signer_keys(&op) {
            Some(keys) => {
                keys.verify(&message_of(&op), &op.sig)?;
                true
            }
            None => false,
        };

        if !verified {
            if !self.pending.contains(&op) {
                self.pending.push(op);
            }
            return Ok(false);
        }
        if !self.accept(op) {
            return Ok(false);
        }
        self.resolve_pending();
        Ok(true)
    }

    /// The keys that `op` is to be checked with, if they are known: those of a
    /// verified `Add`, or, for a device that adds itself, the ones in `op`.
    fn signer_keys<'a>(&'a self, op: &'a SignedDeviceOp) -> Option<&'a DevicePublic> {
        if let DeviceOp::Add { device, .. } = &op.op {
            if device.id() == op.signer {
                return Some(device);
            }
        }
        self.keys.get(&op.signer)
    }

    /// Stores an operation whose signature has been verified, in its place, and
    /// remembers the keys it vouches for (they are bound to the id by hash,
    /// whoever vouches for them). `false` if it was already there.
    fn accept(&mut self, op: SignedDeviceOp) -> bool {
        let Err(at) = self
            .ops
            .binary_search_by(|stored| replay_order(stored, &op))
        else {
            return false;
        };
        if let DeviceOp::Add { device, .. } = &op.op {
            self.keys
                .entry(device.id())
                .or_insert_with(|| device.clone());
        }
        self.ops.insert(at, op);
        true
    }

    /// Judges the pending operations whose signer's keys are known: the valid
    /// ones are accepted, the others dropped. Accepting an `Add` can make more
    /// keys known, hence the repetition until nothing moves.
    fn resolve_pending(&mut self) {
        loop {
            let mut accepted = false;
            for op in std::mem::take(&mut self.pending) {
                let valid = self
                    .keys
                    .get(&op.signer)
                    .map(|keys| keys.verify(&message_of(&op), &op.sig).is_ok());
                match valid {
                    None => self.pending.push(op),
                    Some(true) => accepted |= self.accept(op),
                    Some(false) => {}
                }
            }
            if !accepted {
                return;
            }
        }
    }

    /// Recomputes `members` from `ops` (see the module documentation).
    fn replay(&mut self) {
        let mut members = BTreeMap::new();
        let mut revoked = BTreeSet::new();
        for op in &self.ops {
            let signer_is_authorized = members.contains_key(&op.signer);
            match &op.op {
                DeviceOp::Add { device, name } => {
                    let id = device.id();
                    if revoked.contains(&id) || members.contains_key(&id) {
                        continue;
                    }
                    let is_genesis = id == self.genesis && op.signer == self.genesis;
                    if signer_is_authorized || is_genesis {
                        members.insert(id, (device.clone(), name.clone()));
                    }
                }
                DeviceOp::Revoke { device } => {
                    if signer_is_authorized {
                        members.remove(device);
                        revoked.insert(*device);
                    }
                }
            }
        }
        self.members = members;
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

    /// The exact bytes that are signed, for a fixed operation. If this test
    /// has to change, every signature ever made over a device operation stops
    /// verifying: that is a format break, not a refactoring.
    #[test]
    fn signed_message_layout_is_pinned() {
        let revoke = SignedDeviceOp {
            account_id: Uuid::from_u128(1),
            op: DeviceOp::Revoke {
                device: DeviceId([2; 16]),
            },
            hlc: Hlc {
                wall_ms: 5,
                counter: 1,
                device: DeviceId([3; 16]),
            },
            signer: DeviceId([3; 16]),
            sig: dummy_signature(),
        };
        assert_eq!(
            message_of(&revoke),
            br#"sanctum/v2/devop["00000000-0000-0000-0000-000000000001",{"Revoke":{"device":"AgICAgICAgICAgICAgICAg"}},{"wall_ms":5,"counter":1,"device":"AwMDAwMDAwMDAwMDAwMDAw"},"AwMDAwMDAwMDAwMDAwMDAw"]"#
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
            ..revoke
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
}
