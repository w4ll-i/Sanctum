//! The signed list of devices allowed to act on an account.
//!
//! The list is an append-only log of **operations** signed by the account's
//! **root identity**, never by a device: `Add` a device (its public keys and a
//! name), `Revoke` one, or `RotateRoot` (hand the authority to a new root).
//! Nobody has to be trusted to keep the log, not even the relay server that
//! stores it: every device checks every signature and replays the log itself,
//! and gets the same answer as every other device that has the same operations,
//! whatever order they arrived in.
//!
//! # The root: the master password is the only authority
//!
//! The root is a hybrid identity (Ed25519 and ML-DSA-65) derived from the
//! master key, see [`account::devlist_root`](crate::account::devlist_root). It
//! exists only while the user has just typed the master password: a device that
//! pairs another one, revokes one or rotates the root asks for the password
//! again, derives the root, signs, and drops it. Unlocking the vault does not
//! give a device the root. A [`DeviceList`] starts from a **pinned** root
//! ([`DeviceList::new`]): the public key that the account's creator knows, or
//! that a pairing delivers inside the authenticated Welcome. A client never
//! takes it from the relay alone.
//!
//! Time decides nothing about authority. Every operation carries an [`Hlc`],
//! but it is metadata (display, uniqueness, a stable order of the log): a
//! device-signed or backdated operation cannot win a race, because only the
//! root's signature counts and there is no race to win.
//!
//! # Threat model
//!
//! - **A stolen device, without the master password,** can do nothing to the
//!   list. It can sign operations with its own key, but its key is not a root:
//!   [`DeviceList::insert`] refuses them with [`CoreError::Unauthorized`] and
//!   stores nothing, whatever `hlc` they carry.
//! - **A malicious relay** can only withhold operations or replay old ones. It
//!   cannot forge one (it has no root), and the list is a function of the *set*
//!   of operations, so reordering and duplicating change nothing. Withholding a
//!   `Revoke` delays it; the revocation applies as soon as it is delivered.
//! - **A leaked master password** gives the attacker the root, until the user
//!   rotates it: [`DeviceList::rotate_root`] (the user changes the master
//!   password, which gives a new root, and signs the hand-over with the old
//!   root). From then on only the new root counts, and every operation the
//!   leaked root signs, backdated or not, is ignored.
//! - **A fork means compromise.** A root signs at most one `RotateRoot`. If a
//!   root signed two different ones, two people hold that root (the password
//!   leaked, or two devices rotated at the same time): the list is
//!   [`ListStatus::Compromised`], nobody is authorized, and the user starts
//!   again with a new genesis. This fails closed, on purpose, and it is the same
//!   answer on every device. The holder of any root of the chain can force it;
//!   he can also fill the log (see the bounds). Both cost the user a new
//!   genesis, not an account.
//! - **Recovery starts a new list.** A forgotten password has no old root to
//!   sign a rotation, and the recovered account gets a new salt, hence a new
//!   root. After [`recover`](crate::account::recover) the device list is **not
//!   carried over**: start a new one with [`DeviceList::genesis`] and pair the
//!   devices again. (Changing the password with [`change_password`], and
//!   rotating the account key with [`rotate_account_key`], keep the list: the
//!   first with a [`DeviceList::rotate_root`], the second needs nothing.)
//!
//! [`change_password`]: crate::account::change_password
//! [`rotate_account_key`]: crate::account::rotate_account_key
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
//! another one); `signer` is the root's full public record, so the operation
//! says which root made it; `hlc` is part of the message (it cannot be
//! re-dated). The JSON is the compact serde form: fields in declaration order,
//! byte strings as URL-safe base64 without padding, the account id as a
//! hyphenated UUID. Receivers rebuild the message from the parsed operation,
//! so anything that parses and serializes back to the same JSON (as this
//! module's types do) verifies.
//!
//! # The root chain
//!
//! The roots that may sign are the **chain**: the pinned root, and every
//! `new_root` of a stored `RotateRoot` that a root of the chain signed. Its
//! *tip* is the current root, found by following the rotations from the pinned
//! root. The chain is valid when each root signed at most one `RotateRoot`;
//! otherwise the list is [`Compromised`](ListStatus::Compromised).
//!
//! A rotation never brings a root back: [`DeviceList::insert`] refuses a
//! `RotateRoot` that names its own signer, or a root that already led to it
//! (`A -> B`, then `B -> A`), and [`DeviceList::from_ops`] drops it. It could
//! give no authority that the chain does not already have, and refusing it
//! keeps the chain a line. (It is *not* refused merely because its new root is
//! already in the chain: two different rotations by one root, even to the same
//! new root, are a fork and both are stored, so that every device sees it.)
//!
//! # Membership
//!
//! A `RotateRoot` carries a full **snapshot** of the membership at the time
//! (`members` and `revoked`). Only the snapshot and the operations signed by
//! the current root count: operations of retired roots are kept in the log
//! (they are valid, and a second `RotateRoot` of a retired root is the proof of
//! a fork) but ignored. Within the current epoch:
//!
//! ```text
//! members = (snapshot.members ∪ Adds) − (snapshot.revoked ∪ Revokes)
//! ```
//!
//! - **Revocation is permanent.** A revoked id never comes back: a later `Add`
//!   of it, with any `hlc`, in any order, is ignored (a new identity is
//!   needed), and the id travels in every following snapshot. A device can be
//!   revoked before it is added.
//! - **One id, one key set.** If an id is already a member (from the snapshot
//!   or an earlier `Add`), another `Add` of it does nothing: the first one in
//!   `(hlc, signed bytes)` order wins, so the name is the first one too. An id
//!   is a hash of the keys, so two different key sets with the same id would be
//!   a collision (2^64 work for a birthday pair, 2^128 for a chosen id); the
//!   rule only makes the outcome deterministic.
//! - A snapshot is read as given: a duplicate member id counts once (the first
//!   listed wins), and an id listed in `revoked` is not a member whatever
//!   `members` says. [`DeviceList::rotate_root`] never writes either.
//! - An `Add` signed by the old root on a device that had not seen the
//!   rotation yet is lost, like any other old-root operation: do it again with
//!   the new root.
//!
//! Everything is a function of the set of stored operations, so every device
//! that stores the same operations computes the same list, status and root.
//!
//! # Order and arrival
//!
//! [`DeviceList::insert`] refuses an operation whose signer is not (yet) in the
//! chain with [`CoreError::Unauthorized`] and stores nothing: an operation of
//! a new root can arrive before the `RotateRoot` that introduces it, and the
//! sync layer delivers it again once the `RotateRoot` is stored.
//! [`DeviceList::from_ops`] does that itself: it applies a batch until nothing
//! more can be applied, so the order of the batch does not matter.
//!
//! # Bounds
//!
//! Every limit fails closed (an error, never an eviction) and only
//! root-signed operations reach the storage, so a stranger cannot hit them.
//!
//! - At most [`MAX_DEVICE_OPS`] stored operations: [`DeviceList::insert`] then
//!   returns [`CoreError::Malformed`] (`"device list full"`). Which operations
//!   [`DeviceList::from_ops`] keeps of a batch that is over the limit is a
//!   function of the batch as a set, but arbitrary. (Stay far below: a list
//!   with a handful of devices has tens of operations.)
//! - At most [`MAX_SNAPSHOT_ENTRIES`] members and as many revoked ids in a
//!   `RotateRoot`; [`DeviceList::rotate_root`] fails with
//!   [`CoreError::Malformed`] beyond that.
//! - Names are at most [`MAX_NAME_CHARS`] characters (not bytes).
//! - Replaying the list is `O(n log n)` in the number of stored operations.
//!
//! # No panics, no clock
//!
//! Nothing here panics on external input, reads a clock or touches the
//! network: `hlc` values are passed in.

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

/// How many operations a [`DeviceList`] stores at most.
pub const MAX_DEVICE_OPS: usize = 4096;

/// How many members, and how many revoked ids, a `RotateRoot` snapshot holds
/// at most.
pub const MAX_SNAPSHOT_ENTRIES: usize = 1024;

/// What an operation does. Every operation is signed by a root.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub enum DeviceOp {
    /// Authorize `device` (its public keys), under a name for people to
    /// recognize it by, at most [`MAX_NAME_CHARS`] characters.
    Add { device: DevicePublic, name: String },
    /// Revoke the device with this id, for good.
    Revoke { device: DeviceId },
    /// Hand the authority to `new_root` and retire the signer, carrying the
    /// membership over as a snapshot (see the module documentation): the
    /// devices that are members (`members`, at most [`MAX_SNAPSHOT_ENTRIES`])
    /// and every id ever revoked (`revoked`, at most as many).
    RotateRoot {
        new_root: DevicePublic,
        members: Vec<(DevicePublic, String)>,
        revoked: Vec<DeviceId>,
    },
}

/// A [`DeviceOp`] with its context and its signature.
///
/// Build one with [`sign_op`] (or let the [`DeviceList`] helpers do it);
/// [`DeviceList::insert`] checks it.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct SignedDeviceOp {
    /// The account this operation belongs to.
    pub account_id: Uuid,
    /// What it does.
    pub op: DeviceOp,
    /// When it was made. Metadata only: it decides nothing about authority.
    pub hlc: Hlc,
    /// The root that made and signed it.
    pub signer: DevicePublic,
    /// The signature, over everything above (see the module documentation).
    pub sig: HybridSignature,
}

/// Whether a [`DeviceList`] can be used.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ListStatus {
    /// The root chain is linear: the list says who is authorized.
    Ok,
    /// A root of the chain signed two different `RotateRoot` operations: the
    /// master password was leaked or misused. Nobody is authorized and nothing can be changed; the
    /// user starts a new list (see the module documentation).
    Compromised,
}

/// The bytes the signature of an operation covers.
fn signed_message(account_id: Uuid, op: &DeviceOp, hlc: &Hlc, signer: &DevicePublic) -> Vec<u8> {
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

/// Signs `op` as `root`: the result's `signer` is the public record of `root`.
///
/// Nothing is checked here (not the name, not the device record, not whether
/// `root` is the root of any list): that is [`DeviceList::insert`]'s job, on
/// every device that receives the operation. `root` comes from
/// [`account::devlist_root`](crate::account::devlist_root), with the master
/// password just typed; `hlc` should come from this device's clock. The
/// [`DeviceList`] helpers ([`add`](DeviceList::add),
/// [`revoke`](DeviceList::revoke), [`rotate_root`](DeviceList::rotate_root))
/// call this and store the result.
///
/// Passing any other identity signs a well-formed operation that no list
/// accepts.
///
/// # Panics
///
/// Never in practice; see [`DeviceIdentity::sign`].
pub fn sign_op(root: &DeviceIdentity, account_id: Uuid, op: DeviceOp, hlc: Hlc) -> SignedDeviceOp {
    let signer = root.public();
    let sig = root.sign(&signed_message(account_id, &op, &hlc, &signer));
    SignedDeviceOp {
        account_id,
        op,
        hlc,
        signer,
        sig,
    }
}

/// The order of the log: `hlc`, then the bytes of the signed message.
///
/// `Equal` means the same account, operation, `hlc` and signer: the same
/// operation (two valid signatures of it would be interchangeable).
fn log_order(a: &SignedDeviceOp, b: &SignedDeviceOp) -> Ordering {
    a.hlc
        .cmp(&b.hlc)
        // The `hlc` carries a device id, so ties are rare: the bytes are only
        // built then.
        .then_with(|| message_of(a).cmp(&message_of(b)))
}

/// What can be checked about an operation without any other context.
fn check_format(op: &SignedDeviceOp) -> Result<(), CoreError> {
    match &op.op {
        DeviceOp::Add { device, name } => check_member(device, name),
        DeviceOp::Revoke { .. } => Ok(()),
        DeviceOp::RotateRoot {
            new_root,
            members,
            revoked,
        } => {
            if members.len() > MAX_SNAPSHOT_ENTRIES || revoked.len() > MAX_SNAPSHOT_ENTRIES {
                return Err(CoreError::Malformed(
                    "root rotation snapshot is too large".into(),
                ));
            }
            new_root.validate()?;
            if *new_root == op.signer {
                return Err(CoreError::Malformed(
                    "a root rotation must name another root".into(),
                ));
            }
            members
                .iter()
                .try_for_each(|(device, name)| check_member(device, name))
        }
    }
}

fn check_member(device: &DevicePublic, name: &str) -> Result<(), CoreError> {
    device.validate()?;
    if name.chars().count() > MAX_NAME_CHARS {
        return Err(CoreError::Malformed("device name is too long".into()));
    }
    Ok(())
}

/// What the list remembers about a stored operation, so that the replay does
/// not hash keys again.
#[derive(Clone, Debug)]
struct OpKeys {
    /// Fingerprint of the signer.
    signer: [u8; 32],
    /// Fingerprint of the new root, for a `RotateRoot`.
    new_root: Option<[u8; 32]>,
}

/// The outcome of the replay.
#[derive(Clone, Debug)]
struct View {
    status: ListStatus,
    /// Index in `ops` of the `RotateRoot` that introduced the current root;
    /// `None` when it is the pinned root.
    tip_op: Option<usize>,
    /// The authorized devices, by id.
    members: BTreeMap<DeviceId, (DevicePublic, String)>,
    /// Every revoked id of the current epoch (snapshot and `Revoke`s).
    revoked: BTreeSet<DeviceId>,
}

// ---------------------------------------------------------------------------
// The list
// ---------------------------------------------------------------------------

/// The signed list of devices of one account (see the module documentation).
#[derive(Clone, Debug)]
pub struct DeviceList {
    account_id: Uuid,
    /// The root the list starts from.
    pinned: DevicePublic,
    /// The stored operations, in [`log_order`]. Every one verified and signed
    /// by a root of the chain.
    ops: Vec<SignedDeviceOp>,
    /// What is known about each of `ops`.
    keys: Vec<OpKeys>,
    /// The fingerprints of the roots of the chain: the pinned root, and the
    /// `new_root` of every stored `RotateRoot`.
    chain: BTreeSet<[u8; 32]>,
    /// The rotations that are stored: the fingerprints of the roots each root
    /// named. Never has a cycle (see `closes_a_cycle`).
    edges: BTreeMap<[u8; 32], BTreeSet<[u8; 32]>>,
    /// How many operations fit: [`MAX_DEVICE_OPS`], except in the tests of the
    /// limit, which would otherwise have to sign thousands of operations.
    max_ops: usize,
    view: View,
}

impl DeviceList {
    /// An empty list for `account_id`, starting from the pinned root `root`.
    ///
    /// `root` is the public key of the account's root: the account's creator
    /// knows it ([`DeviceList::genesis`] pins the one it is given), and a
    /// device that joins gets it inside the authenticated Welcome of its
    /// pairing. Never take it from the relay alone: whoever chooses it chooses
    /// who runs the list. A `root` that is not a valid key record makes a list
    /// that refuses everything.
    pub fn new(account_id: Uuid, root: DevicePublic) -> DeviceList {
        let tip = root.fingerprint();
        DeviceList {
            account_id,
            pinned: root,
            ops: Vec::new(),
            keys: Vec::new(),
            chain: BTreeSet::from([tip]),
            edges: BTreeMap::new(),
            max_ops: MAX_DEVICE_OPS,
            view: View {
                status: ListStatus::Ok,
                tip_op: None,
                members: BTreeMap::new(),
                revoked: BTreeSet::new(),
            },
        }
    }

    /// Starts the list of a new account: pins `root`, and adds `first_device`
    /// under `name`. Returns the list and the root-signed `Add`, which every
    /// other device needs to rebuild the list.
    ///
    /// `root` comes from [`account::devlist_root`](crate::account::devlist_root).
    /// `hlc` should come from the first device's clock.
    ///
    /// # Errors
    ///
    /// [`CoreError::Malformed`] if `first_device` is not a valid key record or
    /// `name` is longer than [`MAX_NAME_CHARS`] characters.
    pub fn genesis(
        root: &DeviceIdentity,
        account_id: Uuid,
        first_device: DevicePublic,
        name: &str,
        hlc: Hlc,
    ) -> Result<(DeviceList, SignedDeviceOp), CoreError> {
        let mut list = DeviceList::new(account_id, root.public());
        let op = list.add(root, first_device, name, hlc)?;
        Ok((list, op))
    }

    /// Rebuilds the list of the account `account_id` that starts from the
    /// pinned root `root`, from the operations received, in any order.
    ///
    /// Operations that do not pass [`insert`](Self::insert) (another account,
    /// malformed, bad signature, a signer that is not a root of the chain) are
    /// **dropped silently**, so that one bad record cannot stop a device from
    /// loading the list; nothing here panics on any input. An operation of a
    /// root that a `RotateRoot` of the same batch introduces is applied: the
    /// batch is applied until nothing more can be, so its order does not matter.
    /// With more than [`MAX_DEVICE_OPS`] applicable operations the excess is
    /// dropped (which ones depends on the batch as a set, not on its order).
    pub fn from_ops(account_id: Uuid, root: DevicePublic, ops: Vec<SignedDeviceOp>) -> DeviceList {
        DeviceList::new(account_id, root).filled_with(ops)
    }

    /// [`from_ops`](Self::from_ops) on an empty list.
    fn filled_with(mut self, ops: Vec<SignedDeviceOp>) -> DeviceList {
        let list = &mut self;

        // What stands on its own, in the order of the log (so that the result
        // depends on the set only, whatever the order of `ops`).
        let mut waiting: Vec<(SignedDeviceOp, OpKeys)> = ops
            .into_iter()
            .filter_map(|op| list.verify(&op).ok().map(|keys| (op, keys)))
            .collect();
        waiting.sort_by(|(a, _), (b, _)| log_order(a, b));
        waiting.dedup_by(|(a, _), (b, _)| log_order(a, b) == Ordering::Equal);

        // Apply until nothing moves: an operation of a new root waits for the
        // `RotateRoot` that introduces it.
        let mut accepted: Vec<(SignedDeviceOp, OpKeys)> = Vec::new();
        loop {
            let before = waiting.len();
            let mut later = Vec::new();
            for (op, keys) in waiting {
                if !list.chain.contains(&keys.signer) {
                    later.push((op, keys));
                    continue;
                }
                // Dropped for good: see `closes_a_cycle`.
                if list.closes_a_cycle(&keys) || accepted.len() >= list.max_ops {
                    continue;
                }
                list.admit(&keys);
                accepted.push((op, keys));
            }
            waiting = later;
            if waiting.len() == before || waiting.is_empty() {
                break;
            }
        }

        accepted.sort_by(|(a, _), (b, _)| log_order(a, b));
        (list.ops, list.keys) = accepted.into_iter().unzip();
        list.refresh();
        self
    }

    /// Adds an operation to the list.
    ///
    /// Checks, in this order: the operation is for this account; its format
    /// (device records valid, names and snapshot within the limits); its
    /// signature; that its signer is a root of the chain; and that there is
    /// room. Inserting the same operation again (same account, content, `hlc`
    /// and signer) does nothing, and the order of the insertions does not
    /// matter.
    ///
    /// An operation of a root that the stored `RotateRoot`s do not (yet)
    /// introduce is **not stored**: insert it again after the `RotateRoot`
    /// (see [`from_ops`](Self::from_ops) for a batch). An operation of a
    /// *retired* root is stored (it is valid, and the evidence of a fork) but
    /// changes nothing.
    ///
    /// # Errors
    ///
    /// - [`CoreError::Malformed`] if the operation is for another account, a
    ///   name is longer than [`MAX_NAME_CHARS`] characters, a device record or
    ///   `new_root` is invalid, `new_root` is the signer or a root that already
    ///   led to it (a cycle), a snapshot is over [`MAX_SNAPSHOT_ENTRIES`], or
    ///   the list already stores [`MAX_DEVICE_OPS`] operations.
    /// - [`CoreError::InvalidSignature`] if the signature does not verify under
    ///   `signer`.
    /// - [`CoreError::Unauthorized`] if `signer` is not a root of the chain: a
    ///   device, a stranger, or a root that is not introduced yet.
    pub fn insert(&mut self, op: SignedDeviceOp) -> Result<(), CoreError> {
        let keys = self.verify(&op)?;
        if !self.chain.contains(&keys.signer) {
            return Err(CoreError::Unauthorized);
        }
        let position = match self.ops.binary_search_by(|stored| log_order(stored, &op)) {
            Ok(_) => return Ok(()),
            Err(position) => position,
        };
        if self.closes_a_cycle(&keys) {
            return Err(CoreError::Malformed(
                "root rotation brings back a root of the chain".into(),
            ));
        }
        if self.ops.len() >= self.max_ops {
            return Err(CoreError::Malformed("device list full".into()));
        }
        self.admit(&keys);
        self.ops.insert(position, op);
        self.keys.insert(position, keys);
        self.refresh();
        Ok(())
    }

    /// Adds the root that a stored (or about to be stored) `RotateRoot` names to
    /// the chain.
    fn admit(&mut self, keys: &OpKeys) {
        if let Some(new_root) = keys.new_root {
            self.chain.insert(new_root);
            self.edges.entry(keys.signer).or_default().insert(new_root);
        }
    }

    /// Whether a `RotateRoot` would bring back a root that already led to its
    /// signer: it names the signer, or a root from which the stored rotations
    /// reach the signer. Such a rotation is refused (and dropped by
    /// [`from_ops`](Self::from_ops)) rather than stored: it can give no
    /// authority that the chain does not already have, so nothing is lost, and
    /// the chain never loops.
    ///
    /// Deliberately not "any root that is already in the chain": two rotations
    /// by one root to the *same* new root are a fork and must both be stored to
    /// be seen (otherwise whichever arrived first would win, with its snapshot).
    fn closes_a_cycle(&self, keys: &OpKeys) -> bool {
        let Some(new_root) = keys.new_root else {
            return false;
        };
        let mut seen = BTreeSet::from([new_root]);
        let mut todo = vec![new_root];
        while let Some(root) = todo.pop() {
            if root == keys.signer {
                return true;
            }
            for &next in self.edges.get(&root).into_iter().flatten() {
                if seen.insert(next) {
                    todo.push(next);
                }
            }
        }
        false
    }

    /// What can be checked about `op` without the stored operations: account,
    /// format and signature.
    fn verify(&self, op: &SignedDeviceOp) -> Result<OpKeys, CoreError> {
        if op.account_id != self.account_id {
            return Err(CoreError::Malformed(
                "operation belongs to another account".into(),
            ));
        }
        check_format(op)?;
        // `verify` checks the signer's record as far as it needs to: a signer
        // that is not the pinned root or the `new_root` of a stored
        // `RotateRoot` (all of them validated) is refused right after.
        op.signer.verify(&message_of(op), &op.sig)?;
        Ok(OpKeys {
            signer: op.signer.fingerprint(),
            new_root: match &op.op {
                DeviceOp::RotateRoot { new_root, .. } => Some(new_root.fingerprint()),
                DeviceOp::Add { .. } | DeviceOp::Revoke { .. } => None,
            },
        })
    }

    /// Replays the stored operations.
    fn refresh(&mut self) {
        self.view = self.replay();
    }

    fn replay(&self) -> View {
        let pinned = self.pinned.fingerprint();
        let compromised = View {
            status: ListStatus::Compromised,
            tip_op: None,
            members: BTreeMap::new(),
            revoked: BTreeSet::new(),
        };

        // The rotations, by the root that signed them.
        let mut rotations: BTreeMap<[u8; 32], Vec<(usize, [u8; 32])>> = BTreeMap::new();
        for (index, keys) in self.keys.iter().enumerate() {
            if let Some(new_root) = keys.new_root {
                rotations
                    .entry(keys.signer)
                    .or_default()
                    .push((index, new_root));
            }
        }

        // Follow them from the pinned root to the tip. Two rotations by one
        // root is a compromise. So is a root that comes back, which `insert`
        // and `from_ops` never store: this only keeps a log that was assembled
        // some other way from looping for ever.
        let mut seen = BTreeSet::from([pinned]);
        let (mut tip, mut tip_op) = (pinned, None);
        while let Some(edges) = rotations.get(&tip) {
            let &[(index, next)] = edges.as_slice() else {
                return compromised;
            };
            if !seen.insert(next) {
                return compromised;
            }
            (tip, tip_op) = (next, Some(index));
        }

        // The epoch of the tip: its snapshot, then its own operations in the
        // order of the log (the first `Add` of an id wins).
        let mut members: BTreeMap<DeviceId, (DevicePublic, String)> = BTreeMap::new();
        let mut revoked: BTreeSet<DeviceId> = BTreeSet::new();
        if let Some(DeviceOp::RotateRoot {
            members: snapshot,
            revoked: snapshot_revoked,
            ..
        }) = tip_op.map(|index| &self.ops[index].op)
        {
            for (device, name) in snapshot {
                members
                    .entry(device.id())
                    .or_insert_with(|| (device.clone(), name.clone()));
            }
            revoked.extend(snapshot_revoked.iter().copied());
        }
        for (op, keys) in self.ops.iter().zip(&self.keys) {
            if keys.signer != tip {
                continue;
            }
            match &op.op {
                DeviceOp::Add { device, name } => {
                    members
                        .entry(device.id())
                        .or_insert_with(|| (device.clone(), name.clone()));
                }
                DeviceOp::Revoke { device } => {
                    revoked.insert(*device);
                }
                // The tip has signed no rotation.
                DeviceOp::RotateRoot { .. } => {}
            }
        }
        members.retain(|id, _| !revoked.contains(id));

        View {
            status: ListStatus::Ok,
            tip_op,
            members,
            revoked,
        }
    }

    fn is_current_root(&self, root: &DeviceIdentity) -> bool {
        self.current_root() == Some(&root.public())
    }

    /// Signs `op` with `root` and stores it, if `root` is the current root.
    fn issue(
        &mut self,
        root: &DeviceIdentity,
        op: DeviceOp,
        hlc: Hlc,
    ) -> Result<SignedDeviceOp, CoreError> {
        if !self.is_current_root(root) {
            return Err(CoreError::Unauthorized);
        }
        let signed = sign_op(root, self.account_id, op, hlc);
        self.insert(signed.clone())?;
        Ok(signed)
    }

    /// Authorizes `device` under `name`, signed by `root`, and returns the
    /// signed operation to share with the other devices.
    ///
    /// `root` must be the **current** root (from
    /// [`account::devlist_root`](crate::account::devlist_root), with the master
    /// password just typed).
    ///
    /// # Errors
    ///
    /// - [`CoreError::Unauthorized`] if `root` is not the current root (a
    ///   retired root, another identity, or the list is
    ///   [compromised](ListStatus::Compromised)).
    /// - Whatever [`insert`](Self::insert) reports: [`CoreError::Malformed`]
    ///   for an invalid `device`, a name over [`MAX_NAME_CHARS`] characters, or
    ///   a full list.
    pub fn add(
        &mut self,
        root: &DeviceIdentity,
        device: DevicePublic,
        name: &str,
        hlc: Hlc,
    ) -> Result<SignedDeviceOp, CoreError> {
        let op = DeviceOp::Add {
            device,
            name: name.to_owned(),
        };
        self.issue(root, op, hlc)
    }

    /// Revokes the device `device`, for good, signed by `root`, and returns the
    /// signed operation to share with the other devices.
    ///
    /// A revoked device keeps the keys it has, so after revoking a stolen
    /// device the user also changes the master password
    /// ([`account::change_password`](crate::account::change_password)) and
    /// calls [`rotate_root`](Self::rotate_root) with the old and the new root,
    /// and rotates the account key
    /// ([`account::rotate_account_key`](crate::account::rotate_account_key)).
    ///
    /// # Errors
    ///
    /// - [`CoreError::Unauthorized`] if `root` is not the current root.
    /// - [`CoreError::Malformed`] if the list is full.
    pub fn revoke(
        &mut self,
        root: &DeviceIdentity,
        device: DeviceId,
        hlc: Hlc,
    ) -> Result<SignedDeviceOp, CoreError> {
        self.issue(root, DeviceOp::Revoke { device }, hlc)
    }

    /// Hands the authority from `old` to `new`: signs a `RotateRoot`, with a
    /// snapshot of the current membership, with `old`, and returns it to share
    /// with the other devices.
    ///
    /// `old` must be the **current** root. From then on only `new` counts:
    /// every later operation of `old` is ignored, and a second rotation signed
    /// by `old` marks the list [compromised](ListStatus::Compromised).
    ///
    /// Call it with the roots of the old and the new master password when the
    /// master password changes
    /// ([`account::change_password`](crate::account::change_password): both
    /// roots come from [`account::devlist_root`](crate::account::devlist_root),
    /// one with each bundle and password), and after revoking a stolen device,
    /// to retire a root that the device's owner may have lost with it. Rotate
    /// **once**, on one device, and let the other devices receive it: two
    /// devices rotating the same root at the same time is a fork.
    ///
    /// # Errors
    ///
    /// - [`CoreError::Unauthorized`] if `old` is not the current root.
    /// - [`CoreError::Malformed`] if `new` is `old` or a root that already led
    ///   to it (the chain is a line: a root is never brought back), if the
    ///   snapshot would exceed [`MAX_SNAPSHOT_ENTRIES`], or the list is full.
    pub fn rotate_root(
        &mut self,
        old: &DeviceIdentity,
        new: &DeviceIdentity,
        hlc: Hlc,
    ) -> Result<SignedDeviceOp, CoreError> {
        let op = DeviceOp::RotateRoot {
            new_root: new.public(),
            members: self.view.members.values().cloned().collect(),
            revoked: self.view.revoked.iter().copied().collect(),
        };
        self.issue(old, op, hlc)
    }

    /// Whether the device with this id is authorized. `false` for every id
    /// when the list is [compromised](ListStatus::Compromised).
    pub fn is_authorized(&self, id: &DeviceId) -> bool {
        self.view.members.contains_key(id)
    }

    /// The authorized devices and their names, by device id. Empty when the
    /// list is [compromised](ListStatus::Compromised).
    pub fn active(&self) -> Vec<(DevicePublic, String)> {
        self.view.members.values().cloned().collect()
    }

    /// The stored operations, in a fixed order (by `hlc`, then by signed bytes),
    /// to synchronize: whoever calls [`from_ops`](Self::from_ops) with them
    /// rebuilds this list.
    pub fn ops(&self) -> &[SignedDeviceOp] {
        &self.ops
    }

    /// Whether the list can be used.
    pub fn status(&self) -> ListStatus {
        self.view.status
    }

    /// The current root: the one that signs the next operation. `None` when the
    /// list is [compromised](ListStatus::Compromised).
    pub fn current_root(&self) -> Option<&DevicePublic> {
        if self.view.status == ListStatus::Compromised {
            return None;
        }
        match self.view.tip_op.map(|index| &self.ops[index].op) {
            Some(DeviceOp::RotateRoot { new_root, .. }) => Some(new_root),
            _ => Some(&self.pinned),
        }
    }

    /// The root the list starts from (see [`DeviceList::new`]). A device that
    /// pairs a new one hands it over together with the operations.
    pub fn pinned_root(&self) -> &DevicePublic {
        &self.pinned
    }

    /// The account the list belongs to.
    pub fn account_id(&self) -> Uuid {
        self.account_id
    }
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use super::*;

    fn identity(byte: u8) -> DeviceIdentity {
        DeviceIdentity::from_seed(Zeroizing::new([byte; 32]))
    }

    /// A key record that is not valid (the signed message does not need it to
    /// be): short vectors keep the expected bytes readable.
    fn fake_public(byte: u8) -> DevicePublic {
        DevicePublic {
            x25519: [byte; 32],
            mlkem768_ek: vec![byte + 1],
            ed25519: [byte + 2; 32],
            mldsa65_vk: vec![byte + 3],
        }
    }

    fn fake_op(op: DeviceOp) -> SignedDeviceOp {
        SignedDeviceOp {
            account_id: Uuid::from_u128(1),
            op,
            hlc: Hlc {
                wall_ms: 5,
                counter: 1,
                device: DeviceId([3; 16]),
            },
            signer: fake_public(8),
            sig: HybridSignature {
                ed25519: vec![],
                mldsa65: vec![],
            },
        }
    }

    // base64url (no padding) of the fake keys: [4;32], [5], [6;32], [7] for
    // `fake_public(4)`; [8;32], [9], [10;32], [11] for `fake_public(8)`, the
    // signer. Computed with an independent base64 tool.
    const PUBLIC_4: &str = r#"{"x25519":"BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ","mlkem768_ek":"BQ","ed25519":"BgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgY","mldsa65_vk":"Bw"}"#;
    const PUBLIC_8: &str = r#"{"x25519":"CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg","mlkem768_ek":"CQ","ed25519":"CgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgo","mldsa65_vk":"Cw"}"#;
    const HLC: &str = r#"{"wall_ms":5,"counter":1,"device":"AwMDAwMDAwMDAwMDAwMDAw"}"#;

    /// The exact bytes that are signed, for a fixed operation. If this test
    /// has to change, every signature ever made over a device operation stops
    /// verifying: that is a format break, not a refactoring.
    #[test]
    fn signed_message_layout_is_pinned() {
        let add = fake_op(DeviceOp::Add {
            device: fake_public(4),
            name: "n\u{e9}".into(),
        });
        assert_eq!(
            message_of(&add),
            format!(
                "sanctum/v2/devop[\"00000000-0000-0000-0000-000000000001\",\
                 {{\"Add\":{{\"device\":{PUBLIC_4},\"name\":\"n\u{e9}\"}}}},{HLC},{PUBLIC_8}]"
            )
            .into_bytes()
        );

        let revoke = fake_op(DeviceOp::Revoke {
            device: DeviceId([2; 16]),
        });
        assert_eq!(
            message_of(&revoke),
            format!(
                "sanctum/v2/devop[\"00000000-0000-0000-0000-000000000001\",\
                 {{\"Revoke\":{{\"device\":\"AgICAgICAgICAgICAgICAg\"}}}},{HLC},{PUBLIC_8}]"
            )
            .into_bytes()
        );

        let rotate = fake_op(DeviceOp::RotateRoot {
            new_root: fake_public(4),
            members: vec![(fake_public(4), "a".into()), (fake_public(8), "b".into())],
            revoked: vec![DeviceId([2; 16]), DeviceId([3; 16])],
        });
        assert_eq!(
            message_of(&rotate),
            format!(
                "sanctum/v2/devop[\"00000000-0000-0000-0000-000000000001\",\
                 {{\"RotateRoot\":{{\"new_root\":{PUBLIC_4},\
                 \"members\":[[{PUBLIC_4},\"a\"],[{PUBLIC_8},\"b\"]],\
                 \"revoked\":[\"AgICAgICAgICAgICAgICAg\",\"AwMDAwMDAwMDAwMDAwMDAw\"]}}}},\
                 {HLC},{PUBLIC_8}]"
            )
            .into_bytes()
        );
        // Empty snapshot.
        let empty = fake_op(DeviceOp::RotateRoot {
            new_root: fake_public(4),
            members: vec![],
            revoked: vec![],
        });
        assert_eq!(
            message_of(&empty),
            format!(
                "sanctum/v2/devop[\"00000000-0000-0000-0000-000000000001\",\
                 {{\"RotateRoot\":{{\"new_root\":{PUBLIC_4},\"members\":[],\"revoked\":[]}}}},\
                 {HLC},{PUBLIC_8}]"
            )
            .into_bytes()
        );
    }

    /// Whoever receives an operation as JSON must rebuild the very bytes that
    /// were signed.
    #[test]
    fn parsing_and_serializing_again_gives_the_same_signed_bytes() {
        let root = identity(9);
        let other = identity(10);
        let hlc = Hlc {
            wall_ms: 1_800_000_000_000,
            counter: 7,
            device: other.public().id(),
        };
        for op in [
            DeviceOp::Add {
                device: other.public(),
                name: "t\u{e9}l\u{e9}phone \"perso\" \\ \u{1f511}".into(),
            },
            DeviceOp::Revoke {
                device: other.public().id(),
            },
            DeviceOp::RotateRoot {
                new_root: other.public(),
                members: vec![(root.public(), "t\u{e9}l\u{e9}phone \u{1f511}".into())],
                revoked: vec![DeviceId([0; 16]), DeviceId([0xFF; 16])],
            },
            DeviceOp::RotateRoot {
                new_root: other.public(),
                members: vec![],
                revoked: vec![],
            },
        ] {
            let signed = sign_op(&root, Uuid::from_u128(0xACC0), op, hlc);
            let json = serde_json::to_string(&signed).unwrap();
            let parsed: SignedDeviceOp = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, signed);
            assert_eq!(message_of(&parsed), message_of(&signed));
            // ... and through the pretty-printed form, too.
            let pretty = serde_json::to_string_pretty(&signed).unwrap();
            let reparsed: SignedDeviceOp = serde_json::from_str(&pretty).unwrap();
            assert_eq!(message_of(&reparsed), message_of(&signed));

            root.public()
                .verify(&message_of(&parsed), &parsed.sig)
                .unwrap();
        }
    }

    #[test]
    fn log_order_is_by_hlc_then_bytes() {
        let early = fake_op(DeviceOp::Revoke {
            device: DeviceId([9; 16]),
        });
        let mut late = early.clone();
        late.hlc.wall_ms += 1;
        assert_eq!(log_order(&early, &late), Ordering::Less);
        assert_eq!(log_order(&late, &early), Ordering::Greater);
        assert_eq!(log_order(&early, &early.clone()), Ordering::Equal);

        // Same `hlc`: the signed bytes decide, and the signature does not.
        let mut same_time = early.clone();
        same_time.op = DeviceOp::Revoke {
            device: DeviceId([1; 16]),
        };
        assert_eq!(log_order(&same_time, &early), Ordering::Less);
        let mut resigned = early.clone();
        resigned.sig.ed25519 = vec![1, 2, 3];
        assert_eq!(log_order(&resigned, &early), Ordering::Equal);
    }

    // -----------------------------------------------------------------------
    // The limits (with a small `max_ops`: signing 4096 operations takes minutes)
    // -----------------------------------------------------------------------

    const ACCOUNT: Uuid = Uuid::from_u128(0xACC0);

    fn at(wall_ms: u64) -> Hlc {
        Hlc {
            wall_ms,
            counter: 0,
            device: DeviceId([1; 16]),
        }
    }

    fn add_device(root: &DeviceIdentity, device: &DevicePublic, wall_ms: u64) -> SignedDeviceOp {
        let op = DeviceOp::Add {
            device: device.clone(),
            name: "d".into(),
        };
        sign_op(root, ACCOUNT, op, at(wall_ms))
    }

    fn list_with_limit(root: &DeviceIdentity, max_ops: usize) -> DeviceList {
        let mut list = DeviceList::new(ACCOUNT, root.public());
        list.max_ops = max_ops;
        list
    }

    #[test]
    fn the_limits_have_their_documented_values() {
        assert_eq!(MAX_DEVICE_OPS, 4096);
        assert_eq!(MAX_SNAPSHOT_ENTRIES, 1024);
        assert_eq!(MAX_NAME_CHARS, 64);
        let list = DeviceList::new(ACCOUNT, identity(1).public());
        assert_eq!(list.max_ops, MAX_DEVICE_OPS);
        assert_eq!(
            DeviceList::from_ops(ACCOUNT, identity(1).public(), vec![]).max_ops,
            MAX_DEVICE_OPS
        );
    }

    #[test]
    fn device_list_full_fails_closed() {
        let (root, device) = (identity(1), identity(2).public());
        let mut list = list_with_limit(&root, 3);
        let stored: Vec<SignedDeviceOp> = (1..=3).map(|i| add_device(&root, &device, i)).collect();
        for op in &stored {
            list.insert(op.clone()).unwrap();
        }
        let before: Vec<SignedDeviceOp> = list.ops().to_vec();
        let full = CoreError::Malformed("device list full".into());

        // A valid operation of the root is refused, and nothing is evicted.
        let one_more = add_device(&root, &device, 4);
        assert_eq!(list.insert(one_more.clone()), Err(full.clone()));
        assert!(!list.ops().contains(&one_more));
        // The helpers too: adding, revoking, and rotating the root (the user
        // then starts a new list).
        assert_eq!(
            list.add(&root, device.clone(), "d", at(5)),
            Err(full.clone())
        );
        assert_eq!(list.revoke(&root, device.id(), at(5)), Err(full.clone()));
        assert_eq!(list.rotate_root(&root, &identity(3), at(5)), Err(full));
        assert_eq!(list.ops(), before.as_slice());

        // What is stored can be offered again: that is not an addition.
        for op in &stored {
            list.insert(op.clone()).unwrap();
        }
        assert_eq!(list.ops(), before.as_slice());
        // Somebody who is not a root is unauthorized, whether the list is full
        // or not: he cannot use up the room.
        assert_eq!(
            list.insert(add_device(&identity(9), &device, 6)),
            Err(CoreError::Unauthorized)
        );
    }

    #[test]
    fn a_batch_over_the_limit_is_cut_the_same_way_whatever_its_order() {
        let (root, device) = (identity(1), identity(2).public());
        let batch: Vec<SignedDeviceOp> = (1..=7).map(|i| add_device(&root, &device, i)).collect();
        let mut orders = vec![batch.clone()];
        let mut reversed = batch.clone();
        reversed.reverse();
        orders.push(reversed);
        let mut shifted = batch.clone();
        shifted.rotate_left(3);
        orders.push(shifted);
        // Duplicates do not use room either.
        orders.push([batch.clone(), batch.clone()].concat());

        for order in orders {
            let list = list_with_limit(&root, 4).filled_with(order);
            assert_eq!(list.ops(), &batch[..4]);
            assert!(list.is_authorized(&device.id()));
        }
    }

    #[test]
    fn a_batch_cut_inside_a_rotation_drops_what_depends_on_it() {
        // A batch cut inside a rotation drops the rotation and what depends on
        // it, in every order: the stored operations always belong to a root of
        // the chain.
        let (root0, root1, device) = (identity(1), identity(2), identity(3).public());
        let rotation = sign_op(
            &root0,
            ACCOUNT,
            DeviceOp::RotateRoot {
                new_root: root1.public(),
                members: vec![],
                revoked: vec![],
            },
            at(3),
        );
        let batch = vec![
            add_device(&root0, &device, 1),
            add_device(&root0, &device, 2),
            rotation,
            add_device(&root1, &device, 4),
        ];
        for order in [batch.clone(), batch.iter().rev().cloned().collect()] {
            let list = list_with_limit(&root0, 2).filled_with(order);
            assert_eq!(list.ops(), &batch[..2]);
            assert_eq!(list.current_root(), Some(&root0.public()));
        }
    }

    #[test]
    fn a_cyclic_log_that_got_past_insert_is_compromised_not_a_loop() {
        // `insert` and `from_ops` never store a rotation that brings a root
        // back; the replay still answers (fail closed) if it meets one.
        let (root0, root1) = (identity(1), identity(2));
        let rotation = |signer: &DeviceIdentity, new_root: &DeviceIdentity, wall_ms| {
            let op = DeviceOp::RotateRoot {
                new_root: new_root.public(),
                members: vec![],
                revoked: vec![],
            };
            sign_op(signer, ACCOUNT, op, at(wall_ms))
        };
        let mut list = DeviceList::new(ACCOUNT, root0.public());
        list.insert(rotation(&root0, &root1, 1)).unwrap();
        assert_eq!(list.current_root(), Some(&root1.public()));

        let back = rotation(&root1, &root0, 2);
        assert!(matches!(
            list.insert(back.clone()),
            Err(CoreError::Malformed(_))
        ));
        assert_eq!(list.ops().len(), 1);

        // Stored by hand, as if some other code had.
        let keys = list.verify(&back).unwrap();
        list.ops.push(back);
        list.keys.push(keys);
        list.refresh();
        assert_eq!(list.status(), ListStatus::Compromised);
        assert_eq!(list.current_root(), None);
        assert!(list.active().is_empty());
    }
}
