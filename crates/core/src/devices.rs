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
//!   `Revoke` delays it; the revocation applies as soon as it is delivered,
//!   even if the root was rotated in the meantime (revocations are permanent
//!   across rotations, see *Membership*).
//! - **A leaked master password** gives the attacker the root, until the user
//!   rotates it: [`DeviceList::rotate_root`] (the user changes the master
//!   password, which gives a new root, and signs the hand-over with the old
//!   root). From then on only the new root can authorize a device: whatever the
//!   attacker signs with the old root, backdated or not, adds nobody. They can
//!   still *revoke* with it, which locks devices out and never in.
//! - **A fork means compromise.** A root signs at most one `RotateRoot`. If a
//!   root signed two different ones, two people hold that root (the password
//!   leaked, or two devices rotated at the same time): the list is
//!   [`ListStatus::Compromised`], nobody is authorized, and the user starts
//!   again with a new genesis. This fails closed, on purpose, and it is the same
//!   answer on every device. The holder of any root of the chain can force it;
//!   they can also fill the log (see the bounds), which has the same outcome.
//!   Both cost the user a new genesis, not an account.
//! - **Recovery starts a new list.** A forgotten password has no old root to
//!   sign a rotation, and the recovered account gets a new salt, hence a new
//!   root. After [`recover`](crate::account::recover) the device list is **not
//!   carried over**: start a new one with [`DeviceList::genesis`] and pair the
//!   devices again. (Changing the password with [`change_password`], and
//!   rotating the account key with [`rotate_account_key`], keep the list: the
//!   first with a [`DeviceList::rotate_root`], the second needs nothing.)
//! - **An old list never comes back.** Every list has its own random
//!   **`list_id`**, signed into every operation, so the operations of an
//!   earlier list are refused by a new one, even under the same root: a new
//!   genesis starts empty.
//!
//! [`change_password`]: crate::account::change_password
//! [`rotate_account_key`]: crate::account::rotate_account_key
//!
//! # What is signed
//!
//! ```text
//! message   = "sanctum/v2/devop" || json
//! json      = serde_json of the array [account_id, list_id, op, hlc, signer]
//! signature = DeviceIdentity::sign(message)   (Ed25519 and ML-DSA-65, both required)
//! ```
//!
//! `account_id` binds the operation to one account (it cannot be replayed on
//! another one), and `list_id` to one list of that account (it cannot be
//! replayed in a list that was started again, see [`DeviceList::list_id`]);
//! `signer` is the root's full public record, so the operation says which root
//! made it; `hlc` is part of the message (it cannot be re-dated). The JSON is
//! the compact serde form: fields in declaration order, byte strings as
//! URL-safe base64 without padding, the account id as a hyphenated UUID.
//! Receivers rebuild the message from the parsed operation, so anything that
//! parses and serializes back to the same JSON (as this module's types do)
//! verifies.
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
//! (`members` and `revoked`). **Authorizing** is scoped to the epoch of the
//! current root: only the snapshot that introduced it and the `Add`s that it
//! signed count, and `Add`s of retired roots are kept in the log (they are
//! valid, and a second `RotateRoot` of a retired root is the proof of a fork)
//! but ignored. **Revoking** is not: it is permanent across epochs.
//!
//! ```text
//! members = (snapshot.members ∪ Adds of the current root) − revoked
//! revoked = every Revoke of every root of the chain
//!         ∪ the `revoked` of every snapshot of the chain
//! ```
//!
//! - **Revocation is permanent.** A revoked id never comes back: a later `Add`
//!   of it, with any `hlc`, in any order, is ignored (a new identity is
//!   needed), and the id travels in every following snapshot. A device can be
//!   revoked before it is added. A `Revoke` counts whichever root of the chain
//!   signed it, retired or not, and a snapshot that does not list it (made by a
//!   device that had not received it yet) does not undo it. So the attacker
//!   who holds a retired root can only revoke, which is fail-safe, and a relay
//!   that withholds a `Revoke` cannot make a rotation elsewhere forget it.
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
//!   rotation yet is lost, like any other old-root `Add`: do it again with the
//!   new root.
//!
//! Everything is a function of the set of stored operations, so every device
//! that stores the same operations computes the same list, status and root.
//!
//! # Order and arrival
//!
//! [`DeviceList::insert`] judges an operation in this order, cheapest first, so
//! that somebody who is not a root cannot make a device work: the account and
//! the list; whether the signer is a root of the chain (one fingerprint
//! lookup: [`CoreError::Unauthorized`], and nothing else is looked at); an
//! exact copy of a stored operation (a byte comparison: it is accepted again
//! without any crypto, so a relay that replays costs no signature check); the
//! signature; the format; then what depends on the stored operations (a
//! duplicate signed again, a cycle, the room left). An operation whose signer
//! is not (yet) in the chain is not stored: an operation of a new root can
//! arrive before the `RotateRoot` that introduces it, and the sync layer
//! delivers it again once the `RotateRoot` is stored.
//! [`DeviceList::from_ops`] does that itself,
//! and with the same economy: it applies a batch until nothing more can be
//! applied, and looks at an operation only once its signer has entered the
//! chain, so the order of the batch does not matter. A stranger's operation
//! (one whose signer never enters the chain, whatever it claims to rotate to)
//! costs one fingerprint of its signer: it is never serialized, sorted or
//! checked. An operation whose signer enters the chain is serialized once (its
//! place in the log), sorted with the others of the chain, and checked at most
//! once.
//!
//! # Bounds
//!
//! Every limit fails closed: an error, or the list becomes
//! [`Compromised`](ListStatus::Compromised); never a silent eviction.
//!
//! - At most [`MAX_DEVICE_OPS`] stored operations. The operation that would
//!   exceed it is stored, and **the list becomes
//!   [compromised](ListStatus::Compromised)**: nobody is authorized and nothing
//!   can be changed. That is the safe answer to somebody who fills the log (the
//!   holder of a retired root can, with valid operations): a list that refused
//!   a `Revoke` for lack of room would keep a stolen device in. A list that
//!   holds more than the limit stores nothing new ([`CoreError::Malformed`],
//!   `"device list full"`), so it never holds more than `MAX_DEVICE_OPS + 1`
//!   operations; that is enough to be compromised again when it is rebuilt.
//!   The status is a function of the set: [`DeviceList::from_ops`] gives the
//!   same one whatever the order of the batch (which operations it keeps of a
//!   batch over the limit is arbitrary, and irrelevant for a list that nobody
//!   can use). Of the helpers, [`add`](DeviceList::add) refuses to be the
//!   operation that takes the list over, and [`revoke`](DeviceList::revoke) and
//!   [`rotate_root`](DeviceList::rotate_root) do not, since refusing them is
//!   what the attacker wants. (Stay far below: a list with a handful of devices
//!   has tens of operations.)
//! - At most [`MAX_SNAPSHOT_ENTRIES`] members and as many revoked ids in a
//!   `RotateRoot`; [`DeviceList::rotate_root`] fails with
//!   [`CoreError::Malformed`] beyond that. The revoked ids accumulate over the
//!   life of the list (revocations are permanent): past that many, the user
//!   starts a new genesis. (The attacker who holds a retired root can reach
//!   this by revoking made-up ids: a nuisance, never a way in.)
//! - Names are 1 to [`MAX_NAME_CHARS`] characters (not bytes), without control,
//!   bidirectional or most invisible characters (the list is in
//!   [`crate::pairing`], *Device names*). The rule is the same for the author of
//!   an operation and for its readers, so a list its author accepts is accepted
//!   everywhere.
//! - The sync layer bounds what reaches this module: the bytes of one
//!   operation, and the number of operations of a batch. Checking an operation
//!   of a root costs about 10 ms, plus about 6 ms per member of a snapshot.
//! - Replaying the list is `O(n log n + k·s)` for `n` stored operations and
//!   `k` rotations with snapshots of at most `s` entries (`O(n·k)` in the worst
//!   case), and [`insert`](DeviceList::insert) replays after every operation.
//!
//! # No panics, no clock
//!
//! Nothing here panics on external input, reads a clock or touches the
//! network: `hlc` values are passed in. (The only randomness is the `list_id`
//! that [`DeviceList::genesis`] draws.)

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

/// How many operations a [`DeviceList`] stores before it is
/// [compromised](ListStatus::Compromised): the operation after this many is
/// the one that does it.
pub const MAX_DEVICE_OPS: usize = 4096;

/// How many members, and how many revoked ids, a `RotateRoot` snapshot holds
/// at most.
pub const MAX_SNAPSHOT_ENTRIES: usize = 1024;

#[cfg(test)]
thread_local! {
    /// How many operations were checked (signature and format) on this thread:
    /// the tests of the order of the checks count them.
    static CHECKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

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
    /// The list of that account this operation belongs to (see
    /// [`DeviceList::list_id`]).
    #[serde(with = "crate::encoding::base64_array")]
    pub list_id: [u8; 16],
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
    /// The root chain is linear and the list is within its limits: it says who
    /// is authorized.
    Ok,
    /// Nobody is authorized and nothing can be changed; the user starts a new
    /// list (see the module documentation). Either a root of the chain signed
    /// two different `RotateRoot` operations (the master password was leaked or
    /// misused), or the list holds more than [`MAX_DEVICE_OPS`] operations.
    Compromised,
}

/// The list identity as it is signed: base64url text, like a [`DeviceId`].
#[derive(Serialize)]
struct ListIdText(#[serde(with = "crate::encoding::base64_array")] [u8; 16]);

/// The bytes the signature of an operation covers.
fn signed_message(
    account_id: Uuid,
    list_id: [u8; 16],
    op: &DeviceOp,
    hlc: &Hlc,
    signer: &DevicePublic,
) -> Vec<u8> {
    let mut message = MESSAGE_PREFIX.to_vec();
    // Serializing these types into memory cannot fail: no maps with non-string
    // keys, no floats, and every `Serialize` impl involved is infallible.
    serde_json::to_writer(
        &mut message,
        &(account_id, ListIdText(list_id), op, hlc, signer),
    )
    .expect("serializing a device operation cannot fail");
    message
}

fn message_of(op: &SignedDeviceOp) -> Vec<u8> {
    signed_message(op.account_id, op.list_id, &op.op, &op.hlc, &op.signer)
}

/// Signs `op` as `root`: the result's `signer` is the public record of `root`.
///
/// Nothing is checked here (not the name, not the device record, not whether
/// `root` is the root of any list): that is [`DeviceList::insert`]'s job, on
/// every device that receives the operation. `root` comes from
/// [`account::devlist_root`](crate::account::devlist_root), with the master
/// password just typed; `list_id` is the [`DeviceList::list_id`] of the list the
/// operation is for; `hlc` should come from this device's clock. The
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
pub fn sign_op(
    root: &DeviceIdentity,
    account_id: Uuid,
    list_id: [u8; 16],
    op: DeviceOp,
    hlc: Hlc,
) -> SignedDeviceOp {
    let signer = root.public();
    let sig = root.sign(&signed_message(account_id, list_id, &op, &hlc, &signer));
    SignedDeviceOp {
        account_id,
        list_id,
        op,
        hlc,
        signer,
        sig,
    }
}

/// The place of an operation in the log: `hlc`, then the bytes of the signed
/// message (the order of the fields is the order of the log).
///
/// Equal keys mean the same account, list, operation, `hlc` and signer: the
/// same operation (two valid signatures of it would be interchangeable).
/// Building one serializes the operation, so it is built once per operation,
/// and only for an operation whose signer is a root of the chain.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct LogKey {
    hlc: Hlc,
    message: Vec<u8>,
}

impl LogKey {
    fn of(op: &SignedDeviceOp) -> LogKey {
        LogKey {
            hlc: op.hlc,
            message: message_of(op),
        }
    }

    /// Where `stored` is in the log compared to the operation of this key.
    /// The `hlc` carries a device id, so ties are rare: the bytes of `stored`
    /// are only built then.
    fn place_of(&self, stored: &SignedDeviceOp) -> Ordering {
        stored
            .hlc
            .cmp(&self.hlc)
            .then_with(|| message_of(stored).cmp(&self.message))
    }
}

/// The order of the log, from scratch (the tests compare with it).
#[cfg(test)]
fn log_order(a: &SignedDeviceOp, b: &SignedDeviceOp) -> Ordering {
    LogKey::of(a).cmp(&LogKey::of(b))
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
    check_name(name)
}

/// Whether a device name may not contain `c` (see
/// *Device names* in [`crate::pairing`]): a control character, a bidirectional-text control (U+061C,
/// U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069), an invisible or
/// zero-width character (U+00AD, U+180E, U+200B, U+2060 to U+2064, U+FEFF,
/// U+FFF9 to U+FFFB), or a line or paragraph separator (U+2028, U+2029).
///
/// U+200C and U+200D (non-joiner and joiner) and the tag characters (U+E0020
/// to U+E007F) are not on the list: emoji sequences and several scripts need
/// them.
fn is_refused_in_name(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            // Bidirectional-text controls.
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                // Invisible and zero-width characters.
                | '\u{00AD}'
                | '\u{180E}'
                | '\u{200B}'
                | '\u{2060}'..='\u{2064}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
                // Line and paragraph separators.
                | '\u{2028}'
                | '\u{2029}'
        )
}

/// A device name: 1 to [`MAX_NAME_CHARS`] characters, none of them refused by
/// [`is_refused_in_name`]. The one rule for every way a name gets into a list:
/// pairing, genesis, `add`, and the operations and snapshots that are received.
pub(crate) fn check_name(name: &str) -> Result<(), CoreError> {
    let mut chars = 0usize;
    for c in name.chars() {
        chars += 1;
        if chars > MAX_NAME_CHARS {
            return Err(CoreError::Malformed("device name is too long".into()));
        }
        if is_refused_in_name(c) {
            return Err(CoreError::Malformed(
                "device name has a control, invisible or direction-changing character".into(),
            ));
        }
    }
    if chars == 0 {
        return Err(CoreError::Malformed("device name is empty".into()));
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

/// Checks the signature of an operation, then its format. The signer has to be
/// a root of the chain already (the caller looked it up: `signer` is its
/// fingerprint): this is the expensive part, and nobody else gets to it.
/// `message` is the signed message of `op` (its [`LogKey`]'s).
fn check(op: &SignedDeviceOp, message: &[u8], signer: [u8; 32]) -> Result<OpKeys, CoreError> {
    #[cfg(test)]
    CHECKS.with(|checks| checks.set(checks.get() + 1));
    // `verify` checks the signer's record as far as it needs to: a signer in
    // the chain is the pinned root or the (validated) `new_root` of a stored
    // `RotateRoot`.
    op.signer.verify(message, &op.sig)?;
    check_format(op)?;
    Ok(OpKeys {
        signer,
        new_root: match &op.op {
            DeviceOp::RotateRoot { new_root, .. } => Some(new_root.fingerprint()),
            DeviceOp::Add { .. } | DeviceOp::Revoke { .. } => None,
        },
    })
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
    /// Every revoked id, of every epoch (the `Revoke`s of every root of the
    /// chain and the snapshots).
    revoked: BTreeSet<DeviceId>,
}

// ---------------------------------------------------------------------------
// The list
// ---------------------------------------------------------------------------

/// The signed list of devices of one account (see the module documentation).
#[derive(Clone, Debug)]
pub struct DeviceList {
    account_id: Uuid,
    /// Which list of the account this is: signed into every operation.
    list_id: [u8; 16],
    /// The root the list starts from.
    pinned: DevicePublic,
    /// The stored operations, in the order of their [`LogKey`]. Every one verified and signed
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
    /// How many operations fit before the list is compromised:
    /// [`MAX_DEVICE_OPS`], except in the tests of the limit, which would
    /// otherwise have to sign thousands of operations.
    max_ops: usize,
    view: View,
}

impl DeviceList {
    /// An empty list for `account_id`, starting from the pinned root `root`.
    ///
    /// `list_id` tells this list from every other list of the account (an
    /// earlier one, started again after a compromise or a recovery): every
    /// operation is signed for one, and the others are refused.
    /// [`DeviceList::genesis`] draws one at random; a device that joins gets it
    /// with the pinned root.
    ///
    /// `root` is the public key of the account's root: the account's creator
    /// knows it ([`DeviceList::genesis`] pins the one it is given), and a
    /// device that joins gets it inside the authenticated Welcome of its
    /// pairing. Never take it from the relay alone: whoever chooses it chooses
    /// who runs the list. A `root` that is not a valid key record makes a list
    /// that refuses everything.
    pub fn new(account_id: Uuid, list_id: [u8; 16], root: DevicePublic) -> DeviceList {
        let tip = root.fingerprint();
        DeviceList {
            account_id,
            list_id,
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

    /// Starts the list of a new account: draws a random [`list_id`](Self::list_id),
    /// pins `root`, and adds `first_device` under `name`. Returns the list and
    /// the root-signed `Add`, which every other device needs to rebuild the
    /// list.
    ///
    /// `root` comes from [`account::devlist_root`](crate::account::devlist_root).
    /// `hlc` should come from the first device's clock. A new genesis never
    /// inherits the operations of an earlier list, even one pinned to the same
    /// root: the `list_id` is new.
    ///
    /// # Errors
    ///
    /// [`CoreError::Malformed`] if `first_device` is not a valid key record or
    /// `name` is refused (empty, longer than [`MAX_NAME_CHARS`] characters, or
    /// with a control, bidirectional or invisible character).
    ///
    /// # Panics
    ///
    /// If the operating system's random number generator is unavailable.
    pub fn genesis(
        root: &DeviceIdentity,
        account_id: Uuid,
        first_device: DevicePublic,
        name: &str,
        hlc: Hlc,
    ) -> Result<(DeviceList, SignedDeviceOp), CoreError> {
        let mut list_id = [0u8; 16];
        getrandom::fill(&mut list_id).expect("OS random number generator unavailable");
        let mut list = DeviceList::new(account_id, list_id, root.public());
        let op = list.add(root, first_device, name, hlc)?;
        Ok((list, op))
    }

    /// Rebuilds the list `list_id` of the account `account_id` that starts from
    /// the pinned root `root`, from the operations received, in any order.
    ///
    /// Operations that do not pass [`insert`](Self::insert) (another account or
    /// list, malformed, bad signature, a signer that is not a root of the
    /// chain) are **dropped silently**, so that one bad record cannot stop a
    /// device from loading the list; nothing here panics on any input. An
    /// operation of a root that a `RotateRoot` of the same batch introduces is
    /// applied: the batch is applied until nothing more can be, so its order
    /// does not matter. An operation is only serialized, sorted and checked
    /// once its signer is in the chain: a stranger's operation costs one
    /// fingerprint of its signer, however large it is and however many share
    /// its `hlc`. With more than
    /// [`MAX_DEVICE_OPS`] applicable operations the list is
    /// [compromised](ListStatus::Compromised), as it is by
    /// [`insert`](Self::insert) (the rest of the batch is not looked at).
    pub fn from_ops(
        account_id: Uuid,
        list_id: [u8; 16],
        root: DevicePublic,
        ops: Vec<SignedDeviceOp>,
    ) -> DeviceList {
        DeviceList::new(account_id, list_id, root).filled_with(ops)
    }

    /// [`from_ops`](Self::from_ops) on an empty list.
    ///
    /// The same as applying the operations in the order of the log, pass after
    /// pass, an operation being looked at in a pass if its signer is in the
    /// chain by then, until a pass looks at nothing. But an operation is only
    /// serialized (for its [`LogKey`]) once its signer has entered the chain:
    /// the operations of a signer that never does cost one fingerprint each.
    fn filled_with(mut self, ops: Vec<SignedDeviceOp>) -> DeviceList {
        let list = &mut self;

        // What can be told without checking anything: the account, the list,
        // and the fingerprint of the signer. The arrival only tells twins
        // apart (the same operation signed twice), and only while they are
        // looked at. It never changes what the list says, but it can pick
        // which of two valid signatures is the one that is stored: the
        // content of the twins is identical, their signature bytes may not be.
        let mut by_signer: BTreeMap<[u8; 32], Vec<(usize, SignedDeviceOp)>> = BTreeMap::new();
        for (arrival, op) in ops.into_iter().enumerate() {
            if list.belongs(&op).is_ok() {
                by_signer
                    .entry(op.signer.fingerprint())
                    .or_default()
                    .push((arrival, op));
            }
        }
        // The operations of a signer that has just entered the chain, with
        // their keys.
        type Entry = ((LogKey, usize), (SignedDeviceOp, [u8; 32]));
        let mut entered = |signer: [u8; 32]| -> Vec<Entry> {
            by_signer
                .remove(&signer)
                .into_iter()
                .flatten()
                .map(|(arrival, op)| ((LogKey::of(&op), arrival), (op, signer)))
                .collect()
        };

        // Pass after pass, in the order of the log: an operation of a new root
        // waits for the `RotateRoot` that introduces it, and is only looked at
        // in the pass that applies it if it comes after it in the log; in the
        // next pass otherwise.
        let mut next: Vec<Entry> = entered(list.pinned.fingerprint());
        let mut accepted: Vec<(LogKey, SignedDeviceOp, OpKeys)> = Vec::new();
        'passes: while !next.is_empty() {
            let mut pass: BTreeMap<(LogKey, usize), (SignedDeviceOp, [u8; 32])> =
                next.drain(..).collect();
            while let Some(((key, _), (op, signer))) = pass.pop_first() {
                // The same operation again (twins are next to each other).
                if accepted.last().is_some_and(|(last, ..)| *last == key) {
                    continue;
                }
                // Dropped for good: a bad one, or a cycle (see
                // `closes_a_cycle`).
                let Ok(keys) = check(&op, &key.message, signer) else {
                    continue;
                };
                if list.closes_a_cycle(&keys) {
                    continue;
                }
                list.admit(&keys);
                if let Some(new_root) = keys.new_root {
                    for (place, entry) in entered(new_root) {
                        if place.0 > key {
                            pass.insert(place, entry);
                        } else {
                            next.push((place, entry));
                        }
                    }
                }
                accepted.push((key, op, keys));
                // One more than fits is what compromises the list: it is not
                // worth looking at the rest.
                if accepted.len() > list.max_ops {
                    break 'passes;
                }
            }
        }

        // Twins are never both accepted, so the keys are all different.
        accepted.sort_by(|(a, ..), (b, ..)| a.cmp(b));
        (list.ops, list.keys) = accepted.into_iter().map(|(_, op, keys)| (op, keys)).unzip();
        list.refresh();
        self
    }

    /// Adds an operation to the list.
    ///
    /// Checks, in this order (cheapest first): the operation is for this
    /// account and this list; its signer is a root of the chain; whether it is
    /// an exact copy of a stored operation (that does nothing, and costs no
    /// crypto); its signature; its format (device records valid, names and
    /// snapshot within the limits); then, against what is stored, whether it
    /// is a duplicate with another signature (that does nothing either),
    /// whether it closes a cycle, and whether there is room.
    /// The order of the insertions does not matter.
    ///
    /// An operation of a root that the stored `RotateRoot`s do not (yet)
    /// introduce is **not stored, and not looked at any further**: insert it
    /// again after the `RotateRoot` (see [`from_ops`](Self::from_ops) for a
    /// batch). An operation of a *retired* root is stored (it is valid, and the
    /// evidence of a fork); it authorizes nobody, but a `Revoke` of it counts.
    ///
    /// The operation that takes the list over [`MAX_DEVICE_OPS`] is stored, and
    /// the list is then [compromised](ListStatus::Compromised); a list that is
    /// over the limit refuses what is new.
    ///
    /// # Errors
    ///
    /// - [`CoreError::Malformed`] if the operation is for another account or
    ///   list, a name is refused (see *Bounds*), a device
    ///   record or `new_root` is invalid, `new_root` is the signer or a root
    ///   that already led to it (a cycle), a snapshot is over
    ///   [`MAX_SNAPSHOT_ENTRIES`], or the list is already over its limit.
    /// - [`CoreError::InvalidSignature`] if the signature does not verify under
    ///   `signer` (the signer is a root of the chain).
    /// - [`CoreError::Unauthorized`] if `signer` is not a root of the chain: a
    ///   device, a stranger, or a root that is not introduced yet. The
    ///   signature is not looked at.
    pub fn insert(&mut self, op: SignedDeviceOp) -> Result<(), CoreError> {
        self.belongs(&op)?;
        let signer = op.signer.fingerprint();
        if !self.chain.contains(&signer) {
            return Err(CoreError::Unauthorized);
        }
        // An exact copy of a stored operation (a relay that replays): nothing
        // to do, and nothing to check. The stored operations of this `hlc` are
        // next to each other, and there are rarely more than one.
        let same_hlc = self.ops.partition_point(|stored| stored.hlc < op.hlc);
        if self.ops[same_hlc..]
            .iter()
            .take_while(|stored| stored.hlc == op.hlc)
            .any(|stored| *stored == op)
        {
            return Ok(());
        }
        let key = LogKey::of(&op);
        let keys = check(&op, &key.message, signer)?;
        let position = match self.ops.binary_search_by(|stored| key.place_of(stored)) {
            Ok(_) => return Ok(()),
            Err(position) => position,
        };
        if self.closes_a_cycle(&keys) {
            return Err(CoreError::Malformed(
                "root rotation brings back a root of the chain".into(),
            ));
        }
        // Room for one more than the limit: that one compromises the list.
        if self.ops.len() > self.max_ops {
            return Err(CoreError::Malformed("device list full".into()));
        }
        self.admit(&keys);
        self.ops.insert(position, op);
        self.keys.insert(position, keys);
        self.refresh();
        Ok(())
    }

    /// Whether `op` is for this account and this list.
    fn belongs(&self, op: &SignedDeviceOp) -> Result<(), CoreError> {
        if op.account_id != self.account_id {
            return Err(CoreError::Malformed(
                "operation belongs to another account".into(),
            ));
        }
        if op.list_id != self.list_id {
            return Err(CoreError::Malformed(
                "operation belongs to another device list".into(),
            ));
        }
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

        // More than fits: fail closed.
        if self.ops.len() > self.max_ops {
            return compromised;
        }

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

        // Follow them from the pinned root to the tip: the path is the chain.
        // Two rotations by one root is a compromise. So is a root that comes
        // back, which `insert` and `from_ops` never store: this only keeps a
        // log that was assembled some other way from looping for ever.
        let mut path = BTreeSet::from([pinned]);
        let (mut tip, mut tip_op) = (pinned, None);
        while let Some(edges) = rotations.get(&tip) {
            let &[(index, next)] = edges.as_slice() else {
                return compromised;
            };
            if !path.insert(next) {
                return compromised;
            }
            (tip, tip_op) = (next, Some(index));
        }

        // Revocations are permanent across epochs: every `Revoke` of every
        // root of the chain, and every snapshot's list of them.
        let mut revoked: BTreeSet<DeviceId> = BTreeSet::new();
        for (op, keys) in self.ops.iter().zip(&self.keys) {
            if !path.contains(&keys.signer) {
                continue;
            }
            match &op.op {
                DeviceOp::Revoke { device } => {
                    revoked.insert(*device);
                }
                DeviceOp::RotateRoot {
                    revoked: listed, ..
                } => revoked.extend(listed.iter().copied()),
                DeviceOp::Add { .. } => {}
            }
        }

        // Authorizing is scoped to the epoch of the tip: its snapshot, then its
        // own `Add`s in the order of the log (the first `Add` of an id wins).
        let mut members: BTreeMap<DeviceId, (DevicePublic, String)> = BTreeMap::new();
        if let Some(DeviceOp::RotateRoot {
            members: snapshot, ..
        }) = tip_op.map(|index| &self.ops[index].op)
        {
            for (device, name) in snapshot {
                members
                    .entry(device.id())
                    .or_insert_with(|| (device.clone(), name.clone()));
            }
        }
        for (op, keys) in self.ops.iter().zip(&self.keys) {
            if keys.signer != tip {
                continue;
            }
            if let DeviceOp::Add { device, name } = &op.op {
                members
                    .entry(device.id())
                    .or_insert_with(|| (device.clone(), name.clone()));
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
    /// With `keep_room`, an operation that would take the list over its limit
    /// (and so compromise it) is refused instead.
    fn issue(
        &mut self,
        root: &DeviceIdentity,
        op: DeviceOp,
        hlc: Hlc,
        keep_room: bool,
    ) -> Result<SignedDeviceOp, CoreError> {
        if !self.is_current_root(root) {
            return Err(CoreError::Unauthorized);
        }
        if keep_room && self.ops.len() >= self.max_ops {
            return Err(CoreError::Malformed("device list full".into()));
        }
        let signed = sign_op(root, self.account_id, self.list_id, op, hlc);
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
    /// - [`CoreError::Malformed`] for an invalid `device`, a refused name (see
    ///   [`genesis`](Self::genesis)), or a list that holds [`MAX_DEVICE_OPS`]
    ///   operations already (adding is refused rather than compromising the
    ///   list: start a new one), and whatever else [`insert`](Self::insert)
    ///   reports.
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
        self.issue(root, op, hlc, true)
    }

    /// Revokes the device `device`, for good, signed by `root`, and returns the
    /// signed operation to share with the other devices.
    ///
    /// A revoked device keeps the keys it has, so after revoking a stolen
    /// device the user also changes the master password and the account key, in
    /// one step
    /// ([`account::change_password_and_rotate_key`](crate::account::change_password_and_rotate_key)),
    /// and calls [`rotate_root`](Self::rotate_root) with the old and the new
    /// root.
    ///
    /// # Errors
    ///
    /// - [`CoreError::Unauthorized`] if `root` is not the current root.
    /// - [`CoreError::Malformed`] if the list is over its limit. (A revocation
    ///   is never refused for lack of room before that: at the limit it is
    ///   stored and the list becomes [compromised](ListStatus::Compromised),
    ///   which authorizes nobody, the revoked device included.)
    pub fn revoke(
        &mut self,
        root: &DeviceIdentity,
        device: DeviceId,
        hlc: Hlc,
    ) -> Result<SignedDeviceOp, CoreError> {
        self.issue(root, DeviceOp::Revoke { device }, hlc, false)
    }

    /// Hands the authority from `old` to `new`: signs a `RotateRoot`, with a
    /// snapshot of the current membership, with `old`, and returns it to share
    /// with the other devices.
    ///
    /// `old` must be the **current** root. From then on only `new` authorizes
    /// devices: every later `Add` of `old` is ignored, and a second rotation
    /// signed by `old` marks the list [compromised](ListStatus::Compromised).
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
    ///   snapshot would exceed [`MAX_SNAPSHOT_ENTRIES`] (the revoked ids add up
    ///   over the life of the list: start a new one), or the list is over its
    ///   limit. (Like [`revoke`](Self::revoke), it is never refused for lack
    ///   of room before that.)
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
        self.issue(old, op, hlc, false)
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
    /// rebuilds this list (a list that is over [`MAX_DEVICE_OPS`] holds one more
    /// than that, which is enough to be compromised again).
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
    /// pairs a new one hands it over together with the [`list_id`](Self::list_id)
    /// and the operations.
    pub fn pinned_root(&self) -> &DevicePublic {
        &self.pinned
    }

    /// The account the list belongs to.
    pub fn account_id(&self) -> Uuid {
        self.account_id
    }

    /// The identity of this list among the lists of the account: random, drawn
    /// by [`DeviceList::genesis`], signed into every operation. It travels with
    /// the pinned root (to a device that joins, inside the Welcome of its
    /// pairing), so that a list that is started again, even under the same
    /// root, does not take the operations of the old one.
    pub fn list_id(&self) -> [u8; 16] {
        self.list_id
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

    /// A list identity whose base64url text uses both URL-safe characters
    /// (`-` and `_`), so that the alphabet is pinned too.
    const FAKE_LIST: [u8; 16] = [
        0xFB, 0xFF, 0x10, 0x00, 0x7E, 0x3F, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
    ];
    const FAKE_LIST_TEXT: &str = "-_8QAH4_AQIDBAUGBwgJCg";

    fn fake_op(op: DeviceOp) -> SignedDeviceOp {
        SignedDeviceOp {
            account_id: Uuid::from_u128(1),
            list_id: FAKE_LIST,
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
                "sanctum/v2/devop[\"00000000-0000-0000-0000-000000000001\",\"{FAKE_LIST_TEXT}\",\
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
                "sanctum/v2/devop[\"00000000-0000-0000-0000-000000000001\",\"{FAKE_LIST_TEXT}\",\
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
                "sanctum/v2/devop[\"00000000-0000-0000-0000-000000000001\",\"{FAKE_LIST_TEXT}\",\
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
                "sanctum/v2/devop[\"00000000-0000-0000-0000-000000000001\",\"{FAKE_LIST_TEXT}\",\
                 {{\"RotateRoot\":{{\"new_root\":{PUBLIC_4},\"members\":[],\"revoked\":[]}}}},\
                 {HLC},{PUBLIC_8}]"
            )
            .into_bytes()
        );
    }

    /// The list identity is signed, and it travels with the operation as
    /// base64url text, right after the account.
    #[test]
    fn the_list_id_is_signed_and_serialized_as_text() {
        let op = fake_op(DeviceOp::Revoke {
            device: DeviceId([2; 16]),
        });
        let json = serde_json::to_string(&op).unwrap();
        assert!(
            json.starts_with(&format!(
                "{{\"account_id\":\"00000000-0000-0000-0000-000000000001\",\"list_id\":\"{FAKE_LIST_TEXT}\",\"op\":"
            )),
            "{json}"
        );
        let parsed: SignedDeviceOp = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.list_id, FAKE_LIST);

        // Any other list identity is another message.
        let mut other = op.clone();
        other.list_id[15] ^= 1;
        assert_ne!(message_of(&other), message_of(&op));
        // Not 16 bytes: not an operation.
        let short = json.replace(FAKE_LIST_TEXT, "-_8QAH4_AQIDBAUG");
        assert!(serde_json::from_str::<SignedDeviceOp>(&short).is_err());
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
            let signed = sign_op(&root, Uuid::from_u128(0xACC0), FAKE_LIST, op, hlc);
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
        // Another list is another operation, even with everything else equal.
        let mut other_list = early.clone();
        other_list.list_id = [0; 16];
        assert_ne!(log_order(&other_list, &early), Ordering::Equal);
    }

    // -----------------------------------------------------------------------
    // Fixtures for the limits and the order of the checks (with a small
    // `max_ops`: signing 4096 operations takes minutes)
    // -----------------------------------------------------------------------

    const ACCOUNT: Uuid = Uuid::from_u128(0xACC0);
    const LIST: [u8; 16] = [0x11; 16];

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
        sign_op(root, ACCOUNT, LIST, op, at(wall_ms))
    }

    fn revoke_device(root: &DeviceIdentity, device: DeviceId, wall_ms: u64) -> SignedDeviceOp {
        sign_op(
            root,
            ACCOUNT,
            LIST,
            DeviceOp::Revoke { device },
            at(wall_ms),
        )
    }

    fn rotation(
        signer: &DeviceIdentity,
        new_root: &DeviceIdentity,
        wall_ms: u64,
    ) -> SignedDeviceOp {
        let op = DeviceOp::RotateRoot {
            new_root: new_root.public(),
            members: vec![],
            revoked: vec![],
        };
        sign_op(signer, ACCOUNT, LIST, op, at(wall_ms))
    }

    fn list_with_limit(root: &DeviceIdentity, max_ops: usize) -> DeviceList {
        let mut list = DeviceList::new(ACCOUNT, LIST, root.public());
        list.max_ops = max_ops;
        list
    }

    /// What a sync layer does: offer the operations again and again until
    /// nothing more is stored. Only `Unauthorized` is worth offering again.
    fn offered_until_stable(
        root: &DeviceIdentity,
        max_ops: usize,
        ops: &[SignedDeviceOp],
    ) -> DeviceList {
        let mut list = list_with_limit(root, max_ops);
        let mut waiting = ops.to_vec();
        loop {
            let before = waiting.len();
            waiting.retain(|op| list.insert(op.clone()) == Err(CoreError::Unauthorized));
            if waiting.len() == before {
                return list;
            }
        }
    }

    fn full() -> CoreError {
        CoreError::Malformed("device list full".into())
    }

    fn checks() -> usize {
        CHECKS.with(std::cell::Cell::get)
    }

    #[test]
    fn the_limits_have_their_documented_values() {
        assert_eq!(MAX_DEVICE_OPS, 4096);
        assert_eq!(MAX_SNAPSHOT_ENTRIES, 1024);
        assert_eq!(MAX_NAME_CHARS, 64);
        let list = DeviceList::new(ACCOUNT, LIST, identity(1).public());
        assert_eq!(list.max_ops, MAX_DEVICE_OPS);
        assert_eq!(list.list_id(), LIST);
        assert_eq!(
            DeviceList::from_ops(ACCOUNT, LIST, identity(1).public(), vec![]).max_ops,
            MAX_DEVICE_OPS
        );
    }

    // -----------------------------------------------------------------------
    // Capacity fails closed
    // -----------------------------------------------------------------------

    #[test]
    fn one_operation_over_the_limit_compromises_the_list() {
        let (root, device) = (identity(1), identity(2).public());
        let mut list = list_with_limit(&root, 3);
        let stored: Vec<SignedDeviceOp> = (1..=3).map(|i| add_device(&root, &device, i)).collect();
        for op in &stored {
            list.insert(op.clone()).unwrap();
        }
        // At the limit, the list is fine.
        assert_eq!(list.status(), ListStatus::Ok);
        assert!(list.is_authorized(&device.id()));

        // The next valid operation of the root is stored, and compromises it.
        let one_more = add_device(&root, &device, 4);
        assert_eq!(list.insert(one_more.clone()), Ok(()));
        assert!(list.ops().contains(&one_more));
        assert_eq!(list.ops().len(), 4);
        assert_eq!(list.status(), ListStatus::Compromised);
        assert!(list.active().is_empty());
        assert!(!list.is_authorized(&device.id()));
        assert_eq!(list.current_root(), None);

        // From then on nothing new is stored, and nothing is evicted.
        let before: Vec<SignedDeviceOp> = list.ops().to_vec();
        let newer = add_device(&root, &device, 5);
        assert_eq!(list.insert(newer.clone()), Err(full()));
        assert!(!list.ops().contains(&newer));
        // What is stored can be offered again: that is not an addition.
        for op in &before {
            list.insert(op.clone()).unwrap();
        }
        assert_eq!(list.ops(), before.as_slice());
        // The helpers have no current root any more.
        assert_eq!(
            list.add(&root, device.clone(), "d", at(6)),
            Err(CoreError::Unauthorized)
        );
        assert_eq!(
            list.revoke(&root, device.id(), at(6)),
            Err(CoreError::Unauthorized)
        );
        assert_eq!(
            list.rotate_root(&root, &identity(3), at(6)),
            Err(CoreError::Unauthorized)
        );
        // Somebody who is not a root is unauthorized, whether the list is over
        // its limit or not: they cannot use up the room.
        assert_eq!(
            list.insert(add_device(&identity(9), &device, 7)),
            Err(CoreError::Unauthorized)
        );

        // Whoever rebuilds the list from what it stores gets it compromised
        // again: the status is a function of the operations.
        let rebuilt = list_with_limit(&root, 3).filled_with(list.ops().to_vec());
        assert_eq!(rebuilt.status(), ListStatus::Compromised);
        assert_eq!(rebuilt.ops(), list.ops());
    }

    #[test]
    fn the_helpers_at_the_limit_never_freeze_a_revocation() {
        let (root, device) = (identity(1), identity(2).public());
        let at_the_limit = || {
            let mut list = list_with_limit(&root, 3);
            for i in 1..=3 {
                list.insert(add_device(&root, &device, i)).unwrap();
            }
            list
        };

        // Adding is refused, and the list stays usable.
        let mut list = at_the_limit();
        let before: Vec<SignedDeviceOp> = list.ops().to_vec();
        assert_eq!(list.add(&root, device.clone(), "d", at(9)), Err(full()));
        assert_eq!(list.ops(), before.as_slice());
        assert_eq!(list.status(), ListStatus::Ok);
        assert!(list.is_authorized(&device.id()));

        // Revoking is not refused: it is stored, and the list (which
        // authorizes nobody then) fails closed.
        let revocation = list.revoke(&root, device.id(), at(10)).unwrap();
        assert!(list.ops().contains(&revocation));
        assert_eq!(list.status(), ListStatus::Compromised);
        assert!(!list.is_authorized(&device.id()));

        // So is rotating the root.
        let mut list = at_the_limit();
        let handover = list.rotate_root(&root, &identity(3), at(10)).unwrap();
        assert!(list.ops().contains(&handover));
        assert_eq!(list.status(), ListStatus::Compromised);
        assert_eq!(list.current_root(), None);
    }

    /// A holder of a retired root signs valid operations for as long as it
    /// likes. They must not freeze the membership of a stolen device in:
    /// filling the log compromises the list, and the stolen device is out.
    #[test]
    fn a_retired_root_that_fills_the_log_cannot_keep_a_stolen_device_in() {
        let (old, current) = (identity(1), identity(2));
        let (device, stolen) = (identity(3).public(), identity(4).public());
        let flood = |list: &mut DeviceList, from: u64, to: u64| {
            (from..to)
                .filter(|&i| {
                    list.insert(revoke_device(&old, DeviceId([i as u8; 16]), i))
                        .is_ok()
                })
                .count()
        };
        let start = || {
            let mut list = list_with_limit(&old, 8);
            list.add(&old, device.clone(), "g", at(1)).unwrap();
            list.add(&old, stolen.clone(), "s", at(2)).unwrap();
            list.rotate_root(&old, &current, at(3)).unwrap();
            list
        };

        // The attacker fills the log and goes on: the list becomes
        // compromised, and nobody (the stolen device included) is authorized.
        let mut list = start();
        assert_eq!(flood(&mut list, 10, 20), 6); // 5 fit, and the one over
        assert_eq!(list.ops().len(), 9);
        assert_eq!(list.status(), ListStatus::Compromised);
        assert!(!list.is_authorized(&stolen.id()));
        assert!(!list.is_authorized(&device.id()));
        assert_eq!(
            list.revoke(&current, stolen.id(), at(200)),
            Err(CoreError::Unauthorized)
        );

        // The attacker stops exactly at the limit: the current root can still
        // revoke, and that is stored, whatever the room.
        let mut list = start();
        assert_eq!(flood(&mut list, 10, 15), 5);
        assert_eq!(list.ops().len(), 8);
        assert_eq!(list.status(), ListStatus::Ok);
        assert!(list.is_authorized(&stolen.id()));
        list.revoke(&current, stolen.id(), at(200)).unwrap();
        assert!(!list.is_authorized(&stolen.id()));
        assert_eq!(list.status(), ListStatus::Compromised);
    }

    #[test]
    fn a_batch_over_the_limit_is_compromised_whatever_its_order() {
        let (root, device) = (identity(1), identity(2).public());
        let batch: Vec<SignedDeviceOp> = (1..=7).map(|i| add_device(&root, &device, i)).collect();
        let reversed: Vec<SignedDeviceOp> = batch.iter().rev().cloned().collect();
        let mut shifted = batch.clone();
        shifted.rotate_left(3);

        // More than fit: compromised, in every order, and the same log is kept
        // (the first operations of the log, one more than fits).
        // Duplicates do not use room either.
        let doubled = [batch.clone(), batch.clone()].concat();
        for order in [batch.clone(), reversed, shifted, doubled] {
            let list = list_with_limit(&root, 4).filled_with(order);
            assert_eq!(list.status(), ListStatus::Compromised);
            assert_eq!(list.ops(), &batch[..5]);
            assert!(!list.is_authorized(&device.id()));
        }

        // Exactly the limit is fine, duplicated or not.
        let exact = &batch[..4];
        let doubled = [exact, exact].concat();
        let reversed: Vec<SignedDeviceOp> = exact.iter().rev().cloned().collect();
        for order in [exact.to_vec(), reversed, doubled] {
            let list = list_with_limit(&root, 4).filled_with(order);
            assert_eq!(list.status(), ListStatus::Ok);
            assert_eq!(list.ops(), exact);
            assert!(list.is_authorized(&device.id()));
        }
    }

    #[test]
    fn a_batch_cut_inside_a_rotation_is_compromised_all_the_same() {
        // Two `Add`s, the rotation to the next root, and an `Add` of that root:
        // four operations apply, which is more than two.
        let (root0, root1, device) = (identity(1), identity(2), identity(3).public());
        let batch = vec![
            add_device(&root0, &device, 1),
            add_device(&root0, &device, 2),
            rotation(&root0, &root1, 3),
            add_device(&root1, &device, 4),
        ];
        for order in [batch.clone(), batch.iter().rev().cloned().collect()] {
            let list = list_with_limit(&root0, 2).filled_with(order);
            assert_eq!(list.status(), ListStatus::Compromised);
            // What is kept is what the log starts with.
            assert_eq!(list.ops(), &batch[..3]);
        }
        // With room for all of them the list is fine and follows the rotation.
        let list = list_with_limit(&root0, 4).filled_with(batch.clone());
        assert_eq!(list.status(), ListStatus::Ok);
        assert_eq!(list.current_root(), Some(&root1.public()));
    }

    /// Insertion one by one, a batch, in any order: compromised exactly when
    /// more operations apply than fit. A small model, over every subset of a
    /// pool that has a rotation and a stranger in it.
    #[test]
    fn capacity_is_a_function_of_the_set() {
        let (root0, root1, stranger) = (identity(1), identity(2), identity(9));
        let device = identity(3).public();
        let pool = [
            add_device(&root0, &device, 1),
            revoke_device(&root0, identity(4).public().id(), 2),
            rotation(&root0, &root1, 3),
            add_device(&root1, &device, 4),
            add_device(&stranger, &device, 5),
        ];
        let max_ops = 3;
        for mask in 0u32..32 {
            let chosen: Vec<SignedDeviceOp> = pool
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(_, op)| op.clone())
                .collect();
            // The model: the stranger never applies, the new root's `Add` only
            // with the rotation that introduces it.
            let rotated = mask & (1 << 2) != 0;
            let applicable = (0..4)
                .filter(|i| mask & (1 << i) != 0)
                .filter(|&i| i != 3 || rotated)
                .count();
            let over = applicable > max_ops;
            let want = if over {
                ListStatus::Compromised
            } else {
                ListStatus::Ok
            };
            let stored = if over { max_ops + 1 } else { applicable };

            let mut backwards = chosen.clone();
            backwards.reverse();
            for order in [chosen.clone(), backwards] {
                let batch = list_with_limit(&root0, max_ops).filled_with(order.clone());
                let one_by_one = offered_until_stable(&root0, max_ops, &order);
                for list in [&batch, &one_by_one] {
                    assert_eq!(list.status(), want, "mask {mask:#b}");
                    assert_eq!(list.ops().len(), stored, "mask {mask:#b}");
                    if over {
                        assert!(list.active().is_empty());
                    }
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // The order of the checks
    // -----------------------------------------------------------------------

    /// A replaying relay costs no crypto: an exact copy of a stored operation
    /// is found before the signature is looked at.
    #[test]
    fn duplicate_insert_skips_verification() {
        let root = identity(1);
        let op = add_device(&root, &identity(3).public(), 1);
        let mut list = DeviceList::new(ACCOUNT, LIST, root.public());
        let start = checks();
        assert_eq!(list.insert(op.clone()), Ok(()));
        assert_eq!(checks(), start + 1);
        for _ in 0..3 {
            assert_eq!(list.insert(op.clone()), Ok(()));
        }
        assert_eq!(checks(), start + 1);
        assert_eq!(list.ops(), std::slice::from_ref(&op));

        // A copy with another signature is not the stored bytes: it is checked
        // (and refused) as before.
        let mut forged = op.clone();
        forged.sig.ed25519[0] ^= 1;
        assert_eq!(list.insert(forged), Err(CoreError::InvalidSignature));
        assert_eq!(checks(), start + 2);
        assert_eq!(list.ops(), std::slice::from_ref(&op));
    }

    /// Somebody who is not a root must not make a device work: their operation
    /// is judged on one fingerprint lookup, before the signature and before the
    /// (long) format check of a snapshot, and `from_ops` does not look at it.
    #[test]
    fn a_strangers_operation_is_never_checked() {
        let (root, stranger) = (identity(1), identity(9));
        let member = identity(3).public();
        let big = |members: usize, wall_ms: u64| {
            let op = DeviceOp::RotateRoot {
                new_root: identity(4).public(),
                members: vec![(member.clone(), "x".to_owned()); members],
                revoked: vec![],
            };
            sign_op(&stranger, ACCOUNT, LIST, op, at(wall_ms))
        };
        let full_snapshot = big(MAX_SNAPSHOT_ENTRIES, 1);
        let mut forged = full_snapshot.clone();
        forged.sig.ed25519[0] ^= 1;
        let too_big = big(MAX_SNAPSHOT_ENTRIES + 1, 2);

        let mut list = DeviceList::new(ACCOUNT, LIST, root.public());
        let start = checks();
        for op in [&full_snapshot, &forged, &too_big] {
            // Not malformed (the snapshot), not an invalid signature: just not
            // a root.
            assert_eq!(list.insert(op.clone()), Err(CoreError::Unauthorized));
        }
        assert_eq!(checks(), start);
        assert!(list.ops().is_empty());

        // A batch of them is dropped without a look, next to what is good.
        let good = add_device(&root, &member, 3);
        let loaded = DeviceList::from_ops(
            ACCOUNT,
            LIST,
            root.public(),
            vec![full_snapshot, forged, too_big, good.clone()],
        );
        assert_eq!(checks(), start + 1);
        assert_eq!(loaded.ops(), std::slice::from_ref(&good));
    }

    #[test]
    fn the_checks_run_in_order_account_list_chain_signature_format() {
        let (root, stranger) = (identity(1), identity(9));
        let device = identity(3).public();
        let mut list = DeviceList::new(ACCOUNT, LIST, root.public());
        let too_long = "x".repeat(MAX_NAME_CHARS + 1);
        let named = |signer: &DeviceIdentity, name: &str, account: Uuid, list_id: [u8; 16]| {
            let op = DeviceOp::Add {
                device: device.clone(),
                name: name.to_owned(),
            };
            sign_op(signer, account, list_id, op, at(1))
        };
        let start = checks();

        // Another account, another list: malformed, whoever signed and
        // however, and nothing is checked.
        let other_account = named(&root, "d", Uuid::from_u128(1), LIST);
        let other_list = named(&stranger, "d", ACCOUNT, [0x22; 16]);
        assert!(matches!(
            list.insert(other_account),
            Err(CoreError::Malformed(m)) if m.contains("account")
        ));
        assert!(matches!(
            list.insert(other_list),
            Err(CoreError::Malformed(m)) if m.contains("list")
        ));
        assert_eq!(checks(), start);

        // A stranger with a bad signature and a bad format: unauthorized.
        let mut stranger_op = named(&stranger, &too_long, ACCOUNT, LIST);
        stranger_op.sig.mldsa65[0] ^= 1;
        assert_eq!(list.insert(stranger_op), Err(CoreError::Unauthorized));
        assert_eq!(checks(), start);

        // A root with a bad signature and a bad format: the signature.
        let mut bad_both = named(&root, &too_long, ACCOUNT, LIST);
        bad_both.sig.mldsa65[0] ^= 1;
        assert_eq!(list.insert(bad_both), Err(CoreError::InvalidSignature));
        assert_eq!(checks(), start + 1);

        // A root with a good signature and a bad format: the format.
        let bad_format = named(&root, &too_long, ACCOUNT, LIST);
        assert!(matches!(
            list.insert(bad_format),
            Err(CoreError::Malformed(_))
        ));
        assert_eq!(checks(), start + 2);
        assert!(list.ops().is_empty());
    }

    /// `from_ops` checks an operation when, and only when, its signer is in the
    /// chain, whatever the order of the batch.
    #[test]
    fn from_ops_checks_an_operation_only_once_its_signer_is_in_the_chain() {
        let (root0, root1, stranger) = (identity(1), identity(2), identity(9));
        let device = identity(3).public();
        let batch = vec![
            add_device(&root1, &device, 4),
            add_device(&stranger, &device, 5),
            rotation(&root0, &root1, 3),
            rotation(&stranger, &root1, 6),
            add_device(&root0, &device, 1),
        ];
        let orders = [
            batch.clone(),
            batch.iter().rev().cloned().collect::<Vec<_>>(),
        ];
        for order in orders {
            let start = checks();
            let list = DeviceList::from_ops(ACCOUNT, LIST, root0.public(), order);
            // The two `Add`s of the roots and the rotation, no more.
            assert_eq!(checks() - start, 3);
            assert_eq!(list.ops().len(), 3);
            assert_eq!(list.current_root(), Some(&root1.public()));
        }

        // A twin of an operation is not checked again.
        let start = checks();
        let twin = add_device(&root0, &device, 1);
        let list = DeviceList::from_ops(ACCOUNT, LIST, root0.public(), vec![twin.clone(), twin]);
        assert_eq!(checks() - start, 1);
        assert_eq!(list.ops().len(), 1);
    }

    #[test]
    fn a_twin_with_a_bad_signature_does_not_hide_the_good_one() {
        let (root, device) = (identity(1), identity(2).public());
        let good = add_device(&root, &device, 1);
        let mut bad = good.clone();
        bad.sig.ed25519[0] ^= 1;
        for order in [vec![good.clone(), bad.clone()], vec![bad, good.clone()]] {
            let list = DeviceList::from_ops(ACCOUNT, LIST, root.public(), order);
            assert_eq!(list.ops(), std::slice::from_ref(&good));
        }
    }

    #[test]
    fn an_operation_of_a_signer_off_the_path_counts_for_nothing() {
        // The replay believes the roots it walked from the pinned root, and
        // nobody else, even in a log that was assembled by hand.
        let (root, stranger, device) = (identity(1), identity(9), identity(3).public());
        let mut list = DeviceList::new(ACCOUNT, LIST, root.public());
        list.insert(add_device(&root, &device, 1)).unwrap();
        let strays = [
            revoke_device(&stranger, device.id(), 2),
            sign_op(
                &stranger,
                ACCOUNT,
                LIST,
                DeviceOp::RotateRoot {
                    new_root: identity(5).public(),
                    members: vec![],
                    revoked: vec![device.id()],
                },
                at(3),
            ),
        ];
        for stray in strays {
            let keys = check(&stray, &message_of(&stray), stray.signer.fingerprint()).unwrap();
            list.ops.push(stray);
            list.keys.push(keys);
            list.refresh();
            assert_eq!(list.status(), ListStatus::Ok);
            assert!(list.is_authorized(&device.id()));
            assert_eq!(list.current_root(), Some(&root.public()));
        }
    }

    #[test]
    fn a_cyclic_log_that_got_past_insert_is_compromised_not_a_loop() {
        // `insert` and `from_ops` never store a rotation that brings a root
        // back; the replay still answers (fail closed) if it meets one.
        let (root0, root1) = (identity(1), identity(2));
        let mut list = DeviceList::new(ACCOUNT, LIST, root0.public());
        list.insert(rotation(&root0, &root1, 1)).unwrap();
        assert_eq!(list.current_root(), Some(&root1.public()));

        let back = rotation(&root1, &root0, 2);
        assert!(matches!(
            list.insert(back.clone()),
            Err(CoreError::Malformed(_))
        ));
        assert_eq!(list.ops().len(), 1);

        // Stored by hand, as if some other code had.
        let keys = check(&back, &message_of(&back), back.signer.fingerprint()).unwrap();
        list.ops.push(back);
        list.keys.push(keys);
        list.refresh();
        assert_eq!(list.status(), ListStatus::Compromised);
        assert_eq!(list.current_root(), None);
        assert!(list.active().is_empty());
    }

    #[test]
    fn the_name_check_lists_what_it_refuses() {
        assert!(check_name("phone").is_ok());
        assert!(check_name("téléphone de Léa 📱").is_ok());
        for bad in ["", "a\nb", "a\tb", "\u{0}", "a\u{7f}", "a\u{85}", "a\u{9f}"] {
            assert!(check_name(bad).is_err(), "{bad:?}");
        }
        // Bidirectional-text controls, invisible and zero-width characters, line and paragraph
        // separators: each one, at the start, in the middle and at the end.
        let refused = ['\u{061C}', '\u{200E}', '\u{200F}']
            .into_iter()
            .chain('\u{202A}'..='\u{202E}')
            .chain('\u{2066}'..='\u{2069}')
            .chain(['\u{00AD}', '\u{180E}', '\u{200B}'])
            .chain('\u{2060}'..='\u{2064}')
            .chain(['\u{FEFF}'])
            .chain('\u{FFF9}'..='\u{FFFB}')
            .chain(['\u{2028}', '\u{2029}']);
        for c in refused {
            for name in [format!("{c}ab"), format!("a{c}b"), format!("ab{c}")] {
                assert!(check_name(&name).is_err(), "{c:?} in {name:?}");
            }
        }
    }

    #[test]
    fn the_name_check_keeps_what_scripts_and_emoji_need() {
        // The joiner and the non-joiner (family and keycap emoji, Persian, Indic scripts).
        for name in [
            "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467} PC", // family
            "\u{0645}\u{06CC}\u{200C}\u{062E}\u{0648}\u{0627}\u{0647}\u{0645}", // Persian
            "\u{0915}\u{094D}\u{200D}\u{0937}",               // Devanagari
            "a\u{200C}b",
            "a\u{200D}b",
        ] {
            assert!(check_name(name).is_ok(), "{name:?}");
        }
        // The tag characters, as in the flag of England (a black flag, tags, a cancel tag).
        let england = "\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}";
        assert!(check_name(england).is_ok());
        for c in '\u{E0020}'..='\u{E007F}' {
            assert!(check_name(&format!("a{c}b")).is_ok(), "{c:?}");
        }
        // The neighbours of the refused characters and ranges.
        for c in [
            '\u{00AC}', '\u{00AE}', '\u{061B}', '\u{061D}', '\u{180D}', '\u{180F}', '\u{200A}',
            '\u{2027}', '\u{202F}', '\u{205F}', '\u{2065}', '\u{206A}', '\u{FEFE}', '\u{FF00}',
            '\u{FFF8}', '\u{FFFC}',
        ] {
            assert!(check_name(&format!("a{c}b")).is_ok(), "{c:?}");
        }
    }
}
