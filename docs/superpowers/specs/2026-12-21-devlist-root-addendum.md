# Task 9 — redesign (controller ruling after the opus review)

The review reproduced three attacks against the device-signed authority model.
- A1: a backdated self-revoke pre-empts the honest honored set.
- A2: the "void" rule undoes a revocation.
- A3: a backdated Revoke(G) takes over the account.

Any rule where a device signs authority ops and hlc orders them is open to backdating by a stolen device.

**Ruling.** The master password is the only authority over membership. This is the spec's trust model, "la racine de confiance est le mot de passe maître". It strengthens the designer call "tout appareil déverrouillé peut ajouter ou révoquer": any unlocked device can still do it, but only after re-entering the master password.

## Root identity

- `kdf.rs`: `pub(crate) fn devlist_root_seed(master: &SecretKey32) -> Zeroizing<[u8;32]>` = `hkdf32(master, b"sanctum/v2/devlist-root")`.
- `account.rs`: `pub fn devlist_root(password: &str, bundle: &AccountBundle) -> Result<DeviceIdentity, CoreError>`.
  - It re-derives the master key (Argon2id, same validation as `unlock`).
  - It proves the password by unwrapping `wrapped_account_key` (wrong password → `WrongPassword`, like `unlock`).
  - It returns `DeviceIdentity::from_seed(devlist_root_seed(master))`. The master key is zeroized.
  - Doc: callers re-prompt the master password for pairing / revoking / root rotation and drop the identity right after signing. The root public key is derived after Argon2id, so publishing it adds no offline-guessing exposure beyond `wrapped_account_key`.
- Recovery (`recover`) and a forgotten password do **not** carry the device list over. The user starts a new device list (new genesis) after recovery. Document this.

## Ops

```rust
pub enum DeviceOp {
    Add { device: DevicePublic, name: String },
    Revoke { device: DeviceId },
    RotateRoot { new_root: DevicePublic, members: Vec<(DevicePublic, String)>, revoked: Vec<DeviceId> }, // snapshot form (see below)
}
pub struct SignedDeviceOp { pub account_id: Uuid, pub op: DeviceOp, pub hlc: Hlc, pub signer: DevicePublic /* a root public key */, pub sig: HybridSignature }
```

- Signed message: `b"sanctum/v2/devop" || serde_json(account_id, op, hlc, signer)`. Keep the pinned-bytes test.
- `hlc` is metadata only (display and uniqueness). It decides **nothing** about authority. Drop the `hlc.device == signer` rule.
- `Add` keeps `validate()` and the 64-char name limit. `RotateRoot.new_root` gets `validate()`, and `new_root != signer`.
- `pub fn sign_op(root: &DeviceIdentity, account_id, op, hlc) -> SignedDeviceOp`.
- Remove `honored`, `digest`, `sign_revoke`, the void rule, pending, `bind`/`usable`, and `MAX_PENDING_OPS`.

## DeviceList

- `DeviceList::new(account_id: Uuid, root: DevicePublic) -> DeviceList`. `root` is the **pinned** initial root.
  - Clients get it from the account creator, or through pairing inside the authenticated Welcome. They never get it from the relay alone.
- `genesis(root: &DeviceIdentity, account_id, first_device: DevicePublic, name, hlc) -> Result<(DeviceList, SignedDeviceOp), CoreError>` = `new(account_id, root.public())` plus a root-signed `Add` of the first device.
- `insert(&mut self, op) -> Result<(), CoreError>` performs these checks:
  1. `account_id` matches, else `Malformed`.
  2. The format is valid (validate/name), else `Malformed`.
  3. The signature verifies under `op.signer`, else `InvalidSignature`.
  4. `op.signer` is a root in the **root chain**: the pinned root, or a `new_root` of a stored `RotateRoot` whose signer is in the chain. Otherwise return `Err(Unauthorized)` and store nothing.
     - The sync layer re-delivers later. `from_ops` runs the batch to a fixpoint, so batch order doesn't matter.
  5. A duplicate is idempotent.
  6. Store the op.
- Root chain and fork rule:
  - A root signs at most one `RotateRoot`.
  - If any root in the chain has signed **two different** `RotateRoot` ops (a fork, so the password leaked or was misused), the list is `Compromised`. Then `status()` returns `ListStatus::Compromised`, `is_authorized` is false for every device, and `active()` is empty. This is deterministic and fails closed. The user re-establishes trust with a new genesis.
  - Otherwise the chain is linear. The **current root** is its tip.
- Membership (`ListStatus::Ok`):
  - Ops signed by **retired** roots (every root except the tip) are ignored once a later `RotateRoot` exists: only its snapshot carries membership forward.
    - **Simpler alternative, preferred:** a `RotateRoot` carries a full **snapshot** (`members: Vec<(DevicePublic, String)>`, `revoked: Vec<DeviceId>`). After rotation, only the snapshot and ops signed by later roots count, and ops signed by retired roots are ignored.
    - Use the snapshot form. A backdated op signed with a leaked old password then has no effect once the user has rotated.
  - Within the current epoch: members = (snapshot.members ∪ Adds) − (snapshot.revoked ∪ Revokes).
    - Revocation is permanent. A re-Add of a revoked id is ignored, and so is an Add whose id is already a member with a different DevicePublic (first by `(hlc, signed bytes)` wins; collision-only; document it).
    - Everything is a function of the stored set.
- `pub fn rotate_root(&mut self, old: &DeviceIdentity, new: &DeviceIdentity, hlc) -> Result<SignedDeviceOp, CoreError>`.
  - It requires `old` to be the current tip, else `Unauthorized`.
  - It builds the snapshot from the current membership, signs, inserts and returns.
  - Doc: call it with the old and new passwords during `change_password`, and after revoking a stolen device.
- `pub fn add(&mut self, root, device: DevicePublic, name, hlc) -> Result<SignedDeviceOp, CoreError>` and `pub fn revoke(&mut self, root, device: DeviceId, hlc) -> Result<SignedDeviceOp, CoreError>` are sign + insert helpers. They reject a root that is not the tip (`Unauthorized`).
- `is_authorized(&DeviceId) -> bool`, `active() -> Vec<(DevicePublic, String)>`, `ops() -> &[SignedDeviceOp]`, `status() -> ListStatus`, `current_root() -> Option<&DevicePublic>`.
- Bounds:
  - `MAX_DEVICE_OPS = 4096` stored ops. Beyond that, `insert` returns `Err(Malformed("device list full"))` and nothing is evicted. Only root-signed ops can reach storage, so a stranger cannot fill it.
  - The snapshot holds at most 1024 members/revoked, else `Malformed`.
  - Replay is O(n log n).

## Tests (replace the old ones; keep the useful ones)

- `genesis_device_authorized`, `added_device_authorized`, `op_signed_by_device_key_is_unauthorized` (a non-root signer gives `Unauthorized` and is not stored).
- `revoked_device_unauthorized_and_cannot_readd`, `stolen_device_cannot_add_or_revoke`.
- The reviewer's attacks a1–a3, adapted: a device-signed op of any hlc changes nothing.
- `wrong_account_id_rejected`, `bad_signature_rejected`.
- `rotate_root_carries_membership`, `ops_by_retired_root_ignored_after_rotation` (a backdated Add signed by the old root after rotation has no effect).
- `forked_root_marks_compromised` (two RotateRoot by the same root, in any order, gives Compromised).
- `out_of_order_batch_from_ops` (an op signed by root2 arriving before RotateRoot(root1→root2) is still applied by `from_ops`. `insert` returns `Unauthorized` first and then succeeds after the RotateRoot).
- `device_list_full_fails_closed`.
- `account::devlist_root` has its own tests:
  - wrong password gives `WrongPassword`;
  - it is deterministic for the same password;
  - it is different after `change_password`;
  - it is not equal to any device identity.
- Proptests:
  - `insertion_order_irrelevant` over random root-signed logs with rotations and forks;
  - an independent oracle for membership (computed from the set without the module's code).
- Keep the signed-bytes pin test and the serde round trips.

## Also

- Update the module docs: the threat model (a stolen device without the master password can do nothing; a malicious relay can only withhold; a leaked master password plus rotate_root by the user ends the attacker's power; a fork means compromise and needs a new genesis), and recovery means a new device list.
- The Task 10 consequence (controller updates the plan): pairing `confirm` takes `root: &DeviceIdentity` for the Add, and the Welcome carries the pinned root public plus the ops.

## Amendments (after the review of 68204da)

1. **Revocations are monotonic across epochs.** A `Revoke` signed by any root of a linear chain counts, and so does every `revoked` entry of every snapshot on the path. `Add`s stay epoch-scoped: only the tip's `Add`s and the latest snapshot's members count. A holder of a retired root can then only revoke, which is fail-safe. Forcing `Compromised` was already possible.
2. **Capacity fails closed.** If the applicable stored set would exceed `MAX_DEVICE_OPS`, the list becomes `Compromised`. Both `insert` and `from_ops` do this, and nothing is truncated silently. The outcome is a function of the set.
3. **Check order:** account → signer is in the chain (one fingerprint lookup) → signature → format. `from_ops` verifies an op only once its signer has entered the chain.
4. **List identity.** `DeviceList::new(account_id, list_id: [u8;16], root)`. `genesis` draws a random `list_id`. The signed message is `b"sanctum/v2/devop" || serde_json(account_id, list_id, op, hlc, signer)`. A new genesis therefore never inherits old ops, even under the same root. `list_id` travels with the pinned root (in Task 10, the Welcome).
5. **Documentation.**
   - The sync layer caps the bytes per op and the ops per batch.
   - The 1024 revoked ids accumulate over the list's lifetime. Past that, the user starts a new genesis.
   - Replay costs O(n·k) in the worst case, where k is the number of rotations.
   - Use neutral wording ("the attacker", "they").
6. **The joiner checks the current root, and that root vouches for the pin.**
   - **The earlier rule was wrong.** In pairing, `on_welcome` required `devlist_root(password, bundle).public() == pinned_root`. The pinned root is the *initial* root of the list, and it never changes, while the root that the password derives changes with every password change. After one `change_password` and `rotate_root`, the two differ for good, so no device could be paired any more.
   - **Comparing with `list.current_root()` alone is not a fix.** The account key and the bundle are on every trusted device, and the user's root public key is in the list. A stolen device that is still trusted could pin a root M of its own, sign `RotateRoot(M → the user's root)` with an extra device in `members`, and send that list. Its current root is the user's, so the joiner would accept it, extra device included.
   - **Rule.** The inviter's `confirm` holds the root, because the user has just typed the password. It signs `b"sanctum/v2/pair/root" || transcript || list_id || fingerprint(pinned_root)` with it, and the signature travels in the Welcome as `root_sig`. The joiner:
     1. rebuilds the list and requires that it authorizes the inviter, and the joiner with the very keys it sent;
     2. derives the root from the password and requires `list.current_root()` to be that root;
     3. verifies `root_sig` under that root, for its own transcript and the `list_id` and pin it received.

     Any failure is `PairingMismatch`, and nothing is accepted before all of them pass.
   - The transcript makes the signature good for one pairing: one that a stolen device saw as an earlier inviter does not verify in another session.
