use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use proptest::prelude::*;
use sanctum_core::account::{
    add_recovery_key, change_password, create_account, devlist_root, recover,
};
use sanctum_core::devices::{
    sign_op, DeviceList, DeviceOp, ListStatus, SignedDeviceOp, MAX_DEVICE_OPS, MAX_NAME_CHARS,
    MAX_SNAPSHOT_ENTRIES,
};
use sanctum_core::identity::{DeviceId, DeviceIdentity, DevicePublic};
use sanctum_core::kdf::KdfParams;
use sanctum_core::sync::hlc::Hlc;
use sanctum_core::CoreError;
use uuid::Uuid;
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const ACCOUNT: Uuid = Uuid::from_u128(0xACC0);
const OTHER_ACCOUNT: Uuid = Uuid::from_u128(0xBAD0);
/// The identity of the list the fixtures build, and of another one.
const LIST: [u8; 16] = [0x11; 16];
const OTHER_LIST: [u8; 16] = [0x22; 16];

/// An identity with its keys derived once: key generation is the slow part.
struct Dev {
    identity: DeviceIdentity,
    public: DevicePublic,
    id: DeviceId,
}

// The fixed cast. The roots are identities like any other: what makes one a
// root is the list that pins it.
const ROOT0: usize = 0; // the pinned root
const ROOT1: usize = 1;
const ROOT2: usize = 2;
const ROOT3: usize = 3;
const G: usize = 4; // the first device
const B: usize = 5;
const C: usize = 6;
const D: usize = 7;
const E: usize = 8;
const S: usize = 9; // a stranger

fn dev(n: usize) -> &'static Dev {
    static DEVS: OnceLock<Vec<Dev>> = OnceLock::new();
    &DEVS.get_or_init(|| {
        (1u8..=10)
            .map(|byte| {
                let identity = DeviceIdentity::from_seed(Zeroizing::new([byte; 32]));
                let public = identity.public();
                let id = public.id();
                Dev {
                    identity,
                    public,
                    id,
                }
            })
            .collect()
    })[n]
}

/// A timestamp. It is metadata: the tests give operations any `hlc` they like.
fn at(wall_ms: u64) -> Hlc {
    Hlc {
        wall_ms,
        counter: 0,
        device: dev(G).id,
    }
}

fn sign(signer: usize, op: DeviceOp, wall_ms: u64) -> SignedDeviceOp {
    sign_op(&dev(signer).identity, ACCOUNT, LIST, op, at(wall_ms))
}

fn add(signer: usize, target: usize, name: &str, wall_ms: u64) -> SignedDeviceOp {
    sign(
        signer,
        DeviceOp::Add {
            device: dev(target).public.clone(),
            name: name.to_owned(),
        },
        wall_ms,
    )
}

fn revoke(signer: usize, target: usize, wall_ms: u64) -> SignedDeviceOp {
    sign(
        signer,
        DeviceOp::Revoke {
            device: dev(target).id,
        },
        wall_ms,
    )
}

/// A `RotateRoot` from `signer` to `new_root` with the given snapshot.
fn rotate(
    signer: usize,
    new_root: usize,
    members: &[(usize, &str)],
    revoked: &[usize],
    wall_ms: u64,
) -> SignedDeviceOp {
    sign(
        signer,
        DeviceOp::RotateRoot {
            new_root: dev(new_root).public.clone(),
            members: members
                .iter()
                .map(|&(n, name)| (dev(n).public.clone(), name.to_owned()))
                .collect(),
            revoked: revoked.iter().map(|&n| dev(n).id).collect(),
        },
        wall_ms,
    )
}

fn pinned() -> DevicePublic {
    dev(ROOT0).public.clone()
}

/// A list pinned to `ROOT0`, with nothing in it.
fn empty_list() -> DeviceList {
    DeviceList::new(ACCOUNT, LIST, pinned())
}

/// The genesis list of the fixtures (`DeviceList::genesis` draws a random list
/// identity, which the fixtures could not sign for): `ROOT0` adds `G` at wall
/// time 1 to the list `LIST`.
fn genesis() -> (DeviceList, SignedDeviceOp) {
    let mut list = empty_list();
    let op = list
        .add(
            &dev(ROOT0).identity,
            dev(G).public.clone(),
            "genesis",
            at(1),
        )
        .expect("genesis");
    (list, op)
}

fn rebuilt(ops: &[SignedDeviceOp]) -> DeviceList {
    DeviceList::from_ops(ACCOUNT, LIST, pinned(), ops.to_vec())
}

/// Every op inserted in order; every insertion must succeed.
fn built(ops: &[SignedDeviceOp]) -> DeviceList {
    let mut list = empty_list();
    for op in ops {
        list.insert(op.clone()).expect("insert");
    }
    list
}

/// What a sync layer does: offer the operations again and again until nothing
/// more is stored. Only `Unauthorized` is worth offering again.
fn offered_until_stable(ops: &[SignedDeviceOp]) -> DeviceList {
    let mut list = empty_list();
    let mut waiting = ops.to_vec();
    loop {
        let before = waiting.len();
        waiting.retain(|op| list.insert(op.clone()) == Err(CoreError::Unauthorized));
        if waiting.len() == before {
            return list;
        }
    }
}

fn authorized(list: &DeviceList) -> BTreeSet<DeviceId> {
    list.active()
        .iter()
        .map(|(public, _)| public.id())
        .collect()
}

fn names(list: &DeviceList) -> BTreeMap<DeviceId, String> {
    list.active()
        .into_iter()
        .map(|(public, name)| (public.id(), name))
        .collect()
}

fn ids(devs: &[usize]) -> BTreeSet<DeviceId> {
    devs.iter().map(|&n| dev(n).id).collect()
}

/// What two devices that hold the same operations must agree on.
#[derive(Debug, PartialEq)]
struct Summary {
    status: ListStatus,
    members: BTreeMap<DeviceId, String>,
    root: Option<DeviceId>,
    ops: Vec<(Hlc, DeviceId)>,
}

fn summary(list: &DeviceList) -> Summary {
    Summary {
        status: list.status(),
        members: names(list),
        root: list.current_root().map(DevicePublic::id),
        ops: list
            .ops()
            .iter()
            .map(|op| (op.hlc, op.signer.id()))
            .collect(),
    }
}

fn permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
    if items.len() <= 1 {
        return vec![items.to_vec()];
    }
    let mut all = Vec::new();
    for i in 0..items.len() {
        let mut rest = items.to_vec();
        let head = rest.remove(i);
        for mut tail in permutations(&rest) {
            tail.insert(0, head.clone());
            all.push(tail);
        }
    }
    all
}

/// Rotations and reversals of `ops`: enough orders for the logs of any size.
fn some_orders<T: Clone>(ops: &[T]) -> Vec<Vec<T>> {
    let mut all = Vec::new();
    for shift in 0..ops.len().max(1) {
        let mut order = ops.to_vec();
        order.rotate_left(shift);
        all.push(order.clone());
        order.reverse();
        all.push(order);
    }
    all
}

/// The ops must give `want` whatever their order, through `from_ops`.
fn assert_members_in_every_order(ops: &[SignedDeviceOp], want: &BTreeSet<DeviceId>) {
    let orders = if ops.len() <= 4 {
        permutations(ops)
    } else {
        some_orders(ops)
    };
    for order in orders {
        let list = rebuilt(&order);
        assert_eq!(list.status(), ListStatus::Ok);
        assert_eq!(&authorized(&list), want);
    }
}

// ---------------------------------------------------------------------------
// The basics
// ---------------------------------------------------------------------------

#[test]
fn a_new_list_has_nobody_and_pins_its_root() {
    let list = empty_list();
    assert_eq!(list.status(), ListStatus::Ok);
    assert!(list.active().is_empty());
    assert!(list.ops().is_empty());
    assert_eq!(list.current_root(), Some(&dev(ROOT0).public));
    assert_eq!(list.pinned_root(), &dev(ROOT0).public);
    assert_eq!(list.account_id(), ACCOUNT);
    assert_eq!(list.list_id(), LIST);
    assert!(!list.is_authorized(&dev(G).id));
    // The root is not a device.
    assert!(!list.is_authorized(&dev(ROOT0).id));
}

#[test]
fn genesis_device_authorized() {
    let (list, op) = genesis();
    assert!(list.is_authorized(&dev(G).id));
    assert!(!list.is_authorized(&dev(B).id));
    // The root that signed is not a device, and only the device is a member.
    assert!(!list.is_authorized(&dev(ROOT0).id));
    assert_eq!(list.status(), ListStatus::Ok);
    assert_eq!(
        list.active(),
        vec![(dev(G).public.clone(), "genesis".into())]
    );
    assert_eq!(list.ops(), std::slice::from_ref(&op));
    assert_eq!(list.current_root(), Some(&dev(ROOT0).public));

    // The op is what every other device needs: signed by the root, not by G.
    assert_eq!(op.account_id, ACCOUNT);
    assert_eq!(op.list_id, list.list_id());
    assert_eq!(op.signer, dev(ROOT0).public);
    assert!(matches!(
        &op.op,
        DeviceOp::Add { device, name } if *device == dev(G).public && name == "genesis"
    ));
    let other = rebuilt(std::slice::from_ref(&op));
    assert_eq!(summary(&other), summary(&list));
}

#[test]
fn genesis_rejects_what_insert_would() {
    let root = &dev(ROOT0).identity;
    let too_long = "x".repeat(MAX_NAME_CHARS + 1);
    assert!(matches!(
        DeviceList::genesis(root, ACCOUNT, dev(G).public.clone(), &too_long, at(1)),
        Err(CoreError::Malformed(_))
    ));
    let mut broken = dev(G).public.clone();
    broken.mldsa65_vk.pop();
    assert!(matches!(
        DeviceList::genesis(root, ACCOUNT, broken, "g", at(1)),
        Err(CoreError::Malformed(_))
    ));
}

#[test]
fn genesis_draws_a_fresh_list_id_and_signs_for_it() {
    let root = &dev(ROOT0).identity;
    let start =
        || DeviceList::genesis(root, ACCOUNT, dev(G).public.clone(), "genesis", at(1)).unwrap();
    let (first, first_op) = start();
    let (second, second_op) = start();
    // Random, and never the placeholder of the fixtures.
    assert_ne!(first.list_id(), second.list_id());
    assert_ne!(first.list_id(), [0; 16]);
    assert_ne!(first.list_id(), LIST);
    assert_eq!(first_op.list_id, first.list_id());
    assert_eq!(second_op.list_id, second.list_id());

    // The operation is for its own list only: another device that has the list
    // identity (with the pinned root) rebuilds the list from it ...
    let loaded = DeviceList::from_ops(ACCOUNT, first.list_id(), pinned(), vec![first_op.clone()]);
    assert_eq!(summary(&loaded), summary(&first));
    assert_eq!(loaded.list_id(), first.list_id());
    // ... and the other list refuses it, though it has the same root.
    let mut other = DeviceList::new(ACCOUNT, second.list_id(), pinned());
    assert!(matches!(
        other.insert(first_op.clone()),
        Err(CoreError::Malformed(_))
    ));
    assert!(other.ops().is_empty());
}

#[test]
fn added_device_authorized() {
    let (mut list, _) = genesis();
    let op = list
        .add(&dev(ROOT0).identity, dev(B).public.clone(), "phone", at(2))
        .unwrap();
    assert_eq!(op.signer, dev(ROOT0).public);
    assert!(list.is_authorized(&dev(B).id));
    assert_eq!(authorized(&list), ids(&[G, B]));
    assert_eq!(names(&list)[&dev(B).id], "phone");

    // The same through `insert`, as another device would do.
    let mut other = empty_list();
    for stored in list.ops() {
        other.insert(stored.clone()).unwrap();
    }
    assert_eq!(summary(&other), summary(&list));

    // A re-delivered op changes nothing.
    list.insert(op).unwrap();
    assert_eq!(list.ops().len(), 2);
}

#[test]
fn insert_is_idempotent() {
    let (mut list, genesis_op) = genesis();
    let op = add(ROOT0, B, "phone", 2);
    list.insert(op.clone()).unwrap();
    let before = summary(&list);
    list.insert(op.clone()).unwrap();
    list.insert(genesis_op).unwrap();
    list.insert(op).unwrap();
    assert_eq!(summary(&list), before);
    assert_eq!(list.ops().len(), 2);
}

#[test]
fn ops_come_out_in_a_fixed_order() {
    let ops = [
        add(ROOT0, G, "g", 3),
        add(ROOT0, B, "b", 1),
        revoke(ROOT0, C, 2),
    ];
    let list = built(&ops);
    let walls: Vec<u64> = list.ops().iter().map(|op| op.hlc.wall_ms).collect();
    assert_eq!(walls, vec![1, 2, 3]);
    // Same `hlc`: the order does not depend on the arrival order.
    let a = add(ROOT0, B, "b", 7);
    let c = add(ROOT0, C, "c", 7);
    assert_eq!(built(&[a.clone(), c.clone()]).ops(), built(&[c, a]).ops());
}

// ---------------------------------------------------------------------------
// Only the root has authority
// ---------------------------------------------------------------------------

#[test]
fn op_signed_by_device_key_is_unauthorized() {
    let (mut list, _) = genesis();
    list.add(&dev(ROOT0).identity, dev(B).public.clone(), "b", at(2))
        .unwrap();
    let before = summary(&list);

    // G and B are authorized devices; S is nobody. None of them is a root.
    for signer in [G, B, S] {
        let attempts = [
            add(signer, C, "c", 3),
            revoke(signer, G, 3),
            revoke(signer, signer, 3),
            // Taking over: a rotation to a root it holds.
            rotate(signer, ROOT3, &[(signer, "me")], &[], 3),
        ];
        for attempt in attempts {
            assert_eq!(list.insert(attempt.clone()), Err(CoreError::Unauthorized));
            assert!(!list.ops().contains(&attempt));
        }
    }
    assert_eq!(summary(&list), before);
    assert_eq!(list.ops().len(), 2);
}

#[test]
fn a_device_cannot_use_its_own_key_as_a_root() {
    // The pinned root is `ROOT0`; a device that is a member is not a root even
    // if the op says it is the new root of someone else's rotation.
    let (mut list, _) = genesis();
    let op = rotate(G, ROOT1, &[(G, "g")], &[], 2);
    assert_eq!(list.insert(op), Err(CoreError::Unauthorized));
    assert_eq!(list.current_root(), Some(&dev(ROOT0).public));
}

#[test]
fn revoked_device_unauthorized_and_cannot_readd() {
    let (mut list, _) = genesis();
    list.add(&dev(ROOT0).identity, dev(B).public.clone(), "b", at(2))
        .unwrap();
    assert!(list.is_authorized(&dev(B).id));
    let revocation = list.revoke(&dev(ROOT0).identity, dev(B).id, at(5)).unwrap();
    assert_eq!(revocation.signer, dev(ROOT0).public);
    assert!(!list.is_authorized(&dev(B).id));
    assert_eq!(authorized(&list), ids(&[G]));

    // A re-Add, later, earlier, or by the helper: ignored.
    list.insert(add(ROOT0, B, "back", 9)).unwrap();
    list.insert(add(ROOT0, B, "back", 3)).unwrap();
    list.add(&dev(ROOT0).identity, dev(B).public.clone(), "back", at(11))
        .unwrap();
    assert!(!list.is_authorized(&dev(B).id));
    assert_eq!(authorized(&list), ids(&[G]));

    // Whatever the order the log arrives in.
    let log: Vec<SignedDeviceOp> = list.ops().to_vec();
    assert_members_in_every_order(&log, &ids(&[G]));
}

#[test]
fn a_device_can_be_revoked_before_it_is_added() {
    let ops = [
        add(ROOT0, G, "g", 1),
        revoke(ROOT0, B, 2),
        add(ROOT0, B, "b", 3),
    ];
    assert_members_in_every_order(&ops, &ids(&[G]));
}

#[test]
fn hlc_decides_nothing_about_authority() {
    // Every combination of timestamps for an Add and a Revoke of the same
    // device: the device is revoked, always.
    for (add_ms, revoke_ms) in [(1, 100), (100, 1), (0, u64::MAX), (u64::MAX, 0), (7, 7)] {
        let ops = [
            add(ROOT0, G, "g", 1),
            add(ROOT0, B, "b", add_ms),
            revoke(ROOT0, B, revoke_ms),
        ];
        assert_members_in_every_order(&ops, &ids(&[G]));
    }
}

#[test]
fn stolen_device_cannot_add_or_revoke() {
    // The thief has everything the device has: its identity (so the keys that
    // sign) and the whole log. They do not have the master password.
    let (mut list, _) = genesis();
    list.add(&dev(ROOT0).identity, dev(B).public.clone(), "stolen", at(2))
        .unwrap();
    let before = summary(&list);
    let thief = &dev(B).identity;

    // The helpers refuse a root that is not the current one.
    assert_eq!(
        list.add(thief, dev(E).public.clone(), "mine", at(3)),
        Err(CoreError::Unauthorized)
    );
    assert_eq!(
        list.revoke(thief, dev(G).id, at(3)),
        Err(CoreError::Unauthorized)
    );
    assert_eq!(
        list.rotate_root(thief, &dev(E).identity, at(3)),
        Err(CoreError::Unauthorized)
    );

    // Handmade operations, with any timestamp, are refused too.
    for wall_ms in [0, 1, 2, 3, u64::MAX] {
        for op in [
            sign_op(
                thief,
                ACCOUNT,
                LIST,
                DeviceOp::Add {
                    device: dev(E).public.clone(),
                    name: "mine".into(),
                },
                at(wall_ms),
            ),
            sign_op(
                thief,
                ACCOUNT,
                LIST,
                DeviceOp::Revoke { device: dev(G).id },
                at(wall_ms),
            ),
            sign_op(
                thief,
                ACCOUNT,
                LIST,
                DeviceOp::RotateRoot {
                    new_root: dev(E).public.clone(),
                    members: vec![(dev(B).public.clone(), "stolen".into())],
                    revoked: vec![dev(G).id],
                },
                at(wall_ms),
            ),
        ] {
            assert_eq!(list.insert(op), Err(CoreError::Unauthorized));
        }
    }
    assert_eq!(summary(&list), before);
    assert!(list.is_authorized(&dev(G).id));
    assert!(!list.is_authorized(&dev(E).id));

    // The honest user revokes the stolen device: the thief cannot undo that.
    list.revoke(&dev(ROOT0).identity, dev(B).id, at(5)).unwrap();
    assert_eq!(authorized(&list), ids(&[G]));
    assert_eq!(
        list.add(thief, dev(B).public.clone(), "back", at(1)),
        Err(CoreError::Unauthorized)
    );
    assert_eq!(authorized(&list), ids(&[G]));
}

// The three attacks that broke the device-signed design (a stolen device that
// backdates its own operations), now against the root design: a device-signed
// operation of any timestamp changes nothing.

/// Genesis, an Add of the soon-stolen device `B`, and the honest root's
/// revocation of it at wall time 5.
fn honest_log() -> Vec<SignedDeviceOp> {
    vec![
        add(ROOT0, G, "genesis", 1),
        add(ROOT0, B, "stolen", 2),
        revoke(ROOT0, B, 5),
    ]
}

#[test]
fn a1_backdated_self_revoke_changes_nothing() {
    // The thief adds an accomplice M (= C) and revokes itself, backdated to
    // land between its own Add and the honest revocation.
    let mut list = built(&honest_log());
    assert_eq!(authorized(&list), ids(&[G]));
    let adds_accomplice = add(B, C, "accomplice", 3);
    let self_revoke = revoke(B, B, 4);
    assert_eq!(
        list.insert(adds_accomplice.clone()),
        Err(CoreError::Unauthorized)
    );
    assert_eq!(
        list.insert(self_revoke.clone()),
        Err(CoreError::Unauthorized)
    );
    assert_eq!(authorized(&list), ids(&[G]));
    assert_eq!(list.ops().len(), 3);

    // Handed over as a batch, in any order, they are dropped.
    let mut all = honest_log();
    all.extend([adds_accomplice, self_revoke]);
    assert_members_in_every_order(&all, &ids(&[G]));
}

#[test]
fn a2_the_void_trick_does_not_undo_a_revocation() {
    // The thief revokes G, backdated before the honest revocation of itself.
    let mut list = built(&honest_log());
    let revokes_genesis = revoke(B, G, 3);
    assert_eq!(
        list.insert(revokes_genesis.clone()),
        Err(CoreError::Unauthorized)
    );
    assert_eq!(authorized(&list), ids(&[G]));
    assert!(!list.is_authorized(&dev(B).id));

    let mut all = honest_log();
    all.push(revokes_genesis);
    assert_members_in_every_order(&all, &ids(&[G]));
}

#[test]
fn a3_backdated_revoke_of_the_genesis_device_takes_nothing_over() {
    // The thief revokes G, and to be sure rotates the root to a key it holds,
    // both backdated before the honest revocation.
    let mut list = built(&honest_log());
    let attacks = [
        revoke(B, G, 3),
        rotate(B, ROOT3, &[(B, "stolen")], &[G], 3),
        add(B, E, "mine", 0),
    ];
    for attack in &attacks {
        assert_eq!(list.insert(attack.clone()), Err(CoreError::Unauthorized));
    }
    assert_eq!(authorized(&list), ids(&[G]));
    assert_eq!(list.current_root(), Some(&dev(ROOT0).public));
    assert_eq!(list.status(), ListStatus::Ok);

    let mut all = honest_log();
    all.extend(attacks);
    assert_members_in_every_order(&all, &ids(&[G]));
}

#[test]
fn a_flood_of_unauthorized_ops_stores_nothing() {
    // The relay (or a thief) offers thousands of well-signed operations from
    // keys that are not roots: none is stored, so the log cannot be filled.
    let (mut list, _) = genesis();
    for i in 0..200u64 {
        let junk = add(S, B, "junk", i);
        assert_eq!(list.insert(junk), Err(CoreError::Unauthorized));
    }
    assert_eq!(list.ops().len(), 1);
}

// ---------------------------------------------------------------------------
// What `insert` refuses
// ---------------------------------------------------------------------------

#[test]
fn wrong_account_id_rejected() {
    let (mut list, _) = genesis();
    let op = sign_op(
        &dev(ROOT0).identity,
        OTHER_ACCOUNT,
        LIST,
        DeviceOp::Add {
            device: dev(B).public.clone(),
            name: "b".into(),
        },
        at(2),
    );
    assert!(matches!(
        list.insert(op.clone()),
        Err(CoreError::Malformed(_))
    ));
    assert_eq!(list.ops().len(), 1);

    // `from_ops` drops it, and keeps the rest.
    let valid = add(ROOT0, C, "c", 3);
    let loaded = rebuilt(&[op, valid]);
    assert_eq!(authorized(&loaded), ids(&[C]));
}

#[test]
fn bad_signature_rejected() {
    let (mut list, _) = genesis();
    let good = add(ROOT0, B, "b", 2);
    let before = summary(&list);

    let mut ed_flipped = good.clone();
    ed_flipped.sig.ed25519[0] ^= 1;
    let mut dsa_flipped = good.clone();
    dsa_flipped.sig.mldsa65[0] ^= 1;
    // Both halves are required.
    let mut no_ed = good.clone();
    no_ed.sig.ed25519.clear();
    let mut no_dsa = good.clone();
    no_dsa.sig.mldsa65.clear();
    // Signed content changed after signing.
    let mut renamed = good.clone();
    renamed.op = DeviceOp::Add {
        device: dev(B).public.clone(),
        name: "other".into(),
    };
    let mut redated = good.clone();
    redated.hlc.wall_ms += 1;
    // Another device's signature (the root's key, but not the root's signature).
    let mut stolen_signature = good.clone();
    stolen_signature.sig = add(G, B, "b", 2).sig;
    // An operation of ROOT1 handed over as if ROOT0 had made it.
    let mut reattributed = add(ROOT1, B, "b", 2);
    reattributed.signer = dev(ROOT0).public.clone();

    for bad in [
        ed_flipped,
        dsa_flipped,
        no_ed,
        no_dsa,
        renamed,
        redated,
        stolen_signature,
        reattributed,
    ] {
        assert_eq!(list.insert(bad.clone()), Err(CoreError::InvalidSignature));
        assert!(!list.ops().contains(&bad));
    }
    assert_eq!(summary(&list), before);

    // Dropped by `from_ops`, without stopping it.
    let mut broken = good.clone();
    broken.sig.ed25519[0] ^= 1;
    let loaded = rebuilt(&[broken, add(ROOT0, C, "c", 3)]);
    assert_eq!(authorized(&loaded), ids(&[C]));

    list.insert(good).unwrap();
    assert!(list.is_authorized(&dev(B).id));
}

#[test]
fn the_signer_is_judged_before_the_signature_and_the_format() {
    // Cheapest first: the account and the list, then whether the signer is a
    // root at all, then the signature, then the format. A stranger's operation
    // is unauthorized however wrong it is otherwise (it costs nothing to say
    // so), and a root's is judged on its signature before its format.
    let (mut list, _) = genesis();
    let too_long = "x".repeat(MAX_NAME_CHARS + 1);

    // A stranger: unauthorized with a good signature, with a bad one, and with
    // a bad format as well.
    let mut op = add(S, B, "b", 2);
    assert_eq!(list.insert(op.clone()), Err(CoreError::Unauthorized));
    op.sig.mldsa65[0] ^= 1;
    assert_eq!(list.insert(op), Err(CoreError::Unauthorized));
    let mut worse = add(S, B, &too_long, 3);
    worse.sig.ed25519[0] ^= 1;
    assert_eq!(list.insert(worse), Err(CoreError::Unauthorized));

    // A root: a bad signature is a bad signature, whatever the format; a good
    // one gets as far as the format.
    let mut forged = add(ROOT0, B, &too_long, 4);
    forged.sig.mldsa65[0] ^= 1;
    assert_eq!(list.insert(forged), Err(CoreError::InvalidSignature));
    assert!(matches!(
        list.insert(add(ROOT0, B, &too_long, 5)),
        Err(CoreError::Malformed(_))
    ));

    // The account and the list come first of all.
    let elsewhere = sign_op(
        &dev(S).identity,
        OTHER_ACCOUNT,
        LIST,
        DeviceOp::Revoke { device: dev(G).id },
        at(6),
    );
    assert!(matches!(
        list.insert(elsewhere),
        Err(CoreError::Malformed(_))
    ));
    let other_list = sign_op(
        &dev(S).identity,
        ACCOUNT,
        OTHER_LIST,
        DeviceOp::Revoke { device: dev(G).id },
        at(7),
    );
    assert!(matches!(
        list.insert(other_list),
        Err(CoreError::Malformed(_))
    ));
    assert_eq!(list.ops().len(), 1);
}

/// Names that no list takes: nothing to show, or something that shows as another name.
const BAD_NAMES: [&str; 6] = [
    "",
    "two\nlines",
    "nul\u{0}",
    "cod\u{202E}enohp",
    "iso\u{2066}late",
    "zero\u{200B}width",
];

#[test]
fn bad_names_are_refused_by_every_way_in() {
    for bad in BAD_NAMES {
        let refused = |result: Result<(), CoreError>, what: &str| {
            assert!(
                matches!(result, Err(CoreError::Malformed(_))),
                "{what} {bad:?}: {result:?}"
            );
        };
        refused(
            DeviceList::genesis(
                &dev(ROOT0).identity,
                ACCOUNT,
                dev(G).public.clone(),
                bad,
                at(1),
            )
            .map(|_| ()),
            "genesis",
        );
        let (mut list, first) = genesis();
        refused(
            list.add(&dev(ROOT0).identity, dev(B).public.clone(), bad, at(2))
                .map(|_| ()),
            "add",
        );
        refused(list.insert(add(ROOT0, B, bad, 3)).map(|_| ()), "insert");
        refused(
            list.insert(rotate(ROOT0, ROOT1, &[(G, "genesis"), (B, bad)], &[], 4))
                .map(|_| ()),
            "snapshot",
        );
        assert_eq!(list.ops(), std::slice::from_ref(&first));

        // A reader of the whole list leaves out what its author could not have added.
        let read = DeviceList::from_ops(
            ACCOUNT,
            LIST,
            dev(ROOT0).public.clone(),
            vec![first, add(ROOT0, B, bad, 3)],
        );
        assert_eq!(read.ops().len(), 1, "{bad:?}");
        assert_eq!(names(&read).len(), 1);
    }
}

#[test]
fn a_list_its_author_accepts_is_accepted_by_every_reader() {
    // One rule on both sides: whatever `add` takes, `insert` and `from_ops` take too.
    let longest = "\u{1F4F1}".repeat(MAX_NAME_CHARS);
    let (mut list, _) = genesis();
    for (n, name) in [(B, longest.as_str()), (C, "PC de L\u{e9}a"), (D, " ")] {
        list.add(
            &dev(ROOT0).identity,
            dev(n).public.clone(),
            name,
            at(2 + n as u64),
        )
        .unwrap();
    }
    list.rotate_root(&dev(ROOT0).identity, &dev(ROOT1).identity, at(100))
        .unwrap();
    let read = DeviceList::from_ops(
        ACCOUNT,
        list.list_id(),
        dev(ROOT0).public.clone(),
        list.ops().to_vec(),
    );
    assert_eq!(read.ops(), list.ops());
    assert_eq!(names(&read), names(&list));
    assert_eq!(names(&read).len(), 4);
}

#[test]
fn names_are_limited_in_characters_not_bytes() {
    let (mut list, _) = genesis();
    // 64 two-byte characters: 128 bytes, still fine.
    let longest = "\u{e9}".repeat(MAX_NAME_CHARS);
    list.add(&dev(ROOT0).identity, dev(B).public.clone(), &longest, at(2))
        .unwrap();
    assert_eq!(names(&list)[&dev(B).id], longest);

    let too_long = "\u{e9}".repeat(MAX_NAME_CHARS + 1);
    assert!(matches!(
        list.insert(add(ROOT0, C, &too_long, 3)),
        Err(CoreError::Malformed(_))
    ));
    assert!(matches!(
        list.add(
            &dev(ROOT0).identity,
            dev(C).public.clone(),
            &too_long,
            at(3)
        ),
        Err(CoreError::Malformed(_))
    ));
    // ... also for the members of a snapshot.
    assert!(matches!(
        list.insert(rotate(ROOT0, ROOT1, &[(C, &too_long)], &[], 4)),
        Err(CoreError::Malformed(_))
    ));
    assert!(!list.is_authorized(&dev(C).id));
    assert_eq!(list.ops().len(), 2);
}

#[test]
fn malformed_device_records_are_rejected() {
    let (mut list, _) = genesis();
    let mut broken = dev(B).public.clone();
    broken.mlkem768_ek.pop();
    let mut too_long_key = dev(B).public.clone();
    too_long_key.mldsa65_vk.push(0);

    for device in [broken, too_long_key] {
        let op = sign(
            ROOT0,
            DeviceOp::Add {
                device: device.clone(),
                name: "b".into(),
            },
            2,
        );
        assert!(matches!(list.insert(op), Err(CoreError::Malformed(_))));
        // A broken record in a snapshot, or as the new root, as well.
        let op = sign(
            ROOT0,
            DeviceOp::RotateRoot {
                new_root: dev(ROOT1).public.clone(),
                members: vec![(device.clone(), "b".into())],
                revoked: vec![],
            },
            2,
        );
        assert!(matches!(list.insert(op), Err(CoreError::Malformed(_))));
        let op = sign(
            ROOT0,
            DeviceOp::RotateRoot {
                new_root: device,
                members: vec![],
                revoked: vec![],
            },
            2,
        );
        assert!(matches!(list.insert(op), Err(CoreError::Malformed(_))));
    }
    assert_eq!(list.ops().len(), 1);
}

#[test]
fn a_rotation_must_name_another_root() {
    let (mut list, _) = genesis();
    // It is the format that says so (a rotation to oneself is malformed on its
    // own, whatever the list), not the refusal of a loop.
    let op = rotate(ROOT0, ROOT0, &[(G, "genesis")], &[], 2);
    assert_eq!(
        list.insert(op.clone()),
        Err(CoreError::Malformed(
            "a root rotation must name another root".into()
        ))
    );
    assert!(rebuilt(&[op]).ops().is_empty());
    // The format is judged last: a stranger's rotation to itself is merely
    // unauthorized (and so is anybody's who is not a root).
    let strangers = rotate(S, S, &[], &[], 3);
    assert_eq!(list.insert(strangers), Err(CoreError::Unauthorized));
    assert_eq!(list.ops().len(), 1);
}

#[test]
fn snapshots_are_bounded() {
    // Exactly the limit is fine; one more is refused. Revoked ids first (cheap).
    let revoked_ids = |count: usize| -> Vec<DeviceId> {
        (0..count)
            .map(|i| {
                let mut bytes = [0u8; 16];
                bytes[..8].copy_from_slice(&(i as u64).to_be_bytes());
                DeviceId(bytes)
            })
            .collect()
    };
    let snapshot = |members: usize, revoked: usize, wall_ms: u64| {
        sign(
            ROOT0,
            DeviceOp::RotateRoot {
                new_root: dev(ROOT1).public.clone(),
                members: (0..members)
                    .map(|_| (dev(B).public.clone(), "b".to_owned()))
                    .collect(),
                revoked: revoked_ids(revoked),
            },
            wall_ms,
        )
    };

    let mut list = empty_list();
    assert!(matches!(
        list.insert(snapshot(0, MAX_SNAPSHOT_ENTRIES + 1, 1)),
        Err(CoreError::Malformed(_))
    ));
    assert!(matches!(
        list.insert(snapshot(MAX_SNAPSHOT_ENTRIES + 1, 0, 2)),
        Err(CoreError::Malformed(_))
    ));
    assert!(list.ops().is_empty());

    list.insert(snapshot(MAX_SNAPSHOT_ENTRIES, MAX_SNAPSHOT_ENTRIES, 3))
        .unwrap();
    assert_eq!(list.current_root(), Some(&dev(ROOT1).public));
    // The repeated member counts once.
    assert_eq!(authorized(&list), ids(&[B]));
}

#[test]
fn rotate_root_refuses_a_snapshot_over_the_limit() {
    // More revoked ids than a snapshot may carry: rotating fails closed (the
    // user starts a new list) rather than dropping revocations.
    let revoked_ids = |count: usize| -> Vec<DeviceId> {
        (0..count)
            .map(|i| {
                let mut bytes = [0u8; 16];
                bytes[..8].copy_from_slice(&(i as u64).to_be_bytes());
                DeviceId(bytes)
            })
            .collect()
    };
    // ROOT0 hands over to ROOT1 with a snapshot that is exactly full ...
    let full = sign(
        ROOT0,
        DeviceOp::RotateRoot {
            new_root: dev(ROOT1).public.clone(),
            members: vec![],
            revoked: revoked_ids(MAX_SNAPSHOT_ENTRIES),
        },
        1,
    );
    let mut list = built(&[full]);
    assert_eq!(list.current_root(), Some(&dev(ROOT1).public));
    // ... ROOT1 revokes one more device, and cannot rotate any more.
    list.revoke(&dev(ROOT1).identity, dev(B).id, at(2)).unwrap();
    assert!(matches!(
        list.rotate_root(&dev(ROOT1).identity, &dev(ROOT2).identity, at(3)),
        Err(CoreError::Malformed(_))
    ));
    assert_eq!(list.current_root(), Some(&dev(ROOT1).public));
    assert_eq!(list.status(), ListStatus::Ok);
}

// ---------------------------------------------------------------------------
// Rotating the root
// ---------------------------------------------------------------------------

#[test]
fn rotate_root_carries_membership() {
    let root0 = &dev(ROOT0).identity;
    let root1 = &dev(ROOT1).identity;
    let (mut list, _) = genesis();
    list.add(root0, dev(B).public.clone(), "phone", at(2))
        .unwrap();
    list.add(root0, dev(C).public.clone(), "tablet", at(3))
        .unwrap();
    list.revoke(root0, dev(C).id, at(4)).unwrap();

    let rotation = list.rotate_root(root0, root1, at(5)).unwrap();
    assert_eq!(rotation.signer, dev(ROOT0).public);
    match &rotation.op {
        DeviceOp::RotateRoot {
            new_root,
            members,
            revoked,
        } => {
            assert_eq!(new_root, &dev(ROOT1).public);
            let carried: BTreeMap<DeviceId, String> = members
                .iter()
                .map(|(public, name)| (public.id(), name.clone()))
                .collect();
            assert_eq!(
                carried,
                BTreeMap::from([
                    (dev(G).id, "genesis".to_owned()),
                    (dev(B).id, "phone".to_owned())
                ])
            );
            assert_eq!(revoked, &vec![dev(C).id]);
        }
        other => panic!("not a rotation: {other:?}"),
    }
    assert_eq!(list.status(), ListStatus::Ok);
    assert_eq!(list.current_root(), Some(&dev(ROOT1).public));
    assert_eq!(list.pinned_root(), &dev(ROOT0).public);
    assert_eq!(authorized(&list), ids(&[G, B]));
    assert_eq!(names(&list)[&dev(B).id], "phone");

    // The revocation of C survived: the new root cannot bring C back.
    list.add(root1, dev(C).public.clone(), "again", at(6))
        .unwrap();
    assert!(!list.is_authorized(&dev(C).id));
    // The new root works.
    list.add(root1, dev(D).public.clone(), "desktop", at(7))
        .unwrap();
    list.revoke(root1, dev(B).id, at(8)).unwrap();
    assert_eq!(authorized(&list), ids(&[G, D]));

    // A second rotation carries both revocations.
    let root2 = &dev(ROOT2).identity;
    list.rotate_root(root1, root2, at(9)).unwrap();
    assert_eq!(list.current_root(), Some(&dev(ROOT2).public));
    assert_eq!(authorized(&list), ids(&[G, D]));
    list.add(root2, dev(B).public.clone(), "back?", at(10))
        .unwrap();
    list.add(root2, dev(C).public.clone(), "back?", at(11))
        .unwrap();
    assert_eq!(authorized(&list), ids(&[G, D]));

    // Another device that has the log (in any order) gets the same list.
    let log: Vec<SignedDeviceOp> = list.ops().to_vec();
    for order in some_orders(&log) {
        assert_eq!(summary(&rebuilt(&order)), summary(&list));
    }
    assert_eq!(summary(&offered_until_stable(&log)), summary(&list));
}

#[test]
fn rotate_root_checks_who_signs_and_what_it_names() {
    let root0 = &dev(ROOT0).identity;
    let root1 = &dev(ROOT1).identity;
    let (mut list, _) = genesis();
    let before = summary(&list);

    // `old` must be the current root.
    assert_eq!(
        list.rotate_root(root1, &dev(ROOT2).identity, at(2)),
        Err(CoreError::Unauthorized)
    );
    assert_eq!(
        list.rotate_root(&dev(G).identity, &dev(ROOT2).identity, at(2)),
        Err(CoreError::Unauthorized)
    );
    // `new` must be a root that was never used: not `old`...
    assert!(matches!(
        list.rotate_root(root0, root0, at(2)),
        Err(CoreError::Malformed(_))
    ));
    assert_eq!(summary(&list), before);

    list.rotate_root(root0, root1, at(3)).unwrap();
    // ... and not an older one, which would close the chain into a cycle.
    assert!(matches!(
        list.rotate_root(root1, root0, at(4)),
        Err(CoreError::Malformed(_))
    ));
    // The retired root cannot rotate again (that would be a fork).
    assert_eq!(
        list.rotate_root(root0, &dev(ROOT2).identity, at(4)),
        Err(CoreError::Unauthorized)
    );
    assert_eq!(list.status(), ListStatus::Ok);
    assert_eq!(list.current_root(), Some(&dev(ROOT1).public));
}

#[test]
fn helpers_refuse_a_root_that_is_not_current() {
    let root0 = &dev(ROOT0).identity;
    let root1 = &dev(ROOT1).identity;
    let (mut list, _) = genesis();
    // Before the rotation, ROOT1 is nobody.
    assert_eq!(
        list.add(root1, dev(B).public.clone(), "b", at(2)),
        Err(CoreError::Unauthorized)
    );
    assert_eq!(
        list.revoke(root1, dev(G).id, at(2)),
        Err(CoreError::Unauthorized)
    );
    list.rotate_root(root0, root1, at(3)).unwrap();
    // After it, ROOT0 is retired.
    assert_eq!(
        list.add(root0, dev(B).public.clone(), "b", at(4)),
        Err(CoreError::Unauthorized)
    );
    assert_eq!(
        list.revoke(root0, dev(G).id, at(4)),
        Err(CoreError::Unauthorized)
    );
    assert_eq!(authorized(&list), ids(&[G]));
    assert_eq!(list.ops().len(), 2);
}

#[test]
fn adds_by_a_retired_root_are_ignored_after_rotation() {
    // The old password leaks, or a device that had not seen the rotation yet
    // still signs with the old root. Whatever the timestamp, an `Add` of it
    // authorizes nobody once the rotation is in the log.
    let log = vec![
        add(ROOT0, G, "genesis", 10),
        add(ROOT0, B, "b", 20),
        rotate(ROOT0, ROOT1, &[(G, "genesis"), (B, "b")], &[], 30),
        add(ROOT1, C, "c", 40),
    ];
    let want = ids(&[G, B, C]);
    assert_members_in_every_order(&log, &want);

    let backdated = [
        add(ROOT0, E, "backdated", 5),        // before everything
        add(ROOT0, E, "before rotation", 29), // just before the rotation
        add(ROOT0, E, "after rotation", 100), // after it
        add(ROOT0, G, "renamed", 5),          // a rename attempt
    ];
    for attack in &backdated {
        let mut all = log.clone();
        all.push(attack.clone());
        assert_members_in_every_order(&all, &want);
        // Offered one by one to a list that has the rotation: stored, ignored.
        let mut list = built(&log);
        list.insert(attack.clone()).unwrap();
        assert_eq!(authorized(&list), want);
        assert_eq!(names(&list)[&dev(G).id], "genesis");
        assert_eq!(list.current_root(), Some(&dev(ROOT1).public));
    }
    let mut all = log.clone();
    all.extend(backdated);
    assert_members_in_every_order(&all, &want);
}

#[test]
fn a_retired_root_can_still_revoke_and_only_revoke() {
    // A `Revoke` counts whichever root of the chain signed it: revoking is
    // fail-safe (it locks a device out, never in), and a revocation that a
    // rotation did not know of must not be lost.
    let log = vec![
        add(ROOT0, G, "genesis", 10),
        add(ROOT0, B, "b", 20),
        rotate(ROOT0, ROOT1, &[(G, "genesis"), (B, "b")], &[], 30),
        add(ROOT1, C, "c", 40),
    ];
    for (revoked, wall_ms) in [(G, 5), (G, 100), (B, 25), (C, 35)] {
        let mut all = log.clone();
        all.push(revoke(ROOT0, revoked, wall_ms));
        let want: BTreeSet<DeviceId> = ids(&[G, B, C])
            .difference(&ids(&[revoked]))
            .copied()
            .collect();
        assert_members_in_every_order(&all, &want);
        // One by one, to a list that already has the rotation.
        let mut list = built(&log);
        list.insert(all[4].clone()).unwrap();
        assert_eq!(authorized(&list), want);
        // The current root cannot bring it back.
        list.add(
            &dev(ROOT1).identity,
            dev(revoked).public.clone(),
            "again",
            at(200),
        )
        .unwrap();
        assert_eq!(authorized(&list), want);
    }
    // ... but it cannot add anybody, with the same operations.
    let mut all = log.clone();
    all.push(revoke(ROOT0, B, 100));
    all.push(add(ROOT0, E, "evil", 101));
    assert_members_in_every_order(&all, &ids(&[G, C]));
}

#[test]
fn a_retired_root_cannot_undo_a_revocation_either() {
    let log = vec![
        add(ROOT0, G, "genesis", 1),
        add(ROOT0, B, "b", 2),
        revoke(ROOT0, B, 3),
        rotate(ROOT0, ROOT1, &[(G, "genesis")], &[B], 4),
    ];
    let mut all = log.clone();
    all.push(add(ROOT0, B, "b", 5));
    all.push(add(ROOT1, B, "b", 6));
    assert_members_in_every_order(&all, &ids(&[G]));
}

// ---------------------------------------------------------------------------
// Revocations are permanent across rotations
// ---------------------------------------------------------------------------

#[test]
fn a_withheld_revoke_is_not_lost_when_the_root_rotates_elsewhere() {
    // The review's attack: the relay withholds a `Revoke` of a stolen device
    // from the device that rotates the root, so the snapshot of the rotation
    // still lists it as a member. Once everything is delivered, everywhere, the
    // stolen device must be out, not back in for good.
    let root0 = &dev(ROOT0).identity;
    let root1 = &dev(ROOT1).identity;
    let (mut x, add_g) = genesis();
    let add_s = x
        .add(root0, dev(B).public.clone(), "stolen", at(2))
        .unwrap();
    // Device X revokes the stolen device.
    let revocation = x.revoke(root0, dev(B).id, at(3)).unwrap();
    assert!(!x.is_authorized(&dev(B).id));
    // Device Y never got the revocation, and rotates the root.
    let mut y = rebuilt(&[add_g.clone(), add_s.clone()]);
    let rotation = y.rotate_root(root0, root1, at(4)).unwrap();
    assert!(y.is_authorized(&dev(B).id), "Y cannot know better yet");

    // Everything delivered, in any order.
    let all = [add_g, add_s, revocation.clone(), rotation.clone()];
    assert_members_in_every_order(&all, &ids(&[G]));
    for order in permutations(&all) {
        assert_eq!(rebuilt(&order).current_root(), Some(&dev(ROOT1).public));
    }
    // One by one: X receives the rotation, Y the revocation.
    x.insert(rotation).unwrap();
    assert_eq!(authorized(&x), ids(&[G]));
    y.insert(revocation).unwrap();
    assert_eq!(authorized(&y), ids(&[G]));
    assert_eq!(summary(&x), summary(&y));
    assert_eq!(summary(&offered_until_stable(x.ops())), summary(&x));

    // The new root cannot bring it back, and carries the revocation on.
    x.add(root1, dev(B).public.clone(), "again", at(5)).unwrap();
    assert!(!x.is_authorized(&dev(B).id));
    let handover = x.rotate_root(root1, &dev(ROOT2).identity, at(6)).unwrap();
    match &handover.op {
        DeviceOp::RotateRoot { revoked, .. } => assert_eq!(revoked, &vec![dev(B).id]),
        other => panic!("not a rotation: {other:?}"),
    }
    assert_eq!(authorized(&x), ids(&[G]));
}

#[test]
fn revocations_survive_every_rotation_of_a_long_chain() {
    // Each rotation is made by a device that has not seen the revocations of
    // the epoch before: its snapshot lists the revoked devices as members.
    let log = vec![
        add(ROOT0, G, "g", 1),
        add(ROOT0, B, "b", 2),
        revoke(ROOT0, B, 3),
        rotate(ROOT0, ROOT1, &[(G, "g"), (B, "b")], &[], 4),
        add(ROOT1, C, "c", 5),
        revoke(ROOT1, C, 6),
        rotate(ROOT1, ROOT2, &[(G, "g"), (B, "b"), (C, "c")], &[], 7),
        add(ROOT2, D, "d", 8),
        add(ROOT2, B, "b again", 9),
    ];
    assert_members_in_every_order(&log, &ids(&[G, D]));
    for order in some_orders(&log) {
        assert_eq!(rebuilt(&order).current_root(), Some(&dev(ROOT2).public));
    }
    // Without the last epoch's operations, the same through the first two.
    assert_members_in_every_order(&log[..6], &ids(&[G]));
}

// ---------------------------------------------------------------------------
// The list identity
// ---------------------------------------------------------------------------

#[test]
fn operations_of_another_list_are_refused() {
    let good = add(ROOT0, B, "b", 2);
    let elsewhere = sign_op(
        &dev(ROOT0).identity,
        ACCOUNT,
        OTHER_LIST,
        DeviceOp::Add {
            device: dev(B).public.clone(),
            name: "b".into(),
        },
        at(2),
    );
    // Same account, same root, same everything else: another list.
    assert_ne!(good.list_id, elsewhere.list_id);
    assert_ne!(good.sig, elsewhere.sig);
    let (mut list, _) = genesis();
    assert!(matches!(
        list.insert(elsewhere.clone()),
        Err(CoreError::Malformed(_))
    ));
    assert_eq!(list.ops().len(), 1);
    let loaded = rebuilt(&[elsewhere.clone(), good.clone()]);
    assert_eq!(authorized(&loaded), ids(&[B]));
    assert_eq!(loaded.ops().len(), 1);

    // The identity is part of the signature: an operation that is relabelled
    // for another list does not verify there.
    let mut relabelled = good;
    relabelled.list_id = OTHER_LIST;
    let mut other = DeviceList::new(ACCOUNT, OTHER_LIST, pinned());
    assert_eq!(other.insert(relabelled), Err(CoreError::InvalidSignature));
    assert!(other.insert(elsewhere).is_ok());
}

#[test]
fn new_genesis_does_not_inherit_old_ops() {
    // The review's attack: the old list is compromised (the old password
    // leaked, and somebody forked it); the user starts again, pinning the root
    // they hold now. The relay replays the operations of the old list into the
    // new one: with the same account and the same root they would verify, and
    // bring back the devices of the old list. The list identity stops them.
    let root0 = &dev(ROOT0).identity;
    let root1 = &dev(ROOT1).identity;
    let (mut old, add_g) = genesis();
    let rotation = old.rotate_root(root0, root1, at(2)).unwrap();
    let add_d = old.add(root1, dev(D).public.clone(), "d", at(3)).unwrap();
    let fork = rotate(ROOT0, ROOT2, &[], &[], 4);
    old.insert(fork.clone()).unwrap();
    assert_compromised(&old);

    // A new genesis, under ROOT1 (a root of the old chain), with its own list.
    let (mut fresh, fresh_add) =
        DeviceList::genesis(root1, ACCOUNT, dev(G).public.clone(), "g, again", at(10)).unwrap();
    assert_ne!(fresh.list_id(), old.list_id());
    let replayed = [add_g, rotation, add_d, fork];
    for op in &replayed {
        assert!(matches!(
            fresh.insert(op.clone()),
            Err(CoreError::Malformed(_))
        ));
    }
    assert_eq!(fresh.status(), ListStatus::Ok);
    assert_eq!(authorized(&fresh), ids(&[G]));
    assert!(!fresh.is_authorized(&dev(D).id));
    assert_eq!(fresh.ops(), std::slice::from_ref(&fresh_add));

    // Handed over as a batch, with the new ones, in any order: the same.
    let mut all = replayed.to_vec();
    all.push(fresh_add);
    for order in some_orders(&all) {
        let loaded = DeviceList::from_ops(ACCOUNT, fresh.list_id(), root1.public(), order);
        assert_eq!(summary(&loaded), summary(&fresh));
    }
}

// ---------------------------------------------------------------------------
// What a stranger can make a device do
// ---------------------------------------------------------------------------

#[test]
fn a_strangers_full_snapshot_is_refused_without_being_checked() {
    // The review's attack: a stranger's `RotateRoot` with a full snapshot used
    // to be format-checked, member by member (about 6 s of CPU), before anybody
    // asked who signed it. Now the signer is looked up first. The unit tests
    // of the module count the checks; this one is the end-to-end cost, with a
    // bound far below the cost of one such check (and far above the cost of
    // a lookup).
    let full = sign(
        S,
        DeviceOp::RotateRoot {
            new_root: dev(ROOT3).public.clone(),
            members: vec![(dev(B).public.clone(), "x".to_owned()); MAX_SNAPSHOT_ENTRIES],
            revoked: vec![],
        },
        1,
    );
    let mut list = empty_list();
    let started = std::time::Instant::now();
    assert_eq!(list.insert(full.clone()), Err(CoreError::Unauthorized));
    let loaded = rebuilt(&[full.clone(), full.clone(), full]);
    let spent = started.elapsed();
    assert!(loaded.ops().is_empty());
    assert!(list.ops().is_empty());
    assert!(
        spent < std::time::Duration::from_secs(2),
        "refusing four stranger snapshots took {spent:?}"
    );
}

#[test]
fn many_same_hlc_stranger_snapshots_load_fast() {
    // The review's attack, round 4: `from_ops` sorted every operation of the
    // account and list, strangers included, and on equal `hlc` rebuilt the
    // signed message of both sides of every comparison (about 4 MB for a full
    // snapshot): 32 of them took about 35 s. A stranger's operations are now
    // set aside by signer before anything is serialized. One of them claims
    // the pinned root as its signer (a forged signature), so that the
    // stranger looks like a root a rotation introduces.
    let snapshot = |i: usize| DeviceOp::RotateRoot {
        new_root: dev(ROOT3).public.clone(),
        members: vec![(dev(B).public.clone(), format!("{i}")); MAX_SNAPSHOT_ENTRIES],
        revoked: vec![],
    };
    let mut ops: Vec<SignedDeviceOp> = (0..32).map(|i| sign(S, snapshot(i), 7)).collect();
    let mut forged = sign(
        S,
        DeviceOp::RotateRoot {
            new_root: dev(S).public.clone(),
            members: vec![],
            revoked: vec![],
        },
        7,
    );
    forged.signer = pinned();
    ops.push(forged);
    let honest = vec![
        add(ROOT0, G, "genesis", 1),
        add(ROOT0, B, "b", 2),
        rotate(ROOT0, ROOT1, &[(G, "genesis"), (B, "b")], &[], 3),
        add(ROOT1, C, "c", 4),
    ];
    ops.extend(honest.iter().cloned());

    let started = std::time::Instant::now();
    let loaded = rebuilt(&ops);
    let spent = started.elapsed();
    assert_eq!(authorized(&loaded), ids(&[G, B, C]));
    assert_eq!(loaded.ops(), built(&honest).ops());
    assert!(
        spent < std::time::Duration::from_secs(3),
        "loading 32 stranger snapshots took {spent:?}"
    );
}

// ---------------------------------------------------------------------------
// A forked root
// ---------------------------------------------------------------------------

fn assert_compromised(list: &DeviceList) {
    assert_eq!(list.status(), ListStatus::Compromised);
    assert!(list.active().is_empty());
    assert_eq!(list.current_root(), None);
    for n in [G, B, C, D, E, S, ROOT0, ROOT1, ROOT2, ROOT3] {
        assert!(!list.is_authorized(&dev(n).id));
    }
}

#[test]
fn forked_root_marks_compromised() {
    let genesis_op = add(ROOT0, G, "genesis", 1);
    let to_root1 = rotate(ROOT0, ROOT1, &[(G, "genesis")], &[], 2);
    let to_root2 = rotate(ROOT0, ROOT2, &[(G, "genesis")], &[], 3);
    let log = [genesis_op, to_root1, to_root2];

    // Whatever the order, through `from_ops` ...
    for order in permutations(&log) {
        assert_compromised(&rebuilt(&order));
    }
    // ... and through `insert`, where nothing is refused (both are signed by
    // the pinned root) and the second one tips the list over.
    for order in permutations(&log) {
        let list = built(&order);
        assert_compromised(&list);
        assert_eq!(list.ops().len(), 3);
    }
    assert_compromised(&offered_until_stable(&log));

    // Before the second rotation the list is fine.
    let before_fork = built(&log[..2]);
    assert_eq!(before_fork.status(), ListStatus::Ok);
    assert_eq!(authorized(&before_fork), ids(&[G]));
}

#[test]
fn a_fork_is_a_fork_even_for_the_same_new_root() {
    // Two different rotations by one root, to the same new root: different
    // snapshots, or the same snapshot with another timestamp.
    let a = rotate(ROOT0, ROOT1, &[(G, "genesis")], &[], 2);
    let other_snapshot = rotate(ROOT0, ROOT1, &[(G, "genesis"), (B, "b")], &[], 2);
    let other_time = rotate(ROOT0, ROOT1, &[(G, "genesis")], &[], 3);
    for twin in [other_snapshot, other_time] {
        let log = [add(ROOT0, G, "genesis", 1), a.clone(), twin];
        for order in permutations(&log) {
            assert_compromised(&rebuilt(&order));
        }
    }
}

#[test]
fn the_same_rotation_twice_is_not_a_fork() {
    let rotation = rotate(ROOT0, ROOT1, &[(G, "genesis")], &[], 2);
    let log = [add(ROOT0, G, "genesis", 1), rotation.clone(), rotation];
    for order in permutations(&log) {
        let list = rebuilt(&order);
        assert_eq!(list.status(), ListStatus::Ok);
        assert_eq!(list.ops().len(), 2);
    }
    let list = built(&log);
    assert_eq!(list.status(), ListStatus::Ok);
    assert_eq!(list.current_root(), Some(&dev(ROOT1).public));
}

#[test]
fn a_fork_deeper_in_the_chain_is_found() {
    let log = [
        add(ROOT0, G, "genesis", 1),
        rotate(ROOT0, ROOT1, &[(G, "genesis")], &[], 2),
        rotate(ROOT1, ROOT2, &[(G, "genesis")], &[], 3),
        rotate(ROOT1, ROOT3, &[(G, "genesis")], &[], 4),
    ];
    for order in some_orders(&log) {
        assert_compromised(&rebuilt(&order));
    }
}

#[test]
fn a_leaked_old_password_that_rotates_after_the_user_is_a_fork() {
    // The user rotates ROOT0 to ROOT1. Later (or backdated), whoever holds the
    // old password signs another rotation from ROOT0: two heirs, a fork. It
    // fails closed: nobody is authorized until a new genesis.
    let honest = rotate(ROOT0, ROOT1, &[(G, "genesis")], &[], 10);
    let attacker = rotate(ROOT0, ROOT2, &[(G, "genesis"), (S, "evil")], &[], 5);
    let log = [add(ROOT0, G, "genesis", 1), honest, attacker];
    for order in permutations(&log) {
        let list = rebuilt(&order);
        assert_compromised(&list);
        assert!(!list.is_authorized(&dev(S).id));
    }
}

#[test]
fn rotation_cycle_marks_compromised_or_rejected() {
    // A rotation that brings back a root that already led to its signer is
    // refused (and dropped by `from_ops`): it can give no authority the chain
    // does not have, and the chain stays a line. Fail closed: nothing loops,
    // and nothing that was valid changes.
    let genesis_op = add(ROOT0, G, "genesis", 1);
    let to_root1 = rotate(ROOT0, ROOT1, &[(G, "genesis")], &[], 2);
    let back_to_root0 = rotate(ROOT1, ROOT0, &[(G, "genesis"), (S, "evil")], &[], 3);

    // `insert`: refused, not stored, nothing changes.
    let mut list = built(&[genesis_op.clone(), to_root1.clone()]);
    let before = summary(&list);
    assert!(matches!(
        list.insert(back_to_root0.clone()),
        Err(CoreError::Malformed(_))
    ));
    assert!(!list.ops().contains(&back_to_root0));
    assert_eq!(summary(&list), before);
    assert_eq!(list.status(), ListStatus::Ok);
    assert_eq!(list.current_root(), Some(&dev(ROOT1).public));
    assert!(!list.is_authorized(&dev(S).id));
    // ... also when it is offered by the helper's counterpart: the current
    // root cannot name an old root as its heir.
    assert!(matches!(
        list.rotate_root(&dev(ROOT1).identity, &dev(ROOT0).identity, at(4)),
        Err(CoreError::Malformed(_))
    ));
    // The old root is still retired.
    assert_eq!(
        list.add(&dev(ROOT0).identity, dev(S).public.clone(), "evil", at(5)),
        Err(CoreError::Unauthorized)
    );

    // `from_ops`, in every order: the cycle edge is dropped. The rest stands.
    let log = [genesis_op, to_root1, back_to_root0];
    for order in permutations(&log) {
        let list = rebuilt(&order);
        assert_eq!(list.status(), ListStatus::Ok);
        assert_eq!(list.current_root(), Some(&dev(ROOT1).public));
        assert_eq!(authorized(&list), ids(&[G]));
        assert_eq!(list.ops().len(), 2);
    }
    // Offered again and again, in every order: the same.
    for order in permutations(&log) {
        let list = offered_until_stable(&order);
        assert_eq!(list.status(), ListStatus::Ok);
        assert_eq!(list.current_root(), Some(&dev(ROOT1).public));
        assert_eq!(list.ops().len(), 2);
    }

    // A loop further down: ROOT0 -> ROOT1 -> ROOT2 -> ROOT1, and ROOT2 -> ROOT0.
    let line = [
        rotate(ROOT0, ROOT1, &[(G, "genesis")], &[], 2),
        rotate(ROOT1, ROOT2, &[(G, "genesis")], &[], 3),
    ];
    for closing in [
        rotate(ROOT2, ROOT1, &[(G, "genesis")], &[], 1),
        rotate(ROOT2, ROOT0, &[(G, "genesis")], &[], 4),
    ] {
        let log = [line[0].clone(), line[1].clone(), closing.clone()];
        for order in permutations(&log) {
            let list = rebuilt(&order);
            assert_eq!(list.status(), ListStatus::Ok);
            assert_eq!(list.current_root(), Some(&dev(ROOT2).public));
            assert_eq!(list.ops().len(), 2);
        }
        let mut list = built(&line);
        assert!(matches!(list.insert(closing), Err(CoreError::Malformed(_))));
    }

    // A cycle edge in a list that is forked anyway: Compromised, whatever the
    // order (the cycle edge itself is not what decides).
    let forked = [
        rotate(ROOT0, ROOT1, &[], &[], 1),
        rotate(ROOT0, ROOT2, &[], &[], 2),
        rotate(ROOT1, ROOT0, &[], &[], 3),
        rotate(ROOT2, ROOT1, &[], &[], 4),
    ];
    for order in some_orders(&forked) {
        assert_compromised(&rebuilt(&order));
    }
    for order in permutations(&forked) {
        assert_compromised(&offered_until_stable(&order));
    }
}

#[test]
fn an_old_root_cannot_fork_by_naming_an_older_one_but_can_by_naming_a_new_one() {
    // ROOT0 -> ROOT1 -> ROOT2. Whoever holds the retired ROOT1:
    // - naming ROOT0 (a cycle) is refused, so it changes nothing;
    // - naming ROOT2 again with another snapshot is a fork (both are stored,
    //   whichever arrives first), and so is naming a new root.
    let log = [
        add(ROOT0, G, "genesis", 1),
        rotate(ROOT0, ROOT1, &[(G, "genesis")], &[], 2),
        rotate(ROOT1, ROOT2, &[(G, "genesis")], &[], 3),
    ];
    let mut list = built(&log);
    assert!(matches!(
        list.insert(rotate(ROOT1, ROOT0, &[(S, "evil")], &[], 4)),
        Err(CoreError::Malformed(_))
    ));
    assert_eq!(list.status(), ListStatus::Ok);

    for heir in [ROOT2, ROOT3] {
        let attack = rotate(ROOT1, heir, &[(G, "genesis"), (S, "evil")], &[], 4);
        let mut all = log.to_vec();
        all.push(attack.clone());
        for order in some_orders(&all) {
            assert_compromised(&rebuilt(&order));
        }
        // The attacker's rotation first, then the real one: same.
        let mut first = built(&log[..2]);
        first.insert(attack.clone()).unwrap();
        first.insert(log[2].clone()).unwrap();
        assert_compromised(&first);
        let mut second = built(&log);
        second.insert(attack).unwrap();
        assert_compromised(&second);
    }
}

#[test]
fn a_compromised_list_stays_compromised_and_refuses_changes() {
    let log = [
        add(ROOT0, G, "genesis", 1),
        rotate(ROOT0, ROOT1, &[(G, "genesis")], &[], 2),
        rotate(ROOT0, ROOT2, &[(G, "genesis")], &[], 3),
    ];
    let mut list = built(&log);
    assert_compromised(&list);

    // More ops of the chain's roots are stored (they are valid) but change nothing.
    list.insert(add(ROOT1, B, "b", 4)).unwrap();
    list.insert(add(ROOT2, C, "c", 5)).unwrap();
    assert_compromised(&list);
    // Nothing can be signed through the helpers: there is no current root.
    for root in [ROOT0, ROOT1, ROOT2] {
        let root = &dev(root).identity;
        assert_eq!(
            list.add(root, dev(D).public.clone(), "d", at(6)),
            Err(CoreError::Unauthorized)
        );
        assert_eq!(
            list.revoke(root, dev(G).id, at(6)),
            Err(CoreError::Unauthorized)
        );
        assert_eq!(
            list.rotate_root(root, &dev(ROOT3).identity, at(6)),
            Err(CoreError::Unauthorized)
        );
    }
    // A stranger is still refused.
    assert_eq!(list.insert(add(S, D, "d", 7)), Err(CoreError::Unauthorized));
}

// ---------------------------------------------------------------------------
// Arrival order
// ---------------------------------------------------------------------------

#[test]
fn out_of_order_batch_from_ops() {
    let genesis_op = add(ROOT0, G, "genesis", 1);
    let rotation = rotate(ROOT0, ROOT1, &[(G, "genesis")], &[], 2);
    let by_new_root = add(ROOT1, D, "desktop", 3);

    // `insert`: the op of the new root first is refused, and is accepted when
    // offered again after the rotation.
    let mut list = empty_list();
    assert_eq!(
        list.insert(by_new_root.clone()),
        Err(CoreError::Unauthorized)
    );
    assert!(list.ops().is_empty());
    list.insert(genesis_op.clone()).unwrap();
    assert_eq!(
        list.insert(by_new_root.clone()),
        Err(CoreError::Unauthorized)
    );
    list.insert(rotation.clone()).unwrap();
    list.insert(by_new_root.clone()).unwrap();
    assert_eq!(authorized(&list), ids(&[G, D]));
    assert_eq!(list.current_root(), Some(&dev(ROOT1).public));

    // `from_ops` applies it in any order.
    let log = [genesis_op, rotation, by_new_root];
    for order in permutations(&log) {
        let list = rebuilt(&order);
        assert_eq!(authorized(&list), ids(&[G, D]));
        assert_eq!(list.ops().len(), 3);
    }
}

#[test]
fn out_of_order_batch_over_two_rotations() {
    let log = [
        add(ROOT0, G, "genesis", 1),
        rotate(ROOT0, ROOT1, &[(G, "genesis")], &[], 2),
        rotate(ROOT1, ROOT2, &[(G, "genesis"), (B, "b")], &[], 3),
        add(ROOT2, D, "desktop", 4),
    ];
    for order in permutations(&log) {
        let list = rebuilt(&order);
        assert_eq!(list.current_root(), Some(&dev(ROOT2).public));
        // B is in the snapshot of the second rotation, whatever ROOT1 did.
        assert_eq!(authorized(&list), ids(&[G, B, D]));
        assert_eq!(list.ops().len(), 4);
    }
    // Without the first rotation, the later ops have no authority.
    let broken_chain = [log[0].clone(), log[2].clone(), log[3].clone()];
    for order in permutations(&broken_chain) {
        let list = rebuilt(&order);
        assert_eq!(list.current_root(), Some(&dev(ROOT0).public));
        assert_eq!(authorized(&list), ids(&[G]));
        assert_eq!(list.ops().len(), 1);
    }
}

#[test]
fn the_first_add_of_an_id_wins_the_name() {
    let log = [
        add(ROOT0, G, "genesis", 1),
        add(ROOT0, B, "first", 5),
        add(ROOT0, B, "second", 9),
    ];
    for order in permutations(&log) {
        let list = rebuilt(&order);
        assert_eq!(names(&list)[&dev(B).id], "first");
        assert_eq!(list.active().len(), 2);
    }
    // A snapshot comes before any Add of the new epoch.
    let log = [
        add(ROOT0, G, "genesis", 1),
        rotate(ROOT0, ROOT1, &[(G, "genesis"), (B, "snapshot")], &[], 2),
        add(ROOT1, B, "again", 3),
        add(ROOT1, B, "and again", 0),
    ];
    for order in permutations(&log) {
        assert_eq!(names(&rebuilt(&order))[&dev(B).id], "snapshot");
    }
}

#[test]
fn a_snapshot_is_read_as_given() {
    // A duplicate member counts once (first listed wins); an id that is in
    // `revoked` is not a member whatever `members` says.
    let log = [rotate(
        ROOT0,
        ROOT1,
        &[(G, "first"), (G, "second"), (B, "revoked anyway")],
        &[B],
        1,
    )];
    let list = rebuilt(&log);
    assert_eq!(authorized(&list), ids(&[G]));
    assert_eq!(names(&list)[&dev(G).id], "first");
}

#[test]
fn from_ops_drops_junk_and_keeps_the_rest() {
    let mut empty_signature = add(ROOT0, E, "e", 9);
    empty_signature.sig.ed25519.clear();
    let mut broken_device = dev(B).public.clone();
    broken_device.mlkem768_ek.clear();
    let junk = vec![
        add(S, B, "stranger", 1),
        empty_signature,
        sign_op(
            &dev(ROOT0).identity,
            OTHER_ACCOUNT,
            LIST,
            DeviceOp::Revoke { device: dev(G).id },
            at(3),
        ),
        sign(
            ROOT0,
            DeviceOp::Add {
                device: broken_device,
                name: "broken".into(),
            },
            4,
        ),
        sign(
            ROOT0,
            DeviceOp::Add {
                device: dev(B).public.clone(),
                name: "x".repeat(65),
            },
            5,
        ),
        revoke(S, G, 6),
        rotate(S, ROOT3, &[], &[], 7),
    ];
    let good = [add(ROOT0, G, "genesis", 10), add(ROOT0, C, "c", 11)];
    for order in some_orders(&[junk.clone(), vec![good[0].clone()], vec![good[1].clone()]]) {
        let flat: Vec<SignedDeviceOp> = order.into_iter().flatten().collect();
        let list = rebuilt(&flat);
        assert_eq!(authorized(&list), ids(&[G, C]));
        assert_eq!(list.ops().len(), 2);
    }
    // Nothing at all.
    let list = rebuilt(&[]);
    assert!(list.active().is_empty());
    assert_eq!(list.status(), ListStatus::Ok);
}

// ---------------------------------------------------------------------------
// Bounds
// ---------------------------------------------------------------------------

// The mechanics of the limit (the operation over it compromises the list, and a
// batch over it does too, in any order) are tested in the unit tests of the
// module with a small limit: signing 4096 operations takes minutes. This test
// goes through the real limit once.
#[test]
#[ignore = "signs 4101 operations: about ten minutes; run with --ignored"]
fn device_list_over_the_real_limit_is_compromised() {
    let crowd: Vec<SignedDeviceOp> = (0..(MAX_DEVICE_OPS + 5) as u64)
        .map(|i| add(ROOT0, B, "b", i))
        .collect();
    // Exactly the limit is a list like any other.
    let mut list = rebuilt(&crowd[..MAX_DEVICE_OPS]);
    assert_eq!(list.ops().len(), MAX_DEVICE_OPS);
    assert_eq!(list.status(), ListStatus::Ok);
    assert!(list.is_authorized(&dev(B).id));

    // One more is stored, and compromises the list (it fails closed).
    list.insert(crowd[MAX_DEVICE_OPS].clone()).unwrap();
    assert_eq!(list.ops().len(), MAX_DEVICE_OPS + 1);
    assert_compromised(&list);
    // After that nothing new is stored; what is stored can be offered again.
    assert_eq!(
        list.insert(crowd[MAX_DEVICE_OPS + 1].clone()),
        Err(CoreError::Malformed("device list full".into()))
    );
    list.insert(crowd[0].clone()).unwrap();
    assert_eq!(list.ops().len(), MAX_DEVICE_OPS + 1);

    // A batch over the limit is compromised the same way in any order, and
    // keeps the same operations.
    let forward = rebuilt(&crowd);
    let mut reversed = crowd.clone();
    reversed.reverse();
    let backward = rebuilt(&reversed);
    assert_compromised(&forward);
    assert_eq!(forward.ops().len(), MAX_DEVICE_OPS + 1);
    assert!(forward.ops() == backward.ops());
    assert!(forward.ops() == list.ops());
}

// ---------------------------------------------------------------------------
// JSON
// ---------------------------------------------------------------------------

fn json_text<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap()
}

#[test]
fn an_unknown_operation_fails_only_the_record_that_holds_it() {
    // What a newer version could write: an operation this one has never heard of.
    let known = add(ROOT0, B, "b", 2);
    let mut unknown = serde_json::to_value(&known).unwrap();
    unknown["op"] = serde_json::json!({ "Rename": { "name": "x" } });
    let records = [
        serde_json::to_string(&add(ROOT0, G, "g", 1)).unwrap(),
        unknown.to_string(),
        serde_json::to_string(&known).unwrap(),
    ];

    // Parsed as one array, the whole batch is lost: the sync layer must not do this.
    let batch = format!("[{}]", records.join(","));
    assert!(serde_json::from_str::<Vec<SignedDeviceOp>>(&batch).is_err());

    // Parsed one by one, only that record is.
    let read: Vec<SignedDeviceOp> = records
        .iter()
        .filter_map(|record| serde_json::from_str(record).ok())
        .collect();
    assert_eq!(read.len(), 2);
    assert_eq!(authorized(&rebuilt(&read)), [dev(G).id, dev(B).id].into());
}

#[test]
fn a_field_added_to_an_operation_breaks_its_signature() {
    // Signed by a version that has one more field, over the text it writes.
    let op = add(ROOT0, B, "b", 2);
    let received = |op_text: &str| -> SignedDeviceOp {
        let part = |name: &str| serde_json::to_value(&op).unwrap()[name].to_string();
        let message = format!(
            "sanctum/v2/devop[{},{},{op_text},{},{}]",
            part("account_id"),
            part("list_id"),
            json_text(&op.hlc),
            json_text(&op.signer),
        );
        let sig = dev(ROOT0).identity.sign(message.as_bytes());
        let record = format!(
            r#"{{"account_id":{},"list_id":{},"op":{op_text},"hlc":{},"signer":{},"sig":{}}}"#,
            part("account_id"),
            part("list_id"),
            json_text(&op.hlc),
            json_text(&op.signer),
            json_text(&sig),
        );
        serde_json::from_str(&record).unwrap()
    };
    let known = json_text(&op.op);
    let newer = known.replace(r#""name":"b""#, r#""name":"b","colour":"red""#);
    assert_ne!(known, newer);

    let (mut list, _) = genesis();
    assert_eq!(
        list.insert(received(&newer)),
        Err(CoreError::InvalidSignature)
    );
    // The same, without the field, is genuine.
    list.insert(received(&known)).unwrap();
}

#[test]
fn signed_ops_survive_json_and_still_verify() {
    let mut list = empty_list();
    let ops = vec![
        add(ROOT0, G, "t\u{e9}l\u{e9}phone \"perso\" \\ \u{1f511}", 1),
        add(ROOT0, B, "b", 2),
        revoke(ROOT0, B, 3),
        rotate(
            ROOT0,
            ROOT1,
            &[(G, "t\u{e9}l\u{e9}phone \"perso\" \\ \u{1f511}")],
            &[B],
            4,
        ),
        add(ROOT1, D, "d", 5),
    ];
    for op in &ops {
        list.insert(op.clone()).unwrap();
    }
    let json = serde_json::to_string(list.ops()).unwrap();
    let parsed: Vec<SignedDeviceOp> = serde_json::from_str(&json).unwrap();
    assert!(parsed == list.ops());

    // A device that only has the JSON (and the pinned root) rebuilds the list:
    // the signatures still verify over the rebuilt bytes.
    let loaded = rebuilt(&parsed);
    assert_eq!(summary(&loaded), summary(&list));
    assert_eq!(loaded.ops().len(), ops.len());
    assert_eq!(authorized(&loaded), ids(&[G, D]));
}

// ---------------------------------------------------------------------------
// With the account: the master password is the root
// ---------------------------------------------------------------------------

const PASSWORD: &str = "correct horse battery staple";

#[test]
fn changing_the_master_password_rotates_the_root() {
    let kdf = KdfParams::MIN;
    let (bundle, acc) = create_account(PASSWORD, kdf).unwrap();
    let root0 = devlist_root(PASSWORD, &bundle).unwrap();
    let (mut list, _) = DeviceList::genesis(
        &root0,
        bundle.account_id,
        dev(G).public.clone(),
        "genesis",
        at(1),
    )
    .unwrap();
    list.add(&root0, dev(B).public.clone(), "phone", at(2))
        .unwrap();

    // The user changes the master password: new salt, new root.
    let (new_bundle, _new_acc) =
        change_password(&acc, &bundle, PASSWORD, "another password", kdf).unwrap();
    let root1 = devlist_root("another password", &new_bundle).unwrap();
    list.rotate_root(&root0, &root1, at(3)).unwrap();
    assert_eq!(list.current_root(), Some(&root1.public()));
    assert_eq!(authorized(&list), ids(&[G, B]));

    // The new password works, the old one is retired: a leaked old password
    // (signing whatever it likes) changes nothing.
    list.add(&root1, dev(C).public.clone(), "tablet", at(4))
        .unwrap();
    assert_eq!(
        list.add(&root0, dev(E).public.clone(), "attacker", at(5)),
        Err(CoreError::Unauthorized)
    );
    let backdated = sign_op(
        &root0,
        bundle.account_id,
        list.list_id(),
        DeviceOp::Add {
            device: dev(E).public.clone(),
            name: "attacker".into(),
        },
        at(1),
    );
    list.insert(backdated).unwrap();
    assert_eq!(authorized(&list), ids(&[G, B, C]));

    // Another device, pinned to the original root, follows.
    let other = DeviceList::from_ops(
        bundle.account_id,
        list.list_id(),
        list.pinned_root().clone(),
        list.ops().to_vec(),
    );
    assert_eq!(summary(&other), summary(&list));
}

#[test]
fn recovery_starts_a_new_device_list() {
    let kdf = KdfParams::MIN;
    let (mut bundle, acc) = create_account(PASSWORD, kdf).unwrap();
    let old_root = devlist_root(PASSWORD, &bundle).unwrap();
    let (old_list, _) = DeviceList::genesis(
        &old_root,
        bundle.account_id,
        dev(G).public.clone(),
        "genesis",
        at(1),
    )
    .unwrap();

    let code = add_recovery_key(&acc, &mut bundle, PASSWORD).unwrap();
    let (recovered, _) = recover(&code, &bundle, None, PASSWORD, kdf).unwrap();
    let new_root = devlist_root(PASSWORD, &recovered).unwrap();
    assert_ne!(new_root.public(), old_root.public());

    // The old list is not carried over: pinned to the new root, it is empty,
    // and the old root has no authority in it. (A list with a new identity
    // would not take the old operations either, even under the same root.)
    let carried = DeviceList::from_ops(
        bundle.account_id,
        old_list.list_id(),
        new_root.public(),
        old_list.ops().to_vec(),
    );
    assert!(carried.active().is_empty());
    assert!(carried.ops().is_empty());

    // A new genesis starts again.
    let (fresh, _) = DeviceList::genesis(
        &new_root,
        bundle.account_id,
        dev(B).public.clone(),
        "new genesis",
        at(2),
    )
    .unwrap();
    assert_eq!(authorized(&fresh), ids(&[B]));
}

// ---------------------------------------------------------------------------
// The oracle: the list computed from the operations, without the module
// ---------------------------------------------------------------------------

struct Expected {
    compromised: bool,
    /// The `hlc`s of the stored operations, in the order of the log.
    stored: Vec<Hlc>,
    members: BTreeMap<DeviceId, String>,
    root: Option<DeviceId>,
}

/// A way to name a device in an epoch: where it was listed (the snapshot first,
/// then the Adds by `hlc`), its id and its name.
type Candidate = ((u8, Option<Hlc>, usize), DeviceId, String);

/// Whether the rotations `edges` (signer, new root) lead from `from` to `to`.
fn reaches(edges: &[(DeviceId, DeviceId)], from: DeviceId, to: DeviceId) -> bool {
    let mut seen = vec![from];
    let mut todo = vec![from];
    while let Some(here) = todo.pop() {
        if here == to {
            return true;
        }
        for &(signer, heir) in edges {
            if signer == here && !seen.contains(&heir) {
                seen.push(heir);
                todo.push(heir);
            }
        }
    }
    false
}

/// The operations in the order of the log. (The `hlc`s of the cases and of the
/// pool are all different.)
fn in_log_order(ops: &[SignedDeviceOp]) -> Vec<SignedDeviceOp> {
    let mut sorted = ops.to_vec();
    sorted.sort_by_key(|op| op.hlc);
    sorted
}

/// What the list must be once `arrival` has been offered, in that order, again
/// and again until nothing more is stored (that is what `insert` and a sync
/// layer do; a batch is the same with the operations in the order of the log).
/// Written from the specification, using nothing of the module but the data
/// types.
fn oracle(arrival: &[SignedDeviceOp], pinned: &DevicePublic) -> Expected {
    // What is stored: an operation of a root of the chain, unless it is a
    // rotation that brings a root back (it names its signer, or a root from
    // which the stored rotations lead to its signer).
    let mut roots = BTreeSet::from([pinned.id()]);
    let mut edges: Vec<(DeviceId, DeviceId)> = Vec::new();
    let mut stored: Vec<&SignedDeviceOp> = Vec::new();
    let mut waiting: Vec<&SignedDeviceOp> = arrival.iter().collect();
    loop {
        let before = waiting.len();
        waiting.retain(|op| {
            let signer = op.signer.id();
            if !roots.contains(&signer) {
                return true;
            }
            if let DeviceOp::RotateRoot { new_root, .. } = &op.op {
                let heir = new_root.id();
                if heir == signer || reaches(&edges, heir, signer) {
                    return false;
                }
                edges.push((signer, heir));
                roots.insert(heir);
            }
            stored.push(op);
            false
        });
        if waiting.len() == before {
            break;
        }
    }
    stored.sort_by_key(|op| op.hlc);
    let stored_hlcs: Vec<Hlc> = stored.iter().map(|op| op.hlc).collect();
    let compromised = Expected {
        compromised: true,
        stored: stored_hlcs.clone(),
        members: BTreeMap::new(),
        root: None,
    };

    // The rotations of a root: (the operation, the root it names).
    let rotations_of = |root: DeviceId| -> Vec<(&SignedDeviceOp, DeviceId)> {
        stored
            .iter()
            .copied()
            .filter(|op| op.signer.id() == root)
            .filter_map(|op| match &op.op {
                DeviceOp::RotateRoot { new_root, .. } => Some((op, new_root.id())),
                _ => None,
            })
            .collect()
    };

    // Walk from the pinned root: one rotation per root, no way back.
    let mut walked = vec![pinned.id()];
    let mut introduced_by: Option<&SignedDeviceOp> = None;
    loop {
        let current = walked[walked.len() - 1];
        let rotations = rotations_of(current);
        match rotations.as_slice() {
            [] => break,
            [(op, next)] => {
                if walked.contains(next) {
                    return compromised;
                }
                walked.push(*next);
                introduced_by = Some(*op);
            }
            _ => return compromised,
        }
    }
    let tip = walked[walked.len() - 1];

    // Revoking is permanent across epochs: every `Revoke` of every root of the
    // chain, and every list of revoked ids of every snapshot.
    let mut revoked: BTreeSet<DeviceId> = BTreeSet::new();
    for op in stored.iter().filter(|op| walked.contains(&op.signer.id())) {
        match &op.op {
            DeviceOp::Revoke { device } => {
                revoked.insert(*device);
            }
            DeviceOp::RotateRoot {
                revoked: listed, ..
            } => {
                revoked.extend(listed.iter().copied());
            }
            DeviceOp::Add { .. } => {}
        }
    }

    // Authorizing is scoped to the epoch of the tip: candidates for each id,
    // the best one names it. (0, listed position) for the snapshot, (1, hlc)
    // for the tip's Adds.
    let mut candidates: Vec<Candidate> = Vec::new();
    if let Some(DeviceOp::RotateRoot { members, .. }) = introduced_by.map(|op| &op.op) {
        for (position, (device, name)) in members.iter().enumerate() {
            candidates.push(((0, None, position), device.id(), name.clone()));
        }
    }
    for op in stored.iter().filter(|op| op.signer.id() == tip) {
        if let DeviceOp::Add { device, name } = &op.op {
            candidates.push(((1, Some(op.hlc), 0), device.id(), name.clone()));
        }
    }
    candidates.sort_by_key(|candidate| candidate.0);
    let mut members = BTreeMap::new();
    for (_, id, name) in candidates {
        if !revoked.contains(&id) {
            members.entry(id).or_insert(name);
        }
    }
    Expected {
        compromised: false,
        stored: stored_hlcs,
        members,
        root: Some(tip),
    }
}

fn assert_matches_oracle(list: &DeviceList, want: &Expected) {
    let status = if want.compromised {
        ListStatus::Compromised
    } else {
        ListStatus::Ok
    };
    assert_eq!(list.status(), status);
    assert_eq!(names(list), want.members);
    assert_eq!(list.current_root().map(DevicePublic::id), want.root);
    // The stored log, operation for operation, in the order of the log.
    let stored: Vec<Hlc> = list.ops().iter().map(|op| op.hlc).collect();
    assert_eq!(stored, want.stored);
    for n in [G, B, C, D, E, S] {
        assert_eq!(
            list.is_authorized(&dev(n).id),
            want.members.contains_key(&dev(n).id)
        );
    }
}

/// The list that a batch (`from_ops`) and the same operations offered one by
/// one in the order given must be, both compared with the oracle.
fn assert_both_ways_match_oracle(order: &[SignedDeviceOp]) {
    assert_matches_oracle(&rebuilt(order), &oracle(&in_log_order(order), &pinned()));
    assert_matches_oracle(&offered_until_stable(order), &oracle(order, &pinned()));
}

#[test]
fn oracle_and_module_agree_with_hand_computed_cases() {
    // (the operations, compromised?, the members by name, the root, how many
    // operations are stored)
    type Case = (
        Vec<SignedDeviceOp>,
        bool,
        Vec<(usize, &'static str)>,
        usize,
        usize,
    );
    let cases: Vec<Case> = vec![
        // Only the genesis device.
        (vec![add(ROOT0, G, "g", 1)], false, vec![(G, "g")], ROOT0, 1),
        // A revoked device is out, a stranger's Add never counts.
        (
            vec![
                add(ROOT0, G, "g", 1),
                add(ROOT0, B, "b", 2),
                revoke(ROOT0, B, 3),
                add(S, C, "c", 4),
            ],
            false,
            vec![(G, "g")],
            ROOT0,
            3,
        ),
        // One rotation: the snapshot carries on, old-root Adds are ignored,
        // new-root ops count.
        (
            vec![
                add(ROOT0, G, "g", 1),
                rotate(ROOT0, ROOT1, &[(G, "g")], &[], 2),
                add(ROOT0, E, "old", 3),
                add(ROOT1, B, "b", 4),
            ],
            false,
            vec![(G, "g"), (B, "b")],
            ROOT1,
            4,
        ),
        // The snapshot's revoked ids stay revoked.
        (
            vec![
                rotate(ROOT0, ROOT1, &[(G, "g")], &[B], 2),
                add(ROOT1, B, "b", 4),
            ],
            false,
            vec![(G, "g")],
            ROOT1,
            2,
        ),
        // A retired root's Revoke counts, before or after the rotation.
        (
            vec![
                add(ROOT0, G, "g", 1),
                add(ROOT0, B, "b", 2),
                rotate(ROOT0, ROOT1, &[(G, "g"), (B, "b")], &[], 3),
                revoke(ROOT0, B, 4),
                add(ROOT1, C, "c", 5),
                revoke(ROOT0, C, 6),
                add(ROOT1, D, "d", 7),
            ],
            false,
            vec![(G, "g"), (D, "d")],
            ROOT1,
            7,
        ),
        // A revocation that the snapshot of a later rotation did not know of.
        (
            vec![
                add(ROOT0, G, "g", 1),
                add(ROOT0, B, "b", 2),
                revoke(ROOT0, B, 3),
                rotate(ROOT0, ROOT1, &[(G, "g"), (B, "b")], &[], 4),
                rotate(ROOT1, ROOT2, &[(G, "g"), (B, "b")], &[], 5),
            ],
            false,
            vec![(G, "g")],
            ROOT2,
            5,
        ),
        // A fork.
        (
            vec![
                rotate(ROOT0, ROOT1, &[], &[], 1),
                rotate(ROOT0, ROOT2, &[], &[], 2),
            ],
            true,
            vec![],
            ROOT0,
            2,
        ),
        // A rotation of an unknown root is not part of the chain.
        (
            vec![
                add(ROOT0, G, "g", 1),
                rotate(ROOT2, ROOT3, &[(B, "b")], &[], 2),
                add(ROOT3, C, "c", 3),
            ],
            false,
            vec![(G, "g")],
            ROOT0,
            1,
        ),
        // A rotation that brings a root back is not stored: the chain stays a
        // line, and what the new root does still counts.
        (
            vec![
                add(ROOT0, G, "g", 1),
                rotate(ROOT0, ROOT1, &[(G, "g")], &[], 2),
                rotate(ROOT1, ROOT0, &[(S, "evil")], &[], 3),
                add(ROOT1, B, "b", 4),
            ],
            false,
            vec![(G, "g"), (B, "b")],
            ROOT1,
            3,
        ),
    ];
    for (ops, compromised, members, root, stored) in cases {
        let want_members: BTreeMap<DeviceId, String> = members
            .iter()
            .map(|&(n, name)| (dev(n).id, name.to_owned()))
            .collect();
        let expected = oracle(&in_log_order(&ops), &pinned());
        assert_eq!(expected.compromised, compromised);
        assert_eq!(expected.stored.len(), stored);
        if !compromised {
            assert_eq!(expected.members, want_members);
            assert_eq!(expected.root, Some(dev(root).id));
        }
        for order in some_orders(&ops) {
            assert_both_ways_match_oracle(&order);
        }
    }
}

/// A fixed pool of valid signed operations (all with different timestamps),
/// roots and devices mixed, with rotations, forks, cycles, retired-root ops and
/// operations of keys that are not roots.
struct Pool {
    ops: Vec<SignedDeviceOp>,
    /// The `RotateRoot`s, and the rest: the proptest picks from both so that
    /// chains are common.
    rotations: Vec<usize>,
    others: Vec<usize>,
}

/// A rotation of the pool: signer, new root, snapshot members, snapshot revoked.
type RotationSpec = (
    usize,
    usize,
    &'static [(usize, &'static str)],
    &'static [usize],
);

fn pool() -> &'static Pool {
    static POOL: OnceLock<Pool> = OnceLock::new();
    POOL.get_or_init(|| {
        let mut ops = Vec::new();
        let mut rotations = Vec::new();
        let mut others = Vec::new();
        let mut wall_ms = 0u64;
        let mut tick = || {
            wall_ms += 1;
            wall_ms
        };
        // Every root adds and revokes devices (the names tell the ops apart).
        for root in [ROOT0, ROOT1, ROOT2, ROOT3] {
            for target in [G, B, C, D] {
                let at = tick();
                others.push(ops.len());
                ops.push(add(root, target, &format!("{root}-{target}-{at}"), at));
            }
            for target in [B, C, D] {
                others.push(ops.len());
                ops.push(revoke(root, target, tick()));
            }
        }
        // Keys that are not roots: devices and a stranger.
        for (signer, target) in [(B, E), (C, G), (S, D)] {
            let at = tick();
            others.push(ops.len());
            ops.push(add(signer, target, "intruder", at));
        }
        for (signer, target) in [(B, G), (S, B)] {
            others.push(ops.len());
            ops.push(revoke(signer, target, tick()));
        }
        // Rotations: a line, a fork at ROOT0, a fork at ROOT1, two back edges
        // (ROOT3 -> ROOT0 and ROOT2 -> ROOT1: each closes a cycle once the
        // line it goes back along is stored), and a stranger's.
        let rotations_spec: [RotationSpec; 9] = [
            (ROOT0, ROOT1, &[(G, "s01"), (B, "s01")], &[C]),
            (ROOT0, ROOT2, &[(G, "s02")], &[]),
            (ROOT0, ROOT1, &[(E, "s01b")], &[]),
            (ROOT1, ROOT2, &[(G, "s12"), (B, "s12"), (E, "s12")], &[C, D]),
            (ROOT1, ROOT3, &[(B, "s13")], &[]),
            (ROOT2, ROOT3, &[(G, "s23"), (D, "s23")], &[B]),
            (ROOT3, ROOT0, &[(C, "s30")], &[]),
            (ROOT2, ROOT1, &[(G, "s21")], &[E]),
            (S, ROOT1, &[(S, "stranger")], &[]),
        ];
        for (signer, new_root, members, revoked) in rotations_spec {
            let at = tick();
            rotations.push(ops.len());
            ops.push(rotate(signer, new_root, members, revoked, at));
        }
        Pool {
            ops,
            rotations,
            others,
        }
    })
}

fn selection() -> impl Strategy<Value = Vec<usize>> {
    let pool = pool();
    (
        proptest::sample::subsequence(pool.rotations.clone(), 0..=5),
        proptest::sample::subsequence(pool.others.clone(), 0..=7),
    )
        .prop_map(|(rotations, others)| [rotations, others].concat())
        .prop_shuffle()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// Whatever the operations, whatever the order they are given in (as a
    /// batch, one by one, offered again until stable), the list is the one the
    /// independent oracle computes, operation for operation: what is stored,
    /// the status, the members, the root. Rotations that bring a root back are
    /// in the pool, and the oracle models their refusal.
    #[test]
    fn insertion_order_irrelevant(chosen in selection()) {
        let pool = pool();
        let given: Vec<SignedDeviceOp> = chosen.iter().map(|&i| pool.ops[i].clone()).collect();

        let mut by_pool_order = chosen.clone();
        by_pool_order.sort_unstable();
        let sorted: Vec<SignedDeviceOp> = by_pool_order.iter().map(|&i| pool.ops[i].clone()).collect();
        let mut backwards = given.clone();
        backwards.reverse();

        // A batch is applied in the order of the log, whatever the order it is
        // given in: the three are the same list, byte for byte.
        let want_batch = oracle(&in_log_order(&given), &pinned());
        let batches = [rebuilt(&given), rebuilt(&sorted), rebuilt(&backwards)];
        for list in &batches {
            assert_matches_oracle(list, &want_batch);
            prop_assert!(list.ops() == batches[0].ops());
        }
        // One by one, in the order given.
        let one_by_one = offered_until_stable(&given);
        assert_matches_oracle(&one_by_one, &oracle(&given, &pinned()));

        // Both routes agree on what matters; and on the stored log as well,
        // unless the list is forked (it is compromised whatever the route, but
        // which of two rotations that close a loop was refused depends on the
        // order of arrival).
        prop_assert_eq!(one_by_one.status(), batches[0].status());
        prop_assert_eq!(names(&one_by_one), names(&batches[0]));
        prop_assert_eq!(one_by_one.current_root(), batches[0].current_root());
        if batches[0].status() == ListStatus::Ok {
            prop_assert!(one_by_one.ops() == batches[0].ops());
        }
    }
}
