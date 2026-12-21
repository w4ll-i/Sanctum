use std::collections::BTreeSet;
use std::sync::OnceLock;

use proptest::prelude::*;
use sanctum_core::devices::{sign_op, DeviceList, DeviceOp, SignedDeviceOp};
use sanctum_core::identity::{DeviceId, DeviceIdentity, DevicePublic};
use sanctum_core::sync::hlc::Hlc;
use sanctum_core::CoreError;
use uuid::Uuid;
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const ACCOUNT: Uuid = Uuid::from_u128(0xACC0);
const OTHER_ACCOUNT: Uuid = Uuid::from_u128(0xBAD0);

/// A device with its keys derived once: key generation is the slow part.
struct Dev {
    identity: DeviceIdentity,
    public: DevicePublic,
    id: DeviceId,
}

// Names for the fixed cast of devices.
const G: usize = 0; // the genesis device
const B: usize = 1;
const C: usize = 2;
const D: usize = 3;
const E: usize = 4;
const F: usize = 5;
const S: usize = 6; // a stranger who signs his own Add
const X: usize = 7; // a stranger whose Add never shows up

fn dev(n: usize) -> &'static Dev {
    static DEVS: OnceLock<Vec<Dev>> = OnceLock::new();
    &DEVS.get_or_init(|| {
        (1u8..=8)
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

fn at(signer: usize, wall_ms: u64) -> Hlc {
    Hlc {
        wall_ms,
        counter: 0,
        device: dev(signer).id,
    }
}

fn add(signer: usize, target: usize, name: &str, wall_ms: u64) -> SignedDeviceOp {
    sign_op(
        &dev(signer).identity,
        ACCOUNT,
        DeviceOp::Add {
            device: dev(target).public.clone(),
            name: name.to_owned(),
        },
        at(signer, wall_ms),
    )
}

fn revoke(signer: usize, target: usize, wall_ms: u64) -> SignedDeviceOp {
    sign_op(
        &dev(signer).identity,
        ACCOUNT,
        DeviceOp::Revoke {
            device: dev(target).id,
        },
        at(signer, wall_ms),
    )
}

/// The genesis list and its genesis op: `G` at wall time 1.
fn genesis() -> (DeviceList, SignedDeviceOp) {
    DeviceList::genesis(&dev(G).identity, ACCOUNT, "genesis", at(G, 1)).expect("genesis")
}

/// An empty list for genesis device `G`, then every op inserted in order.
fn build(ops: &[SignedDeviceOp]) -> DeviceList {
    let mut list = DeviceList::from_ops(ACCOUNT, dev(G).id, vec![]);
    for op in ops {
        list.insert(op.clone()).expect("insert");
    }
    list
}

fn authorized(list: &DeviceList) -> BTreeSet<DeviceId> {
    list.active()
        .iter()
        .map(|(public, _)| public.id())
        .collect()
}

fn ids(devs: &[usize]) -> BTreeSet<DeviceId> {
    devs.iter().map(|&n| dev(n).id).collect()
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

fn is_malformed(result: Result<(), CoreError>) -> bool {
    matches!(result, Err(CoreError::Malformed(_)))
}

/// A bigger story, in hlc order (`wall_ms` in brackets):
///
/// ```text
/// [0]  S adds S            stranger, self-signed: valid signature, never authorized
/// [1]  G adds G            genesis
/// [2]  G adds B
/// [3]  B adds C            B is authorized here
/// [4]  G revokes B
/// [5]  C adds D            B's revocation does not cascade to C
/// [6]  B adds F            ignored: B is revoked
/// [7]  B revokes C         ignored: B is revoked
/// [8]  G adds B            ignored: a revoked device cannot come back
/// [9]  G adds E, G revokes E   same hlc
/// [10] X adds F            X is unknown: pending for ever
/// ```
///
/// Authorized at the end: G, C, D.
fn scenario() -> &'static Vec<SignedDeviceOp> {
    static OPS: OnceLock<Vec<SignedDeviceOp>> = OnceLock::new();
    OPS.get_or_init(|| {
        vec![
            add(S, S, "stranger", 0),
            add(G, G, "genesis", 1),
            add(G, B, "b", 2),
            add(B, C, "c", 3),
            revoke(G, B, 4),
            add(C, D, "d", 5),
            add(B, F, "f", 6),
            revoke(B, C, 7),
            add(G, B, "b again", 8),
            add(G, E, "e", 9),
            revoke(G, E, 9),
            add(X, F, "f by x", 10),
        ]
    })
}

/// The ops of the scenario that count for the signature check: all but X's.
fn scenario_verified() -> Vec<SignedDeviceOp> {
    scenario()
        .iter()
        .filter(|op| op.signer != dev(X).id)
        .cloned()
        .collect()
}

// ---------------------------------------------------------------------------
// Genesis, add, unknown signers
// ---------------------------------------------------------------------------

#[test]
fn genesis_device_authorized() {
    let (list, op) = genesis();
    assert!(list.is_authorized(&dev(G).id));
    assert!(!list.is_authorized(&dev(B).id));
    assert_eq!(list.ops(), std::slice::from_ref(&op));
    assert_eq!(
        list.active(),
        vec![(dev(G).public.clone(), "genesis".to_owned())]
    );

    // The genesis op is a self-signed Add, fixed at creation.
    assert_eq!(op.signer, dev(G).id);
    assert_eq!(op.account_id, ACCOUNT);
    assert_eq!(op.hlc, at(G, 1));
    assert_eq!(
        op.op,
        DeviceOp::Add {
            device: dev(G).public.clone(),
            name: "genesis".into(),
        }
    );
}

#[test]
fn genesis_refuses_an_overlong_name() {
    let result = DeviceList::genesis(&dev(G).identity, ACCOUNT, &"x".repeat(65), at(G, 1));
    assert!(matches!(result, Err(CoreError::Malformed(_))));
}

#[test]
fn added_device_authorized() {
    let (mut list, _) = genesis();
    list.insert(add(G, B, "laptop", 2)).unwrap();
    assert!(list.is_authorized(&dev(B).id));
    assert_eq!(authorized(&list), ids(&[G, B]));

    let active = list.active();
    let name_of = |n: usize| {
        active
            .iter()
            .find(|(public, _)| public.id() == dev(n).id)
            .map(|(_, name)| name.clone())
    };
    assert_eq!(name_of(G).as_deref(), Some("genesis"));
    assert_eq!(name_of(B).as_deref(), Some("laptop"));

    // A device added by an added device counts too.
    list.insert(add(B, C, "phone", 3)).unwrap();
    assert_eq!(authorized(&list), ids(&[G, B, C]));
}

#[test]
fn op_from_unknown_signer_ignored() {
    let (mut list, _) = genesis();
    // X was never added: its keys are unknown, so its op cannot even be checked.
    let stray = add(X, F, "f", 5);
    list.insert(stray.clone()).expect("held, not an error");
    assert!(!list.is_authorized(&dev(F).id));
    assert_eq!(list.ops().len(), 1, "only the genesis op counts");
    assert_eq!(list.pending(), std::slice::from_ref(&stray));

    // Inserting it again does not store it twice.
    list.insert(stray.clone()).unwrap();
    assert_eq!(list.pending().len(), 1);

    // Even once X's own Add is known, nobody authorized added X: still ignored.
    list.insert(add(X, X, "x", 4)).unwrap();
    assert!(!list.is_authorized(&dev(X).id));
    assert!(!list.is_authorized(&dev(F).id));
    assert!(
        list.pending().is_empty(),
        "X is known, so its op was judged"
    );
    assert_eq!(authorized(&list), ids(&[G]));
}

#[test]
fn op_that_arrives_before_the_add_of_its_signer_counts_afterwards() {
    let (mut list, _) = genesis();
    // C adds D, but we have not seen B adding C (nor G adding B) yet.
    list.insert(add(C, D, "d", 5)).unwrap();
    list.insert(add(B, C, "c", 3)).unwrap();
    assert_eq!(list.pending().len(), 2, "neither B nor C is known");
    assert_eq!(list.ops().len(), 1, "only the genesis op is verified");
    assert_eq!(authorized(&list), ids(&[G]));

    // G's Add of B makes B's keys known; B's Add of C then makes C's.
    list.insert(add(G, B, "b", 2)).unwrap();
    assert!(list.pending().is_empty());
    assert_eq!(list.ops().len(), 4);
    assert_eq!(authorized(&list), ids(&[G, B, C, D]));
}

#[test]
fn an_unverified_add_does_not_teach_keys() {
    // X is unknown at first, so its Add of C cannot be checked: C's keys are not
    // taken from it, and what C signs waits. Otherwise what is verified and what
    // is pending would depend on whether the bad Add was dropped (once X is
    // known) before or after C's op arrived.
    let forged = tampered(&add(X, C, "c", 3), |op| op.hlc.wall_ms = 4);
    let by_c = revoke(C, F, 5);
    let ops = [genesis().1, forged, by_c.clone(), add(X, X, "x", 2)];

    for order in permutations(&ops) {
        let mut list = DeviceList::from_ops(ACCOUNT, dev(G).id, vec![]);
        for op in &order {
            // The forgery is refused (Err) once X is known, held before.
            let _ = list.insert(op.clone());
        }
        assert_eq!(list.ops().len(), 2, "genesis and X's own Add: {order:?}");
        assert_eq!(list.pending(), std::slice::from_ref(&by_c), "{order:?}");
        assert_eq!(authorized(&list), ids(&[G]));
    }
}

#[test]
fn stranger_who_signs_his_own_add_is_not_authorized() {
    let (mut list, _) = genesis();
    // Valid signature, earlier hlc than the genesis, but not the genesis device.
    list.insert(add(S, S, "stranger", 0)).unwrap();
    list.insert(add(S, F, "f", 1)).unwrap();
    assert_eq!(
        list.ops().len(),
        3,
        "the signatures are fine, so they are kept"
    );
    assert_eq!(authorized(&list), ids(&[G]));
    assert!(!list.is_authorized(&dev(S).id));
}

#[test]
fn nobody_is_authorized_without_the_genesis_op() {
    // The genesis device's id is fixed, but its Add is missing (or forged by
    // someone else): nothing can count.
    let ops = vec![add(S, S, "stranger", 1), add(G, B, "b", 2)];
    let list = DeviceList::from_ops(ACCOUNT, dev(G).id, ops);
    assert!(list.active().is_empty());
    assert!(!list.is_authorized(&dev(G).id));
    assert!(!list.is_authorized(&dev(S).id));
    assert!(!list.is_authorized(&dev(B).id));
}

// ---------------------------------------------------------------------------
// Revocation
// ---------------------------------------------------------------------------

#[test]
fn revoked_device_unauthorized_and_cannot_readd() {
    let (mut list, _) = genesis();
    list.insert(add(G, B, "b", 2)).unwrap();
    list.insert(revoke(G, B, 3)).unwrap();
    assert!(!list.is_authorized(&dev(B).id));
    assert_eq!(authorized(&list), ids(&[G]));

    // Neither the genesis device, nor B itself, can bring B back.
    list.insert(add(G, B, "b again", 4)).unwrap();
    list.insert(add(B, B, "b by itself", 5)).unwrap();
    assert!(!list.is_authorized(&dev(B).id));
    assert_eq!(authorized(&list), ids(&[G]));
}

#[test]
fn revocation_is_permanent_whatever_the_arrival_order() {
    let ops = vec![add(G, B, "b", 2), revoke(G, B, 3), add(G, B, "b again", 4)];
    for order in permutations(&ops) {
        let mut list = build(&[genesis().1]);
        for op in order {
            list.insert(op).unwrap();
        }
        assert!(!list.is_authorized(&dev(B).id));
    }
}

#[test]
fn revoke_before_add_blocks_the_add() {
    let (mut list, _) = genesis();
    list.insert(revoke(G, B, 2)).unwrap();
    list.insert(add(G, B, "b", 3)).unwrap();
    assert!(!list.is_authorized(&dev(B).id));

    // ... while an Add that precedes the revocation is simply undone by it.
    list.insert(add(G, C, "c", 4)).unwrap();
    list.insert(revoke(G, C, 5)).unwrap();
    assert_eq!(authorized(&list), ids(&[G]));
}

#[test]
fn ops_signed_by_revoked_device_after_revocation_ignored() {
    let (mut list, _) = genesis();
    list.insert(add(G, B, "b", 2)).unwrap();
    list.insert(add(B, C, "c, before the revocation", 3))
        .unwrap();
    list.insert(revoke(G, B, 4)).unwrap();
    list.insert(add(B, D, "d, after the revocation", 5))
        .unwrap();
    list.insert(revoke(B, G, 6)).unwrap();

    assert!(list.is_authorized(&dev(C).id), "B was authorized at hlc 3");
    assert!(!list.is_authorized(&dev(D).id), "B was revoked at hlc 5");
    assert!(
        list.is_authorized(&dev(G).id),
        "a revoked device cannot revoke"
    );
    assert!(!list.is_authorized(&dev(B).id));
}

#[test]
fn revoking_a_device_does_not_revoke_the_devices_it_added() {
    // The semantics are "authorized at the time": C stays until it is revoked
    // itself. (The user must revoke C too if B was compromised.)
    let (mut list, _) = genesis();
    list.insert(add(G, B, "b", 2)).unwrap();
    list.insert(add(B, C, "c", 3)).unwrap();
    list.insert(revoke(G, B, 4)).unwrap();
    assert_eq!(authorized(&list), ids(&[G, C]));
}

#[test]
fn mutual_revocation_is_deterministic() {
    // G revokes B at 3, B revokes G at 4 > 3: only B ends up revoked.
    let setup = [genesis().1, add(G, B, "b", 2)];
    let ops: Vec<_> = setup
        .iter()
        .cloned()
        .chain([revoke(G, B, 3), revoke(B, G, 4)])
        .collect();
    for order in permutations(&ops) {
        let list = build(&order);
        assert_eq!(authorized(&list), ids(&[G]), "order: {order:?}");
    }

    // The other way round: B revokes G at 3, G revokes B at 4: only G is revoked.
    let ops: Vec<_> = setup
        .iter()
        .cloned()
        .chain([revoke(B, G, 3), revoke(G, B, 4)])
        .collect();
    for order in permutations(&ops) {
        let list = build(&order);
        assert_eq!(authorized(&list), ids(&[B]), "order: {order:?}");
    }
}

#[test]
fn same_hlc_ties_are_broken_by_the_signed_message_bytes() {
    // The same device, the same hlc: `Add E` and `Revoke G`. The signed message
    // of an Add sorts before that of a Revoke (`{"Add"` < `{"Revoke"`), so the
    // Add is replayed first (G is still authorized) and the Revoke then removes
    // G. The other order would have left E out.
    let ops = [genesis().1, add(G, E, "e", 5), revoke(G, G, 5)];
    for order in permutations(&ops) {
        let list = build(&order);
        assert_eq!(authorized(&list), ids(&[E]), "order: {order:?}");
    }
}

// ---------------------------------------------------------------------------
// What insert refuses
// ---------------------------------------------------------------------------

#[test]
fn wrong_account_id_rejected() {
    let (mut list, _) = genesis();
    let foreign = sign_op(
        &dev(G).identity,
        OTHER_ACCOUNT,
        DeviceOp::Add {
            device: dev(B).public.clone(),
            name: "b".into(),
        },
        at(G, 2),
    );
    assert!(is_malformed(list.insert(foreign)));
    assert_eq!(list.ops().len(), 1);
    assert!(list.pending().is_empty());
    assert!(!list.is_authorized(&dev(B).id));
}

fn tampered(op: &SignedDeviceOp, change: impl FnOnce(&mut SignedDeviceOp)) -> SignedDeviceOp {
    let mut op = op.clone();
    change(&mut op);
    op
}

#[test]
fn bad_signature_rejected() {
    let (mut list, _) = genesis();
    list.insert(add(G, B, "b", 2)).unwrap();
    let good = add(G, C, "c", 3);
    let other = add(G, D, "d", 4);
    let before = list.ops().to_vec();

    let renamed = tampered(&good, |op| {
        if let DeviceOp::Add { name, .. } = &mut op.op {
            name.push('!');
        }
    });
    let later = tampered(&good, |op| op.hlc.wall_ms += 1);
    let retargeted = tampered(&good, |op| {
        op.op = DeviceOp::Revoke { device: dev(B).id };
    });
    // Both halves are required: one valid half does not make a signature.
    let classical_only = tampered(&good, |op| op.sig.mldsa65 = other.sig.mldsa65.clone());
    let post_quantum_only = tampered(&good, |op| op.sig.ed25519 = other.sig.ed25519.clone());
    let empty = tampered(&good, |op| {
        op.sig.ed25519.clear();
        op.sig.mldsa65.clear();
    });
    // Signed by B but presented as G's.
    let wrong_signer = tampered(&add(B, C, "c", 3), |op| op.signer = dev(G).id);

    for (label, bad) in [
        ("renamed", renamed),
        ("later", later),
        ("retargeted", retargeted),
        ("classical only", classical_only),
        ("post-quantum only", post_quantum_only),
        ("empty", empty),
        ("wrong signer", wrong_signer),
    ] {
        assert_eq!(
            list.insert(bad),
            Err(CoreError::InvalidSignature),
            "{label}"
        );
    }
    assert_eq!(list.ops(), before);
    assert!(list.pending().is_empty());
    assert_eq!(authorized(&list), ids(&[G, B]));

    // The untouched op is fine.
    list.insert(good).unwrap();
    assert!(list.is_authorized(&dev(C).id));
}

#[test]
fn bad_signature_on_a_self_signed_add_rejected() {
    // The signer is the device being added: its keys are in the op itself.
    let (mut list, _) = genesis();
    let forged = tampered(&add(S, S, "stranger", 2), |op| {
        if let DeviceOp::Add { name, .. } = &mut op.op {
            name.push('!');
        }
    });
    assert_eq!(list.insert(forged), Err(CoreError::InvalidSignature));
    assert_eq!(list.ops().len(), 1);
}

#[test]
fn add_with_a_malformed_device_rejected() {
    let (mut list, _) = genesis();
    for broken in [
        // Wrong lengths.
        |public: &mut DevicePublic| public.mlkem768_ek.truncate(1000),
        |public: &mut DevicePublic| public.mldsa65_vk.push(0),
        // Not a valid ML-KEM key (coefficient out of range).
        |public: &mut DevicePublic| public.mlkem768_ek.fill(0xFF),
    ] {
        let mut device = dev(B).public.clone();
        broken(&mut device);
        // A perfectly good signature over a bad record: the record is refused.
        let op = sign_op(
            &dev(G).identity,
            ACCOUNT,
            DeviceOp::Add {
                device,
                name: "b".into(),
            },
            at(G, 2),
        );
        assert!(is_malformed(list.insert(op)));
    }
    assert_eq!(list.ops().len(), 1);
    assert!(list.pending().is_empty());
}

#[test]
fn add_name_is_limited_to_64_characters() {
    let (mut list, _) = genesis();
    let long = |chars: usize, wall_ms: u64| add(G, B, &"é".repeat(chars), wall_ms);

    // 64 characters, 128 bytes: fine. The limit counts characters.
    list.insert(long(64, 2)).unwrap();
    assert!(list.is_authorized(&dev(B).id));
    assert!(is_malformed(list.insert(long(65, 3))));
    assert_eq!(list.ops().len(), 2);

    // The empty name is allowed.
    list.insert(add(G, C, "", 4)).unwrap();
    assert!(list.is_authorized(&dev(C).id));
}

#[test]
fn malformed_ops_are_refused_even_from_unknown_signers() {
    // A pending op is not a way to smuggle a bad record into the list.
    let (mut list, _) = genesis();
    assert!(is_malformed(list.insert(add(X, F, &"x".repeat(65), 2))));
    assert!(list.pending().is_empty());
}

#[test]
fn duplicate_op_is_idempotent() {
    let (mut list, genesis_op) = genesis();
    let op = add(G, B, "b", 2);
    list.insert(op.clone()).unwrap();
    list.insert(op.clone()).unwrap();
    list.insert(genesis_op).unwrap();
    assert_eq!(list.ops().len(), 2);
    assert_eq!(authorized(&list), ids(&[G, B]));
}

#[test]
fn pending_op_with_a_bad_signature_is_dropped_once_its_signer_is_known() {
    let (mut list, _) = genesis();
    let forged = tampered(&add(B, C, "c", 3), |op| op.hlc.wall_ms = 4);
    // B is unknown, so the forgery cannot be told from a good op yet.
    list.insert(forged.clone()).unwrap();
    assert_eq!(list.pending().len(), 1);

    list.insert(add(G, B, "b", 2)).unwrap();
    assert!(list.pending().is_empty());
    assert_eq!(list.ops().len(), 2, "the forgery was dropped, not stored");
    assert!(!list.is_authorized(&dev(C).id));

    // Now that B is known, the same forgery is refused outright.
    assert_eq!(list.insert(forged), Err(CoreError::InvalidSignature));
}

// ---------------------------------------------------------------------------
// from_ops
// ---------------------------------------------------------------------------

#[test]
fn from_ops_drops_what_does_not_verify_and_never_panics() {
    let good = scenario_verified();
    let mut ops = good.clone();
    ops.reverse();
    // Junk of every kind, mixed in.
    ops.push(tampered(&add(G, C, "c", 20), |op| op.hlc.wall_ms = 21));
    ops.push(tampered(&add(G, C, "c", 20), |op| {
        op.account_id = OTHER_ACCOUNT;
    }));
    ops.push(add(G, C, &"x".repeat(65), 22));
    ops.push(tampered(&add(G, C, "c", 20), |op| {
        op.sig.mldsa65.truncate(10);
    }));
    ops.push(sign_op(
        &dev(G).identity,
        ACCOUNT,
        DeviceOp::Add {
            device: DevicePublic {
                x25519: [0; 32],
                mlkem768_ek: vec![],
                ed25519: [0; 32],
                mldsa65_vk: vec![],
            },
            name: "empty keys".into(),
        },
        at(G, 23),
    ));
    let list = DeviceList::from_ops(ACCOUNT, dev(G).id, ops);

    let expected = build(&good);
    assert_eq!(list.ops(), expected.ops());
    assert_eq!(list.active(), expected.active());
    assert_eq!(authorized(&list), ids(&[G, C, D]));
}

#[test]
fn from_ops_of_an_empty_log_is_empty() {
    let list = DeviceList::from_ops(ACCOUNT, dev(G).id, vec![]);
    assert!(list.ops().is_empty());
    assert!(list.active().is_empty());
}

#[test]
fn ops_are_kept_in_replay_order() {
    let list = build(&scenario_verified());
    assert!(list.ops().windows(2).all(|pair| pair[0].hlc <= pair[1].hlc));
    assert_eq!(list.ops().len(), scenario_verified().len());
}

// ---------------------------------------------------------------------------
// The scenario, and serialization
// ---------------------------------------------------------------------------

#[test]
fn scenario_outcome() {
    let list = build(scenario());
    assert_eq!(authorized(&list), ids(&[G, C, D]));
    for revoked_or_unknown in [B, E, F, S, X] {
        assert!(!list.is_authorized(&dev(revoked_or_unknown).id));
    }
    // X's op is the only one that cannot be judged.
    assert_eq!(list.ops().len(), scenario().len() - 1);
    assert_eq!(list.pending().len(), 1);
    assert_eq!(list.pending()[0].signer, dev(X).id);

    // `active` is sorted by device id, whatever the history.
    let active_ids: Vec<_> = list.active().iter().map(|(p, _)| p.id()).collect();
    assert!(active_ids.windows(2).all(|pair| pair[0] < pair[1]));
}

#[test]
fn signed_ops_survive_json_and_still_verify() {
    // Parsing and re-serializing a signed op must not change what was signed.
    let (mut list, genesis_op) = genesis();
    for op in std::iter::once(genesis_op).chain(scenario_verified()) {
        let json = serde_json::to_string(&op).unwrap();
        let parsed: SignedDeviceOp = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, op);
        list.insert(parsed).unwrap();
    }
    assert_eq!(authorized(&list), ids(&[G, C, D]));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// The result depends on the set of ops, not on the order they arrive in.
    #[test]
    fn insertion_order_irrelevant(shuffled in Just(scenario().clone()).prop_shuffle()) {
        let reference = build(scenario());

        let mut list = DeviceList::from_ops(ACCOUNT, dev(G).id, vec![]);
        for op in &shuffled {
            prop_assert_eq!(list.insert(op.clone()), Ok(()));
        }
        prop_assert_eq!(list.ops(), reference.ops());
        prop_assert_eq!(list.pending(), reference.pending());
        prop_assert_eq!(list.active(), reference.active());
        prop_assert_eq!(authorized(&list), ids(&[G, C, D]));

        // `from_ops` agrees with `insert`.
        let rebuilt = DeviceList::from_ops(ACCOUNT, dev(G).id, shuffled);
        prop_assert_eq!(rebuilt.ops(), reference.ops());
        prop_assert_eq!(rebuilt.active(), reference.active());
    }
}
