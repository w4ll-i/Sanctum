use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::TestRunner;
use sanctum_core::aead::seal;
use sanctum_core::identity::DeviceId;
use sanctum_core::kdf::hkdf32;
use sanctum_core::sync::hlc::{Hlc, HlcClock, MAX_DRIFT_MS};
use sanctum_core::sync::merge::{
    apply_local, apply_remote, apply_remote_verified, edit_hlc, unresolved_heads, ItemStore,
    MemoryStore, MergeReport, StoredItem, HISTORY_CAP,
};
use sanctum_core::vault::{
    decrypt_item, encrypt_item, reencrypt_item, tombstone, verify_item, EncryptedItem, Item,
    ItemKind,
};
use sanctum_core::{CoreError, SecretKey32};
use uuid::Uuid;

/// A plausible "now", in milliseconds since the Unix epoch (January 2027).
const NOW: u64 = 1_800_000_000_000;

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

fn uuid(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn hlc(wall_ms: u64, counter: u32, device_byte: u8) -> Hlc {
    Hlc {
        wall_ms,
        counter,
        device: DeviceId([device_byte; 16]),
    }
}

/// An hlc on device 1, counter 0: enough to order versions.
fn at(wall_ms: u64) -> Hlc {
    hlc(wall_ms, 0, 1)
}

/// An envelope built by hand, for the tests of the (key-less) unverified merge. `tag` is the whole
/// blob, so that two records with the same hlc can be told apart. Nothing here authenticates.
fn raw(id: u128, hlc: Hlc, prev_hlc: Option<Hlc>, deleted: bool, tag: u8) -> EncryptedItem {
    EncryptedItem {
        id: uuid(id),
        hlc,
        prev_hlc,
        merged: Vec::new(),
        deleted,
        wrapped_item_key: Vec::new(),
        blob: vec![tag],
    }
}

fn live(id: u128, hlc: Hlc, prev_hlc: Option<Hlc>) -> EncryptedItem {
    raw(id, hlc, prev_hlc, false, 0)
}

/// A live version that also resolves `merged`.
fn resolving(id: u128, hlc: Hlc, prev_hlc: Hlc, merged: Vec<Hlc>) -> EncryptedItem {
    EncryptedItem {
        merged,
        ..live(id, hlc, Some(prev_hlc))
    }
}

fn dead(id: u128, hlc: Hlc, prev_hlc: Option<Hlc>) -> EncryptedItem {
    raw(id, hlc, prev_hlc, true, 0)
}

fn clock() -> HlcClock {
    HlcClock::new(DeviceId([9; 16]))
}

fn remote(store: &mut MemoryStore, incoming: Vec<EncryptedItem>) -> MergeReport {
    apply_remote(store, &mut clock(), incoming, NOW)
}

fn stored(store: &MemoryStore, id: u128) -> StoredItem {
    store.get(&uuid(id)).expect("item is in the store")
}

fn hlcs(versions: &[EncryptedItem]) -> Vec<Hlc> {
    versions.iter().map(|v| v.hlc).collect()
}

// ---------------------------------------------------------------------------
// Real envelopes, for the verified merge
// ---------------------------------------------------------------------------

fn account_key() -> SecretKey32 {
    SecretKey32::from_bytes([7; 32])
}

fn other_key() -> SecretKey32 {
    SecretKey32::from_bytes([8; 32])
}

fn note(id: u128) -> Item {
    Item {
        id: uuid(id),
        kind: ItemKind::SecureNote,
        name: format!("note {id}"),
        folder_id: None,
        favorite: false,
        icon: None,
        notes: "private text".into(),
        custom_fields: Vec::new(),
        password_history: Vec::new(),
        created_ms: 1,
        updated_ms: 1,
    }
}

fn sealed(id: u128, hlc: Hlc, prev_hlc: Option<Hlc>) -> EncryptedItem {
    encrypt_item(&account_key(), &note(id), hlc, prev_hlc, &[]).expect("encrypts")
}

fn verified(
    store: &mut MemoryStore,
    clock: &mut HlcClock,
    incoming: Vec<EncryptedItem>,
) -> MergeReport {
    apply_remote_verified(store, clock, &account_key(), incoming, NOW)
}

// ---------------------------------------------------------------------------
// Insert, idempotence, ordering
// ---------------------------------------------------------------------------

#[test]
fn new_item_inserted() {
    let mut store = MemoryStore::new();
    let v1 = live(1, at(10), None);

    let report = remote(&mut store, vec![v1.clone()]);

    assert_eq!(
        report,
        MergeReport {
            applied: vec![uuid(1)],
            ..MergeReport::default()
        }
    );
    let item = stored(&store, 1);
    assert_eq!(item.current, v1);
    assert!(item.history.is_empty());
    assert!(!item.conflict);
    assert!(item.local_seq > 0);
}

#[test]
fn same_version_twice_is_ignored() {
    let mut store = MemoryStore::new();
    let v1 = live(1, at(10), None);
    remote(&mut store, vec![v1.clone()]);
    let before = stored(&store, 1);

    let report = remote(&mut store, vec![v1.clone()]);

    assert!(report.applied.is_empty());
    assert_eq!(report.ignored, vec![uuid(1)]);
    assert_eq!(
        stored(&store, 1),
        before,
        "an idempotent merge must not touch the item, local_seq included"
    );
    assert!(store.changed_since(before.local_seq).is_empty());
}

#[test]
fn newer_wins_older_goes_to_history() {
    let mut store = MemoryStore::new();
    let v1 = live(1, at(10), None);
    let v2 = live(1, at(20), Some(v1.hlc));
    remote(&mut store, vec![v1.clone()]);
    let seq_after_v1 = stored(&store, 1).local_seq;

    let report = remote(&mut store, vec![v2.clone()]);

    assert_eq!(report.applied, vec![uuid(1)]);
    let item = stored(&store, 1);
    assert_eq!(item.current, v2);
    assert_eq!(item.history, vec![v1]);
    assert!(
        item.local_seq > seq_after_v1,
        "a new current needs a new local_seq"
    );
}

#[test]
fn older_remote_goes_to_history_not_current() {
    let mut store = MemoryStore::new();
    let v1 = live(1, at(10), None);
    let v2 = live(1, at(20), Some(v1.hlc));
    remote(&mut store, vec![v2.clone()]);
    let seq_after_v2 = stored(&store, 1).local_seq;

    let report = remote(&mut store, vec![v1.clone()]);

    assert_eq!(report.applied, vec![uuid(1)]);
    let item = stored(&store, 1);
    assert_eq!(item.current, v2);
    assert_eq!(item.history, vec![v1]);
    assert!(!item.conflict);
    assert_eq!(
        item.local_seq, seq_after_v2,
        "the current version did not change, so there is nothing new to push"
    );
}

#[test]
fn history_is_sorted_by_hlc_whatever_the_arrival_order() {
    let mut store = MemoryStore::new();
    let v1 = live(1, at(10), None);
    let v2 = live(1, at(20), Some(v1.hlc));
    let v3 = live(1, at(30), Some(v2.hlc));
    let v4 = live(1, at(40), Some(v3.hlc));

    remote(&mut store, vec![v3, v1.clone(), v4.clone(), v2.clone()]);

    let item = stored(&store, 1);
    assert_eq!(item.current, v4);
    assert_eq!(hlcs(&item.history), vec![at(10), at(20), at(30)]);
    assert!(!item.conflict);
}

// ---------------------------------------------------------------------------
// Conflicts
// ---------------------------------------------------------------------------

#[test]
fn sequential_edit_is_not_conflict() {
    let mut store = MemoryStore::new();
    let v1 = live(1, at(10), None);
    let v2 = live(1, at(20), Some(v1.hlc));
    remote(&mut store, vec![v1]);

    let report = remote(&mut store, vec![v2]);

    assert!(!stored(&store, 1).conflict);
    assert!(report.conflicts.is_empty());
}

#[test]
fn concurrent_edits_keep_both_and_flag_conflict() {
    let mut store = MemoryStore::new();
    let base = live(1, at(10), None);
    // Two devices edit the same base version.
    let left = live(1, hlc(20, 0, 1), Some(base.hlc));
    let right = live(1, hlc(20, 0, 2), Some(base.hlc));
    remote(&mut store, vec![base.clone(), left.clone()]);
    assert!(!stored(&store, 1).conflict);

    let report = remote(&mut store, vec![right.clone()]);

    let item = stored(&store, 1);
    assert_eq!(item.current, right, "the greatest hlc wins");
    assert_eq!(item.history, vec![base, left], "the loser is kept");
    assert!(item.conflict);
    assert_eq!(report.applied, vec![uuid(1)]);
    assert_eq!(report.conflicts, vec![uuid(1)]);
}

#[test]
fn concurrent_edits_are_flagged_in_either_arrival_order() {
    let base = live(1, at(10), None);
    let left = live(1, hlc(20, 0, 1), Some(base.hlc));
    let right = live(1, hlc(20, 0, 2), Some(base.hlc));

    let mut winner_last = MemoryStore::new();
    remote(
        &mut winner_last,
        vec![base.clone(), left.clone(), right.clone()],
    );
    let mut winner_first = MemoryStore::new();
    remote(&mut winner_first, vec![base, right.clone(), left]);

    for store in [&winner_last, &winner_first] {
        let item = stored(store, 1);
        assert_eq!(item.current, right);
        assert!(item.conflict);
    }
}

#[test]
fn late_arrival_of_the_missing_version_clears_the_conflict() {
    let mut store = MemoryStore::new();
    let v1 = live(1, at(10), None);
    let v2 = live(1, at(20), Some(v1.hlc));
    let v3 = live(1, at(30), Some(v2.hlc));

    // v2 is not here yet: nothing shows that v3 descends from v1.
    remote(&mut store, vec![v1, v3]);
    assert!(stored(&store, 1).conflict);

    let report = remote(&mut store, vec![v2]);

    assert!(!stored(&store, 1).conflict);
    assert_eq!(report.applied, vec![uuid(1)]);
    assert!(report.conflicts.is_empty());
}

/// Base v1. Device A, offline, writes v2 on top of it. Device B writes v3 on top of v1 too, then
/// v4 on top of v3: nobody who wrote v3 or v4 has seen v2.
fn outrun_edit() -> [EncryptedItem; 4] {
    let v1 = live(1, at(10), None);
    let v2 = live(1, hlc(20, 0, 1), Some(v1.hlc));
    let v3 = live(1, hlc(30, 0, 2), Some(v1.hlc));
    let v4 = live(1, hlc(40, 0, 2), Some(v3.hlc));
    [v1, v2, v3, v4]
}

#[test]
fn an_edit_outrun_by_two_sequential_edits_is_a_conflict() {
    let [v1, v2, v3, v4] = outrun_edit();
    let mut store = MemoryStore::new();

    let report = remote(
        &mut store,
        vec![v1.clone(), v2.clone(), v3.clone(), v4.clone()],
    );

    let item = stored(&store, 1);
    assert_eq!(item.current, v4);
    assert_eq!(item.history, vec![v1, v2, v3]);
    assert!(item.conflict, "v2 was never seen by the author of v4");
    assert_eq!(
        report.conflicts,
        vec![uuid(1), uuid(1)],
        "flagged when v3 arrives, and still when v4 does"
    );
}

#[test]
fn an_ordinary_edit_does_not_clear_a_conflict() {
    let [v1, v2, v3, v4] = outrun_edit();
    let mut store = MemoryStore::new();
    remote(&mut store, vec![v1, v2.clone(), v3, v4.clone()]);

    apply_local(&mut store, live(1, at(50), Some(v4.hlc)));
    apply_local(&mut store, live(1, at(60), Some(at(50))));

    let item = stored(&store, 1);
    assert_eq!(item.current.hlc, at(60));
    assert!(item.conflict, "nobody has looked at v2 yet");
    assert_eq!(unresolved_heads(&item), vec![v2.hlc]);
}

#[test]
fn naming_the_unresolved_heads_clears_the_conflict() {
    let [v1, v2, v3, v4] = outrun_edit();
    let mut store = MemoryStore::new();
    remote(&mut store, vec![v1, v2.clone(), v3, v4.clone()]);
    let heads = unresolved_heads(&stored(&store, 1));
    assert_eq!(heads, vec![v2.hlc]);

    let v5 = resolving(1, at(50), v4.hlc, heads);
    let report = remote(&mut store, vec![v5.clone()]);

    let item = stored(&store, 1);
    assert_eq!(item.current, v5);
    assert!(!item.conflict);
    assert!(unresolved_heads(&item).is_empty());
    assert!(report.conflicts.is_empty());

    // An edit made on another device on top of v2, unknown to v5, is a new conflict.
    let v6 = live(1, hlc(45, 0, 1), Some(v2.hlc));
    remote(&mut store, vec![v6.clone()]);
    assert!(stored(&store, 1).conflict);
    assert_eq!(unresolved_heads(&stored(&store, 1)), vec![v6.hlc]);
}

#[test]
fn a_deletion_can_resolve_a_conflict() {
    let mut store = MemoryStore::new();
    let mut clock = clock();
    let base = sealed(1, at(10), None);
    let left = sealed(1, hlc(20, 0, 1), Some(base.hlc));
    let right = sealed(1, hlc(20, 0, 2), Some(base.hlc));
    verified(&mut store, &mut clock, vec![base, left, right.clone()]);
    let heads = unresolved_heads(&stored(&store, 1));

    let gone = tombstone(&account_key(), uuid(1), at(30), Some(right.hlc), &heads).unwrap();
    let report = verified(&mut store, &mut clock, vec![gone.clone()]);

    assert_eq!(report.applied, vec![uuid(1)]);
    assert_eq!(stored(&store, 1).current, gone);
    assert!(!stored(&store, 1).conflict);
}

#[test]
fn unresolved_heads_are_the_last_edits_of_each_unseen_line() {
    // Next to v1 -> current: a line of three edits, a line of one, and a version that merged two
    // others.
    let v1 = live(1, at(10), None);
    let line: Vec<_> = [(11, 10), (12, 11), (13, 12)]
        .map(|(wall, prev)| live(1, at(wall), Some(at(prev))))
        .into();
    let single = live(1, at(14), Some(v1.hlc));
    let (x, y) = (live(1, at(15), None), live(1, at(16), None));
    let both = resolving(1, at(17), x.hlc, vec![y.hlc]);
    let current = live(1, at(20), Some(v1.hlc));
    let mut store = MemoryStore::new();
    remote(&mut store, line);
    remote(&mut store, vec![v1, single, x, y, both, current]);

    assert_eq!(
        unresolved_heads(&stored(&store, 1)),
        vec![at(13), at(14), at(17)]
    );
}

#[test]
fn no_conflict_means_no_unresolved_head() {
    let mut store = MemoryStore::new();
    remote(&mut store, chain(1));
    assert!(unresolved_heads(&stored(&store, 1)).is_empty());
    remote(&mut store, chain(5));
    assert!(!stored(&store, 1).conflict);
    assert!(unresolved_heads(&stored(&store, 1)).is_empty());
}

#[test]
fn a_gap_can_be_resolved_and_stays_so_when_the_missing_version_arrives() {
    let versions = chain(4);
    let mut store = MemoryStore::new();
    // Version 3 is missing, so 4 leads nowhere: 1 and 2 read as unseen.
    remote(
        &mut store,
        vec![
            versions[0].clone(),
            versions[1].clone(),
            versions[3].clone(),
        ],
    );
    assert_eq!(unresolved_heads(&stored(&store, 1)), vec![at(2)]);

    remote(&mut store, vec![resolving(1, at(5), at(4), vec![at(2)])]);
    assert!(!stored(&store, 1).conflict);
    remote(&mut store, vec![versions[2].clone()]);
    assert!(!stored(&store, 1).conflict);
}

#[test]
fn forged_cycles_terminate_and_can_be_resolved() {
    // Only the unverified path can see these: versions that name themselves, each other, or newer
    // ones.
    let mut looped = live(1, at(10), Some(at(10)));
    looped.merged = vec![at(10), at(10)];
    let mut a = live(1, at(11), Some(at(12)));
    a.merged = vec![at(40), at(12)];
    let b = live(1, at(12), Some(at(11)));
    let mut current = live(1, at(20), Some(at(20)));
    current.merged = vec![at(99), at(20)];
    let mut store = MemoryStore::new();
    remote(&mut store, vec![looped, a, b, current]);

    let item = stored(&store, 1);
    assert!(item.conflict);
    assert_eq!(
        unresolved_heads(&item),
        vec![at(10), at(12)],
        "a cycle is named once, by its newest version"
    );

    remote(
        &mut store,
        vec![resolving(1, at(30), at(20), vec![at(10), at(12)])],
    );
    assert!(!stored(&store, 1).conflict);

    // A version older than a cycle, but descending from it, is its only head.
    let (x, y) = (live(3, at(11), Some(at(12))), live(3, at(12), Some(at(11))));
    let below = live(3, at(10), Some(at(11)));
    remote(&mut store, vec![x, y, below, live(3, at(20), None)]);
    assert_eq!(unresolved_heads(&stored(&store, 3)), vec![at(10)]);

    // A cycle through the current version makes the others its ancestors.
    remote(&mut store, vec![live(2, at(1), Some(at(2)))]);
    remote(&mut store, vec![live(2, at(2), Some(at(1)))]);
    assert!(!stored(&store, 2).conflict);
}

// ---------------------------------------------------------------------------
// Tombstones
// ---------------------------------------------------------------------------

#[test]
fn tombstone_newer_deletes() {
    let mut store = MemoryStore::new();
    let v1 = live(1, at(10), None);
    let gone = dead(1, at(20), Some(v1.hlc));
    remote(&mut store, vec![v1.clone()]);

    remote(&mut store, vec![gone.clone()]);

    let item = stored(&store, 1);
    assert_eq!(item.current, gone);
    assert!(item.current.deleted);
    assert_eq!(item.history, vec![v1]);
    assert!(!item.conflict);
}

#[test]
fn edit_newer_than_tombstone_resurrects() {
    let mut store = MemoryStore::new();
    let v1 = live(1, at(10), None);
    let gone = dead(1, at(20), Some(v1.hlc));
    let back = live(1, at(30), Some(gone.hlc));
    remote(&mut store, vec![v1, gone.clone()]);

    remote(&mut store, vec![back.clone()]);

    let item = stored(&store, 1);
    assert_eq!(item.current, back);
    assert!(!item.current.deleted);
    assert_eq!(item.history.last(), Some(&gone));
    assert!(!item.conflict);
}

#[test]
fn older_edit_does_not_resurrect_a_tombstone() {
    let mut store = MemoryStore::new();
    let v1 = live(1, at(10), None);
    let gone = dead(1, at(30), Some(v1.hlc));
    // A concurrent edit of v1, older than the deletion.
    let stray = live(1, at(20), Some(v1.hlc));
    remote(&mut store, vec![v1, gone.clone()]);

    remote(&mut store, vec![stray]);

    let item = stored(&store, 1);
    assert_eq!(item.current, gone);
    assert!(
        item.conflict,
        "the deletion did not follow the stray edit: that is a conflict"
    );
}

// ---------------------------------------------------------------------------
// History cap
// ---------------------------------------------------------------------------

/// `count` versions of item 1 at wall time 1..=count, each following the previous one.
fn chain(count: u64) -> Vec<EncryptedItem> {
    let mut versions: Vec<EncryptedItem> = Vec::new();
    for wall in 1..=count {
        let prev = versions.last().map(|v| v.hlc);
        versions.push(live(1, at(wall), prev));
    }
    versions
}

#[test]
fn history_cap_is_twenty() {
    assert_eq!(HISTORY_CAP, 20);
}

#[test]
fn history_capped_at_20_keeps_most_recent() {
    let mut store = MemoryStore::new();
    let versions = chain(25);
    for v in &versions {
        remote(&mut store, vec![v.clone()]);
    }

    let item = stored(&store, 1);
    assert_eq!(item.current, versions[24]);
    assert_eq!(item.history.len(), HISTORY_CAP);
    assert_eq!(
        item.history,
        versions[4..24].to_vec(),
        "the 20 versions just before the current one"
    );
    assert!(!item.conflict);
}

#[test]
fn history_cap_applies_when_everything_arrives_at_once_too() {
    let mut store = MemoryStore::new();
    let mut versions = chain(25);
    versions.reverse();

    remote(&mut store, versions.clone());

    let item = stored(&store, 1);
    assert_eq!(item.current.hlc, at(25));
    assert_eq!(hlcs(&item.history), (5..=24).map(at).collect::<Vec<_>>());
}

#[test]
fn an_edit_older_than_the_whole_history_is_reported_as_dropped() {
    let mut store = MemoryStore::new();
    let versions = chain(25);
    remote(&mut store, versions.clone());
    let before = stored(&store, 1);

    // A concurrent edit of version 2 that nobody here has ever seen, next to a duplicate of a
    // version that is still in the history.
    let late = live(1, hlc(3, 0, 2), Some(at(2)));
    let report = remote(&mut store, vec![late.clone(), versions[10].clone()]);

    assert_eq!(
        report,
        MergeReport {
            dropped: vec![uuid(1)],
            ignored: vec![uuid(1)],
            ..MergeReport::default()
        }
    );
    assert_eq!(stored(&store, 1), before);

    // The report depends on the order of delivery, the stored state does not: had the edit come
    // first, it would have been applied, then pushed out without a word.
    let mut early = MemoryStore::new();
    let mut order = vec![late];
    order.extend(versions);
    let report = remote(&mut early, order);
    assert_eq!(report.applied.len(), 26);
    assert!(report.dropped.is_empty());
    assert_eq!(state(&early, uuid(1)), state(&store, uuid(1)));
}

#[test]
fn a_version_delivered_again_after_leaving_the_history_is_dropped_too() {
    // The store does not remember what it evicted, so this looks the same as an edit never seen.
    let mut store = MemoryStore::new();
    let versions = chain(25);
    for version in &versions {
        assert_eq!(remote(&mut store, vec![version.clone()]).applied, [uuid(1)]);
    }
    let before = stored(&store, 1);

    let report = remote(&mut store, vec![versions[0].clone()]);

    assert_eq!(report.dropped, vec![uuid(1)]);
    assert!(report.ignored.is_empty());
    assert!(report.applied.is_empty());
    assert_eq!(stored(&store, 1), before);
}

#[test]
fn edits_over_a_skewed_version_overflow_the_history_without_a_conflict() {
    // A version from a device whose clock is far ahead, then 30 edits made here with a sane
    // clock: `edit_hlc` keeps each one newer than the one it follows.
    let mut store = MemoryStore::new();
    let mut mine = clock();
    let first = live(1, at(NOW + 10 * MAX_DRIFT_MS), None);
    apply_remote(&mut store, &mut mine, vec![first], NOW);
    for n in 0..30 {
        let current = stored(&store, 1).current.hlc;
        let stamp = edit_hlc(&mut mine, Some(&current), NOW + n);
        assert!(stamp > current);
        apply_local(&mut store, live(1, stamp, Some(current)));
        assert!(!stored(&store, 1).conflict);
    }
    assert_eq!(stored(&store, 1).history.len(), HISTORY_CAP);
}

#[test]
fn a_version_older_than_the_one_it_follows_never_reaches_a_client() {
    // The cap guarantee needs every version to be newer than the one it follows. `odd` is not
    // (something `edit_hlc` never does): the library refuses to write it, and a client refuses to
    // merge it even when it is authentic.
    let ahead = sealed(1, at(10), None);
    let written = tombstone(&account_key(), uuid(1), at(1), Some(ahead.hlc), &[]);
    assert!(matches!(written, Err(CoreError::Malformed(_))));

    let mut aad = b"sanctum/v2/item".to_vec();
    aad.extend_from_slice(uuid(1).as_bytes());
    aad.extend_from_slice(&at(1).to_bytes());
    aad.push(1);
    aad.extend_from_slice(&ahead.hlc.to_bytes());
    aad.extend_from_slice(&[0, 1]);
    let tombstone_key = hkdf32(account_key().expose(), b"sanctum/v2/tombstone");
    let odd = EncryptedItem {
        blob: seal(&tombstone_key, b"", &aad),
        ..dead(1, at(1), Some(ahead.hlc))
    };
    let mut store = MemoryStore::new();
    let report = verified(&mut store, &mut clock(), vec![ahead.clone(), odd]);

    assert_eq!(report.applied, vec![uuid(1)]);
    assert_eq!(report.rejected, vec![uuid(1)]);
    assert_eq!(stored(&store, 1).current, ahead);
    assert!(stored(&store, 1).history.is_empty());
}

#[test]
fn the_relay_merges_versions_that_follow_newer_ones_in_any_order() {
    // Without the key nothing is checked. `odd` is older than `ahead`, which it follows; once it
    // is dropped, the way to `ahead` is gone although `ahead` is still there, and the relay's flag
    // is wrong. What matters is that every order gives the same state.
    let ahead = live(1, at(10), None);
    let odd = live(1, at(1), Some(ahead.hlc));
    let mut versions = vec![ahead, odd.clone()];
    let mut prev = odd.hlc;
    for wall in 11..=30 {
        versions.push(live(1, at(wall), Some(prev)));
        prev = at(wall);
    }
    let want = expected(&versions, uuid(1));

    for start in 0..versions.len() {
        let mut order = versions.clone();
        order.rotate_left(start);
        for order in [order.clone(), order.into_iter().rev().collect()] {
            let mut store = MemoryStore::new();
            for version in order {
                remote(&mut store, vec![version]);
            }
            assert_eq!(state(&store, uuid(1)), want);
            let item = stored(&store, 1);
            assert!(!hlcs(&item.history).contains(&odd.hlc));
            assert!(item.conflict);
            assert_eq!(unresolved_heads(&item), vec![at(10)]);
        }
    }
}

#[test]
fn an_unseen_edit_pushed_out_of_the_history_is_no_longer_reported() {
    let mut store = MemoryStore::new();
    remote(&mut store, chain(5));
    // Concurrent with version 3.
    remote(&mut store, vec![live(1, hlc(3, 0, 2), Some(at(2)))]);
    let mut prev = at(5);
    for wall in 6..=23 {
        remote(&mut store, vec![live(1, at(wall), Some(prev))]);
        prev = at(wall);
        assert!(stored(&store, 1).conflict, "{wall}");
    }
    // 20 versions are now newer than the stray edit, not counting the current one.
    remote(&mut store, vec![live(1, at(24), Some(prev))]);
    assert!(!stored(&store, 1).conflict);
}

// ---------------------------------------------------------------------------
// Several items, local_seq, changed_since
// ---------------------------------------------------------------------------

#[test]
fn items_are_merged_independently() {
    let mut store = MemoryStore::new();
    let a1 = live(1, at(10), None);
    let b1 = live(2, at(5), None);
    let a2 = live(1, at(20), Some(a1.hlc));

    let report = remote(&mut store, vec![a1, b1.clone(), a2.clone()]);

    assert_eq!(report.applied, vec![uuid(1), uuid(2), uuid(1)]);
    assert_eq!(stored(&store, 1).current, a2);
    assert_eq!(stored(&store, 2).current, b1);
    assert!(stored(&store, 2).history.is_empty());
}

#[test]
fn local_seq_increases_with_each_new_current() {
    let mut store = MemoryStore::new();
    remote(&mut store, vec![live(1, at(10), None)]);
    let first = stored(&store, 1).local_seq;
    remote(&mut store, vec![live(2, at(10), None)]);
    let second = stored(&store, 2).local_seq;
    remote(&mut store, vec![live(1, at(20), Some(at(10)))]);
    let third = stored(&store, 1).local_seq;

    assert!(first < second);
    assert!(second < third);
}

#[test]
fn changed_since_returns_the_current_versions_after_a_seq() {
    let mut store = MemoryStore::new();
    let a1 = live(1, at(10), None);
    let b1 = live(2, at(10), None);
    remote(&mut store, vec![a1.clone(), b1.clone()]);
    let mark = stored(&store, 2).local_seq;
    let a2 = live(1, at(20), Some(a1.hlc));
    remote(&mut store, vec![a2.clone()]);

    assert_eq!(store.changed_since(mark), vec![a2.clone()]);
    let mut everything = store.changed_since(0);
    everything.sort_by_key(|e| e.id);
    assert_eq!(everything, vec![a2, b1]);
    assert!(store.changed_since(stored(&store, 1).local_seq).is_empty());
}

#[test]
fn changed_since_hands_out_only_the_current_version() {
    let mut store = MemoryStore::new();
    let v1 = live(1, at(10), None);
    let v2 = live(1, at(20), Some(v1.hlc));
    remote(&mut store, vec![v1, v2.clone()]);

    assert_eq!(store.changed_since(0), vec![v2]);
}

// ---------------------------------------------------------------------------
// apply_local
// ---------------------------------------------------------------------------

#[test]
fn apply_local_inserts_and_supersedes() {
    let mut store = MemoryStore::new();
    let v1 = live(1, at(10), None);
    let v2 = live(1, at(20), Some(v1.hlc));

    apply_local(&mut store, v1.clone());
    assert_eq!(stored(&store, 1).current, v1);
    let seq1 = stored(&store, 1).local_seq;

    apply_local(&mut store, v2.clone());
    let item = stored(&store, 1);
    assert_eq!(item.current, v2);
    assert_eq!(item.history, vec![v1]);
    assert!(!item.conflict);
    assert!(item.local_seq > seq1);
}

#[test]
fn apply_local_follows_the_same_rules_as_remote() {
    // Same versions, one store through apply_local, the other through apply_remote.
    let base = live(1, at(10), None);
    let left = live(1, hlc(20, 0, 1), Some(base.hlc));
    let right = live(1, hlc(20, 0, 2), Some(base.hlc));
    let gone = dead(2, at(5), None);

    let mut local = MemoryStore::new();
    for v in [&base, &right, &gone, &left, &base] {
        apply_local(&mut local, v.clone());
    }
    let mut via_remote = MemoryStore::new();
    remote(&mut via_remote, vec![base.clone(), right, gone, left, base]);

    for id in [1, 2] {
        let (a, b) = (stored(&local, id), stored(&via_remote, id));
        assert_eq!(
            (a.current, a.history, a.conflict),
            (b.current, b.history, b.conflict)
        );
    }
}

// ---------------------------------------------------------------------------
// Clock handling
// ---------------------------------------------------------------------------

#[test]
fn remote_merge_moves_the_clock_past_what_it_saw() {
    let mut store = MemoryStore::new();
    let mut clock = clock();
    let seen = hlc(NOW + 5_000, 7, 3);

    apply_remote(&mut store, &mut clock, vec![live(1, seen, None)], NOW);

    // The next local edit is ordered after the remote version it follows.
    assert!(clock.tick(NOW) > seen);
}

#[test]
fn skewed_remote_is_stored_and_reported() {
    let mut store = MemoryStore::new();
    let mut clock = clock();
    let before = clock.last();
    let far_future = at(NOW + MAX_DRIFT_MS + 1);
    let v = live(1, far_future, None);

    let report = apply_remote(&mut store, &mut clock, vec![v.clone()], NOW);

    assert_eq!(report.skewed, vec![uuid(1)]);
    assert_eq!(
        report.applied,
        vec![uuid(1)],
        "a skewed version is still merged"
    );
    assert_eq!(stored(&store, 1).current, v);
    assert_eq!(
        clock.last(),
        before,
        "a skewed timestamp must not drag the clock"
    );
}

#[test]
fn a_remote_just_inside_the_drift_limit_is_not_skewed() {
    let mut store = MemoryStore::new();
    let report = remote(&mut store, vec![live(1, at(NOW + MAX_DRIFT_MS), None)]);

    assert!(report.skewed.is_empty());
    assert_eq!(report.applied, vec![uuid(1)]);
}

// ---------------------------------------------------------------------------
// Same hlc, different content
// ---------------------------------------------------------------------------

#[test]
fn same_hlc_different_content_converges() {
    // Two records claiming the same hlc but not the same content: only a bug or a forgery gets
    // here, yet every device must still end up with the same one.
    let a = raw(1, at(10), None, false, 1);
    let b = raw(1, at(10), None, false, 2);
    let c = raw(1, at(10), None, true, 2);

    let mut orders: Vec<Vec<EncryptedItem>> = Vec::new();
    for order in [
        [0, 1, 2],
        [2, 1, 0],
        [1, 0, 2],
        [1, 2, 0],
        [0, 2, 1],
        [2, 0, 1],
    ] {
        orders.push(order.iter().map(|&i| [&a, &b, &c][i].clone()).collect());
    }

    let mut results = Vec::new();
    for order in orders {
        // One batch, and one version at a time.
        let mut batch = MemoryStore::new();
        remote(&mut batch, order.clone());
        let mut one_by_one = MemoryStore::new();
        for v in order {
            remote(&mut one_by_one, vec![v]);
        }
        for store in [batch, one_by_one] {
            let item = stored(&store, 1);
            assert!(item.history.is_empty(), "the loser is dropped, not kept");
            results.push(item.current);
        }
    }

    assert!(results.windows(2).all(|pair| pair[0] == pair[1]));
    // The larger serialization wins; both live variants and the tombstone are candidates.
    let expected = [&a, &b, &c]
        .into_iter()
        .max_by_key(|e| serde_json::to_vec(e).unwrap())
        .unwrap()
        .clone();
    assert_eq!(results[0], expected);
}

// ---------------------------------------------------------------------------
// What the relay refuses
// ---------------------------------------------------------------------------

#[test]
fn the_relay_refuses_a_merged_list_over_the_cap() {
    let mut store = MemoryStore::new();
    let mut clock = clock();
    let v1 = live(1, at(50), None);
    apply_remote(&mut store, &mut clock, vec![v1.clone()], NOW);
    let (before, clock_before) = (stored(&store, 1), clock.last());

    let entries = |count: usize| (1..=count as u64).map(at).collect::<Vec<_>>();
    let too_long = resolving(1, at(NOW + 5_000), v1.hlc, entries(HISTORY_CAP + 1));
    let new_item = resolving(2, at(60), at(59), entries(1_000));
    let report = apply_remote(&mut store, &mut clock, vec![too_long, new_item], NOW);

    assert_eq!(
        report,
        MergeReport {
            rejected: vec![uuid(1), uuid(2)],
            ..MergeReport::default()
        }
    );
    assert_eq!(stored(&store, 1), before);
    assert!(store.get(&uuid(2)).is_none());
    assert_eq!(clock.last(), clock_before);

    // Only the length is checked: the relay cannot tell more without the key.
    let mut backwards = entries(HISTORY_CAP);
    backwards.reverse();
    let longest = resolving(1, at(70), v1.hlc, backwards);
    let report = apply_remote(&mut store, &mut clock, vec![longest.clone()], NOW);
    assert_eq!(report.applied, vec![uuid(1)]);
    assert_eq!(stored(&store, 1).current, longest);
}

// ---------------------------------------------------------------------------
// Verified merge
// ---------------------------------------------------------------------------

#[test]
fn valid_items_applied_by_verified_merge() {
    let mut store = MemoryStore::new();
    let mut clock = clock();
    let v1 = sealed(1, at(10), None);
    let v2 = encrypt_item(&account_key(), &note(1), at(20), Some(v1.hlc), &[]).unwrap();
    let gone = tombstone(&account_key(), uuid(2), at(15), None, &[]).unwrap();

    let report = verified(
        &mut store,
        &mut clock,
        vec![v1.clone(), v2.clone(), gone.clone()],
    );

    assert_eq!(report.applied, vec![uuid(1), uuid(1), uuid(2)]);
    assert!(report.rejected.is_empty());
    assert!(report.ignored.is_empty());
    assert_eq!(stored(&store, 1).current, v2);
    assert_eq!(stored(&store, 1).history, vec![v1]);
    assert_eq!(stored(&store, 2).current, gone);
}

#[test]
fn forged_tombstone_is_rejected_by_verified_merge() {
    let mut store = MemoryStore::new();
    let mut clock = clock();
    let real = sealed(1, at(10), None);
    verified(&mut store, &mut clock, vec![real.clone()]);
    let before = stored(&store, 1);
    let clock_before = clock.last();

    // A server (or anyone without the account key) deletes the item in the future.
    let forged = tombstone(&other_key(), uuid(1), at(20), Some(real.hlc), &[]).unwrap();
    let report = verified(&mut store, &mut clock, vec![forged]);

    assert_eq!(report.rejected, vec![uuid(1)]);
    assert!(report.applied.is_empty());
    assert!(report.ignored.is_empty());
    assert_eq!(stored(&store, 1), before, "the forgery must leave no trace");
    assert!(!stored(&store, 1).current.deleted);
    assert_eq!(
        clock.last(),
        clock_before,
        "a rejected record must not move the clock"
    );
}

#[test]
fn a_live_item_with_its_deleted_flag_flipped_is_rejected() {
    let mut store = MemoryStore::new();
    let mut clock = clock();
    let real = sealed(1, at(10), None);
    let mut flipped = sealed(1, at(20), Some(real.hlc));
    flipped.deleted = true;
    flipped.wrapped_item_key.clear();

    let report = verified(&mut store, &mut clock, vec![real, flipped]);

    assert_eq!(report.rejected, vec![uuid(1)]);
    assert!(!stored(&store, 1).current.deleted);
}

#[test]
fn tampered_item_is_rejected() {
    let mut store = MemoryStore::new();
    let mut clock = clock();

    let mut altered_blob = sealed(1, at(10), None);
    let last = altered_blob.blob.len() - 1;
    altered_blob.blob[last] ^= 1;

    let mut moved = sealed(2, at(10), None);
    moved.id = uuid(3);

    let mut replayed = sealed(4, at(10), None);
    replayed.hlc = at(99);

    let mut rewritten_lineage = sealed(5, at(10), None);
    rewritten_lineage.prev_hlc = Some(at(1));

    let wrong_account = encrypt_item(&other_key(), &note(6), at(10), None, &[]).unwrap();

    let report = verified(
        &mut store,
        &mut clock,
        vec![
            altered_blob,
            moved,
            replayed,
            rewritten_lineage,
            wrong_account,
        ],
    );

    assert_eq!(
        report.rejected,
        vec![uuid(1), uuid(3), uuid(4), uuid(5), uuid(6)]
    );
    assert!(report.applied.is_empty());
    assert!(store.changed_since(0).is_empty(), "nothing was stored");
}

#[test]
fn verified_merge_keeps_the_good_records_of_a_mixed_batch() {
    let mut store = MemoryStore::new();
    let mut clock = clock();
    let good = sealed(1, at(10), None);
    let forged = tombstone(&other_key(), uuid(2), at(10), None, &[]).unwrap();
    let also_good = sealed(3, at(10), None);

    let report = verified(
        &mut store,
        &mut clock,
        vec![good.clone(), forged, also_good.clone()],
    );

    assert_eq!(report.applied, vec![uuid(1), uuid(3)]);
    assert_eq!(report.rejected, vec![uuid(2)]);
    assert_eq!(stored(&store, 1).current, good);
    assert_eq!(stored(&store, 3).current, also_good);
    assert!(store.get(&uuid(2)).is_none());
}

#[test]
fn verified_merge_still_reports_skew_and_conflicts() {
    let mut store = MemoryStore::new();
    let mut clock = clock();
    let base = sealed(1, at(10), None);
    let left = sealed(1, hlc(20, 0, 1), Some(base.hlc));
    let right = sealed(1, hlc(20, 0, 2), Some(base.hlc));
    let skewed = sealed(2, at(NOW + MAX_DRIFT_MS + 1), None);

    let report = verified(
        &mut store,
        &mut clock,
        vec![base, left, right, skewed.clone()],
    );

    assert_eq!(report.conflicts, vec![uuid(1)]);
    assert_eq!(report.skewed, vec![uuid(2)]);
    assert_eq!(stored(&store, 2).current, skewed);
}

#[test]
fn verified_merge_is_idempotent() {
    let mut store = MemoryStore::new();
    let mut clock = clock();
    let v1 = sealed(1, at(10), None);
    verified(&mut store, &mut clock, vec![v1.clone()]);

    let report = verified(&mut store, &mut clock, vec![v1]);

    assert_eq!(report.ignored, vec![uuid(1)]);
    assert!(report.applied.is_empty());
    assert!(report.rejected.is_empty());
}

// ---------------------------------------------------------------------------
// Account key rotation
// ---------------------------------------------------------------------------

fn key_b() -> SecretKey32 {
    SecretKey32::from_bytes([42; 32])
}

#[test]
fn rotation_versions_win_and_converge() {
    let (a, b) = (account_key(), key_b());
    // Three items under key A: one edited twice, one untouched, one deleted.
    let v1 = encrypt_item(&a, &note(1), at(10), None, &[]).unwrap();
    let v2 = encrypt_item(&a, &note(1), at(20), Some(v1.hlc), &[]).unwrap();
    let only = encrypt_item(&a, &note(2), at(10), None, &[]).unwrap();
    let before = encrypt_item(&a, &note(3), at(10), None, &[]).unwrap();
    let gone = tombstone(&a, uuid(3), at(30), Some(before.hlc), &[]).unwrap();
    let old_versions = vec![v1, v2.clone(), only.clone(), before, gone.clone()];

    let mut first = MemoryStore::new();
    let mut second = MemoryStore::new();
    for store in [&mut first, &mut second] {
        let report = apply_remote_verified(store, &mut clock(), &a, old_versions.clone(), NOW);
        assert!(report.rejected.is_empty());
    }

    // Rotation: every current version is re-encrypted as a new version, under key B.
    let rotated: Vec<EncryptedItem> = [(&v2, 101), (&only, 102), (&gone, 103)]
        .into_iter()
        .map(|(e, wall)| reencrypt_item(&a, &b, e, at(wall)).unwrap())
        .collect();

    // Two devices receive them in different orders and groupings.
    let report = apply_remote_verified(&mut first, &mut clock(), &b, rotated.clone(), NOW);
    assert_eq!(report.applied, vec![uuid(1), uuid(2), uuid(3)]);
    let mut reversed = rotated.clone();
    reversed.reverse();
    for e in reversed {
        let report = apply_remote_verified(&mut second, &mut clock(), &b, vec![e], NOW);
        assert!(report.rejected.is_empty());
    }

    for n in 1..=3 {
        let (x, y) = (stored(&first, n), stored(&second, n));
        assert_eq!(
            (&x.current, &x.history, x.conflict),
            (&y.current, &y.history, y.conflict)
        );
        // The rotated version is the current one, authentic under B, and follows the old one.
        verify_item(&b, &x.current).unwrap();
        assert!(rotated.contains(&x.current));
        assert_eq!(x.current.prev_hlc, x.history.last().map(|h| h.hlc));
        assert!(!x.conflict);
    }
    assert!(stored(&first, 3).current.deleted);
}

#[test]
fn rotation_keeps_a_pending_conflict_visible() {
    let (a, b) = (account_key(), key_b());
    let base = sealed(1, at(10), None);
    let left = sealed(1, hlc(20, 0, 1), Some(base.hlc));
    let right = sealed(1, hlc(20, 0, 2), Some(base.hlc));
    let mut store = MemoryStore::new();
    verified(
        &mut store,
        &mut clock(),
        vec![base, left.clone(), right.clone()],
    );
    assert!(stored(&store, 1).conflict);

    let rotated = reencrypt_item(&a, &b, &right, at(100)).unwrap();
    apply_remote_verified(&mut store, &mut clock(), &b, vec![rotated.clone()], NOW);

    let item = stored(&store, 1);
    assert_eq!(item.current, rotated);
    assert!(item.conflict);
    assert_eq!(unresolved_heads(&item), vec![left.hlc]);
}

#[test]
fn a_record_sealed_under_the_old_key_is_rejected_after_rotation() {
    let (a, b) = (account_key(), key_b());
    let old = encrypt_item(&a, &note(1), at(10), None, &[]).unwrap();
    let mut store = MemoryStore::new();
    apply_remote_verified(&mut store, &mut clock(), &a, vec![old.clone()], NOW);
    let rotated = reencrypt_item(&a, &b, &old, at(100)).unwrap();
    apply_remote_verified(&mut store, &mut clock(), &b, vec![rotated.clone()], NOW);

    // A revoked device, still holding key A, pushes a newer edit and a deletion.
    let stale_edit = encrypt_item(&a, &note(1), at(200), Some(rotated.hlc), &[]).unwrap();
    let stale_delete = tombstone(&a, uuid(1), at(201), Some(rotated.hlc), &[]).unwrap();
    let report = apply_remote_verified(
        &mut store,
        &mut clock(),
        &b,
        vec![stale_edit, stale_delete],
        NOW,
    );

    assert_eq!(report.rejected, vec![uuid(1), uuid(1)]);
    assert_eq!(stored(&store, 1).current, rotated);
}

// ---------------------------------------------------------------------------
// Stamping an edit
// ---------------------------------------------------------------------------

#[test]
fn edit_on_top_of_skewed_version_wins() {
    let mut store = MemoryStore::new();
    let mut mine = clock();
    let skewed = live(1, at(NOW + MAX_DRIFT_MS + 5_000), None);
    let report = apply_remote(&mut store, &mut mine, vec![skewed.clone()], NOW);
    assert_eq!(report.skewed, vec![uuid(1)]);

    // A plain tick is older than the skewed version: an edit stamped with it would lose.
    assert!(clock().tick(NOW) < skewed.hlc);

    let stamp = edit_hlc(&mut mine, Some(&skewed.hlc), NOW);

    assert!(stamp > skewed.hlc);
    assert_eq!(stamp.device, DeviceId([9; 16]), "stamped by this clock");
    let edit = live(1, stamp, Some(skewed.hlc));
    apply_local(&mut store, edit.clone());
    let item = stored(&store, 1);
    assert_eq!(item.current, edit);
    assert_eq!(item.history, vec![skewed]);
    assert!(!item.conflict);
    // The clock itself was not dragged into the far future.
    assert!(mine.last().wall_ms <= NOW);
}

#[test]
fn edit_hlc_without_a_current_version_is_a_plain_tick() {
    let mut clock_a = clock();
    let mut clock_b = clock();
    assert_eq!(edit_hlc(&mut clock_a, None, NOW), clock_b.tick(NOW));
    assert_eq!(edit_hlc(&mut clock_a, None, NOW), clock_b.tick(NOW));
}

#[test]
fn edit_hlc_of_an_ordinary_version_is_a_plain_tick() {
    let mut clock_a = clock();
    let mut clock_b = clock();
    let current = hlc(NOW - 5_000, 3, 4);
    assert_eq!(
        edit_hlc(&mut clock_a, Some(&current), NOW),
        clock_b.tick(NOW)
    );
}

#[test]
fn edit_hlc_goes_one_step_past_a_current_that_is_ahead_of_the_clock() {
    let mut clock = clock();
    let current = hlc(NOW + 1_000, 5, 4);

    let stamp = edit_hlc(&mut clock, Some(&current), NOW);

    assert_eq!(stamp, hlc(NOW + 1_000, 6, 9));
    // Within the drift limit the clock follows, so later stamps stay above.
    assert!(clock.tick(NOW) > stamp);
}

#[test]
fn an_item_at_the_maximum_timestamp_can_only_be_copied() {
    let (a, b) = (account_key(), key_b());
    let last = hlc(u64::MAX, u32::MAX, 10);
    let stuck = encrypt_item(&a, &note(1), last, None, &[]).unwrap();
    let mut store = MemoryStore::new();
    let mut mine = clock();
    let report = verified(&mut store, &mut mine, vec![stuck.clone()]);
    assert_eq!((report.applied.len(), report.skewed.len()), (1, 1));

    // Nothing is above it for a device whose id is not greater (here 9, against 10): no edit,
    // deletion, resolution or rotation.
    let stamp = edit_hlc(&mut mine, Some(&last), NOW);
    assert!(stamp < last);
    let malformed = |result: Result<EncryptedItem, CoreError>| {
        assert!(matches!(result, Err(CoreError::Malformed(_))));
    };
    malformed(encrypt_item(&a, &note(1), stamp, Some(last), &[]));
    malformed(tombstone(&a, uuid(1), stamp, Some(last), &[]));
    malformed(reencrypt_item(&a, &b, &stuck, stamp));

    // A greater device id still has one step left.
    let mut greater = HlcClock::new(DeviceId([11; 16]));
    let stamp = edit_hlc(&mut greater, Some(&last), NOW);
    assert!(stamp > last);
    tombstone(&a, uuid(1), stamp, Some(last), &[]).unwrap();

    // The content is still readable, and the clock was not dragged along: a copy under a new id
    // is an ordinary item.
    let mut copy = decrypt_item(&a, &stuck).unwrap();
    copy.id = uuid(2);
    let stamp = edit_hlc(&mut mine, None, NOW);
    assert_eq!(stamp.wall_ms, NOW);
    let copied = encrypt_item(&a, &copy, stamp, None, &[]).unwrap();
    let next = edit_hlc(&mut mine, Some(&copied.hlc), NOW);
    reencrypt_item(&a, &b, &copied, next).unwrap();
}

#[test]
fn edit_hlc_rolls_over_to_the_next_millisecond_on_counter_overflow() {
    let mut clock = clock();
    let current = hlc(NOW + 1_000, u32::MAX, 4);

    assert_eq!(
        edit_hlc(&mut clock, Some(&current), NOW),
        hlc(NOW + 1_001, 0, 9)
    );
}

proptest! {
    #[test]
    fn edit_hlc_is_always_after_the_version_it_edits(
        wall_ms in 0u64..u64::MAX,
        counter in any::<u32>(),
        device in any::<u8>(),
        now_ms in any::<u64>(),
    ) {
        let current = hlc(wall_ms, counter, device);
        let mut clock = clock();

        let stamp = edit_hlc(&mut clock, Some(&current), now_ms);

        prop_assert!(stamp > current);
        prop_assert_eq!(stamp.device, DeviceId([9; 16]));
    }
}

// ---------------------------------------------------------------------------
// Convergence
// ---------------------------------------------------------------------------

/// A generated version, before it is given a lineage.
#[derive(Debug, Clone)]
struct Draft {
    item: u8,
    wall_ms: u64,
    counter: u32,
    device: u8,
    deleted: bool,
    /// Which version of the same item this one follows (modulo how many there are; 0 is the
    /// newest one it may follow).
    follows: Option<usize>,
    merges: Merges,
}

/// Which other versions of the same item a generated version resolves.
#[derive(Debug, Clone)]
enum Merges {
    /// Chosen like `Draft::follows`.
    Some(Vec<usize>),
    /// The newest ones it may name, as many as allowed.
    All,
    /// One entry too many, which not even the relay takes (`All` for an honest device).
    TooMany,
}

/// Which versions a generated one may follow or merge.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Links {
    /// Only older ones, and `merged` lists that are valid: what honest devices write.
    Honest,
    /// Any, itself included: cycles, unsorted lists, repetitions, lists that are too long. What the unverified path may
    /// receive.
    Any,
}

fn arb_draft() -> impl Strategy<Value = Draft> {
    (
        // Item 1 gets most of the versions, so that its history overflows more often than not.
        prop_oneof![5 => Just(0u8), 1 => Just(1u8), 1 => Just(2u8)],
        1u64..40,
        0u32..3,
        1u8..4,
        prop::bool::weighted(0.2),
        prop::option::weighted(0.9, prop_oneof![3 => Just(0usize), 1 => 0usize..64]),
        prop_oneof![
            5 => Just(Merges::Some(Vec::new())),
            2 => prop::collection::vec(0usize..64, 1..4).prop_map(Merges::Some),
            4 => Just(Merges::All),
            1 => Just(Merges::TooMany),
        ],
    )
        .prop_map(
            |(item, wall_ms, counter, device, deleted, follows, merges)| Draft {
                item,
                wall_ms,
                counter,
                device,
                deleted,
                follows,
                merges,
            },
        )
}

/// Turns drafts into versions linked to other versions of the same item through `prev_hlc` and
/// `merged`: chains, forks (concurrent edits), resolutions, tombstones in the middle of a chain
/// and, with `Links::Any`, duplicated hlcs (some with different content) and cycles. Up to 90
/// versions over 3 items, most of them on the first: enough to overflow the history of an item.
fn build(drafts: &[Draft], links: Links) -> Vec<EncryptedItem> {
    let stamp = |draft: &Draft| hlc(draft.wall_ms, draft.counter, draft.device);
    let mut versions: Vec<EncryptedItem> = Vec::new();
    for draft in drafts {
        let id = u128::from(draft.item) + 1;
        let own = stamp(draft);
        if links == Links::Honest && versions.iter().any(|v| (v.id, v.hlc) == (uuid(id), own)) {
            continue;
        }
        let candidates: BTreeSet<Hlc> = drafts
            .iter()
            .filter(|other| other.item == draft.item)
            .map(stamp)
            .filter(|h| links == Links::Any || *h < own)
            .collect();
        let candidates: Vec<Hlc> = candidates.into_iter().rev().collect();
        let pick = |k: &usize| candidates.get(k % candidates.len().max(1)).copied();
        let prev_hlc = draft.follows.as_ref().and_then(pick);
        let mut merged: Vec<Hlc> = match &draft.merges {
            Merges::Some(picks) => picks.iter().filter_map(pick).collect(),
            Merges::TooMany if links == Links::Any => {
                (0..=HISTORY_CAP).filter_map(|k| pick(&k)).collect()
            }
            Merges::All | Merges::TooMany => {
                let others = candidates.iter().filter(|h| Some(**h) != prev_hlc);
                others.take(HISTORY_CAP).copied().collect()
            }
        };
        if links == Links::Honest {
            merged.retain(|h| Some(*h) != prev_hlc);
            merged.sort();
            merged.dedup();
        }
        // The blob stands for the content: a deletion and a live edit never share it.
        let tag = u8::from(draft.deleted) + 2 * draft.device;
        versions.push(EncryptedItem {
            merged,
            ..raw(id, own, prev_hlc, draft.deleted, tag)
        });
    }
    versions
}

fn arb_versions_with(links: Links) -> impl Strategy<Value = Vec<EncryptedItem>> {
    prop::collection::vec(arb_draft(), 1..90).prop_map(move |drafts| build(&drafts, links))
}

fn arb_versions() -> impl Strategy<Value = Vec<EncryptedItem>> {
    prop_oneof![
        arb_versions_with(Links::Honest),
        arb_versions_with(Links::Any),
    ]
}

/// The versions, and a second, differently shuffled copy of the same versions.
fn arb_scenario() -> impl Strategy<Value = (Vec<EncryptedItem>, Vec<EncryptedItem>)> {
    arb_versions().prop_flat_map(|versions| {
        (
            Just(versions.clone()).prop_shuffle(),
            Just(versions).prop_shuffle(),
        )
    })
}

type State = (EncryptedItem, Vec<EncryptedItem>, bool);

fn state(store: &MemoryStore, id: Uuid) -> Option<State> {
    store
        .get(&id)
        .map(|item| (item.current, item.history, item.conflict))
}

/// Whether the relay takes this record at all.
fn acceptable(version: &EncryptedItem) -> bool {
    version.merged.len() <= HISTORY_CAP
}

/// What the state of item `id` has to be once `delivered` has been merged, worked out from the
/// set of versions alone, with none of the merge code: the records whose `merged` list is not too
/// long, one version per hlc (the greater
/// serialization when two differ), the newest `HISTORY_CAP + 1` of them, the last of which is
/// current, and a conflict if one of them is not among the ancestors of the current one.
fn expected(delivered: &[EncryptedItem], id: Uuid) -> Option<State> {
    let json = |e: &EncryptedItem| serde_json::to_vec(e).unwrap();
    let mut by_hlc: BTreeMap<Hlc, EncryptedItem> = BTreeMap::new();
    for version in delivered.iter().filter(|v| v.id == id && acceptable(v)) {
        match by_hlc.entry(version.hlc) {
            Entry::Vacant(slot) => {
                slot.insert(version.clone());
            }
            Entry::Occupied(mut slot) => {
                if json(version) > json(slot.get()) {
                    slot.insert(version.clone());
                }
            }
        }
    }
    let mut newest_first = by_hlc.into_values().rev().take(HISTORY_CAP + 1);
    let current = newest_first.next()?;
    let history: Vec<EncryptedItem> = newest_first.rev().collect();
    let known = ancestors(history.iter().chain([&current]), current.hlc);
    let conflict = history.iter().any(|v| !known.contains(&v.hlc));
    Some((current, history, conflict))
}

/// `from` and everything it descends from among `versions`, by the definition: starting with
/// `from`, add any version that one already in the set names as `prev_hlc` or in `merged`, until
/// there is nothing to add.
fn ancestors<'a>(
    versions: impl IntoIterator<Item = &'a EncryptedItem>,
    from: Hlc,
) -> BTreeSet<Hlc> {
    let versions: Vec<&EncryptedItem> = versions.into_iter().collect();
    let mut known = BTreeSet::from([from]);
    loop {
        let more: Vec<Hlc> = versions
            .iter()
            .map(|v| v.hlc)
            .filter(|h| !known.contains(h))
            .filter(|h| {
                versions.iter().any(|child| {
                    known.contains(&child.hlc)
                        && (child.prev_hlc == Some(*h) || child.merged.contains(h))
                })
            })
            .collect();
        if more.is_empty() {
            return known;
        }
        known.extend(more);
    }
}

/// Every version a store holds: the current one and the history of each of its items.
fn everything_in(store: &MemoryStore) -> Vec<EncryptedItem> {
    (1..=3)
        .filter_map(|n| store.get(&uuid(n)))
        .flat_map(|item| std::iter::once(item.current).chain(item.history))
        .collect()
}

#[test]
fn the_generator_often_overflows_the_history() {
    // The convergence properties are only worth something if the history cap is regularly
    // exercised: at least 30% of the scenarios must carry more than 21 distinct versions of one
    // item.
    let strategy = arb_versions();
    let mut runner = TestRunner::deterministic();
    let total = 300;
    let overflowing = (0..total)
        .filter(|_| {
            let versions = strategy.new_tree(&mut runner).unwrap().current();
            (1..=3).any(|n| {
                let mut distinct: Vec<Hlc> = versions
                    .iter()
                    .filter(|v| v.id == uuid(n) && acceptable(v))
                    .map(|v| v.hlc)
                    .collect();
                distinct.sort();
                distinct.dedup();
                distinct.len() > HISTORY_CAP + 1
            })
        })
        .count();

    assert!(
        overflowing * 10 >= total * 3,
        "only {overflowing} of {total} scenarios overflow the history"
    );
}

#[test]
fn the_generators_produce_conflicts_and_their_absence() {
    // Among histories that are full, the hardest case: at least 10% of each kind.
    for links in [Links::Honest, Links::Any] {
        let strategy = arb_versions_with(links);
        let mut runner = TestRunner::deterministic();
        let (mut with, mut without) = (0, 0);
        for _ in 0..300 {
            let versions = strategy.new_tree(&mut runner).unwrap().current();
            match expected(&versions, uuid(1)) {
                Some((_, history, conflict)) if history.len() == HISTORY_CAP => {
                    *(if conflict { &mut with } else { &mut without }) += 1;
                }
                _ => {}
            }
        }
        let total = with + without;
        assert!(
            total >= 90 && with * 10 >= total && without * 10 >= total,
            "{links:?}: {with} with a conflict, {without} without"
        );
    }
}

#[test]
fn split_stores_converge_after_exchanging_their_state() {
    // A long chain with a concurrent edit in the middle, cut in two: one store gets the odd
    // positions, the other the even ones.
    let mut versions = chain(24);
    versions.push(live(1, hlc(21, 0, 2), Some(at(19))));
    let (mut odd, mut even) = (Vec::new(), Vec::new());
    for (i, v) in versions.iter().enumerate() {
        let side = if i % 2 == 0 { &mut even } else { &mut odd };
        side.push(v.clone());
    }
    let mut first = MemoryStore::new();
    let mut second = MemoryStore::new();
    remote(&mut first, odd);
    remote(&mut second, even);
    assert_ne!(state(&first, uuid(1)), state(&second, uuid(1)));

    // Each side sends the other everything it holds.
    let (from_first, from_second) = (everything_in(&first), everything_in(&second));
    remote(&mut second, from_first);
    remote(&mut first, from_second);

    let mut whole = MemoryStore::new();
    remote(&mut whole, versions);
    assert_eq!(state(&first, uuid(1)), state(&second, uuid(1)));
    assert_eq!(state(&first, uuid(1)), state(&whole, uuid(1)));
    assert_eq!(stored(&whole, 1).history.len(), HISTORY_CAP);
}

proptest! {
    #[test]
    fn merge_converges_in_any_order((first, second) in arb_scenario()) {
        // One store takes everything in a single batch, the other one version at a time.
        let mut batch = MemoryStore::new();
        apply_remote(&mut batch, &mut clock(), first.clone(), NOW);
        let mut one_by_one = MemoryStore::new();
        let mut c = clock();
        for v in second {
            apply_remote(&mut one_by_one, &mut c, vec![v], NOW);
        }

        for n in 1..=3u128 {
            let id = uuid(n);
            let want = expected(&first, id);
            prop_assert_eq!(&state(&batch, id), &want);
            prop_assert_eq!(&state(&one_by_one, id), &want);
        }
    }

    #[test]
    fn split_stores_converge_by_exchanging_their_full_state((first, second) in arb_scenario()) {
        // Half of the versions to one store, the other half to another, then each one sends the
        // other everything it holds (current and history).
        let cut = second.len() / 2;
        let mut left = MemoryStore::new();
        let mut right = MemoryStore::new();
        apply_remote(&mut left, &mut clock(), second[..cut].to_vec(), NOW);
        apply_remote(&mut right, &mut clock(), second[cut..].to_vec(), NOW);
        let (from_left, from_right) = (everything_in(&left), everything_in(&right));
        apply_remote(&mut right, &mut clock(), from_left, NOW);
        apply_remote(&mut left, &mut clock(), from_right, NOW);

        for n in 1..=3u128 {
            let id = uuid(n);
            let want = expected(&first, id);
            prop_assert_eq!(&state(&left, id), &want);
            prop_assert_eq!(&state(&right, id), &want);
        }
    }

    #[test]
    fn merging_twice_changes_nothing((versions, _) in arb_scenario()) {
        let mut store = MemoryStore::new();
        apply_remote(&mut store, &mut clock(), versions.clone(), NOW);
        let snapshot: Vec<_> = (1..=3u128).map(|n| store.get(&uuid(n))).collect();

        let report = apply_remote(&mut store, &mut clock(), versions.clone(), NOW);

        prop_assert!(report.applied.is_empty());
        let kept: BTreeSet<(Uuid, Hlc)> =
            everything_in(&store).iter().map(|v| (v.id, v.hlc)).collect();
        let ids = |wanted: &dyn Fn(&EncryptedItem) -> bool| -> Vec<Uuid> {
            versions.iter().filter(|v| wanted(v)).map(|v| v.id).collect()
        };
        let is_kept = |v: &EncryptedItem| kept.contains(&(v.id, v.hlc));
        prop_assert_eq!(report.rejected, ids(&|v| !acceptable(v)));
        prop_assert_eq!(report.ignored, ids(&|v| acceptable(v) && is_kept(v)));
        prop_assert_eq!(report.dropped, ids(&|v| acceptable(v) && !is_kept(v)));
        let after: Vec<_> = (1..=3u128).map(|n| store.get(&uuid(n))).collect();
        prop_assert_eq!(snapshot, after);
    }

    #[test]
    fn unresolved_heads_match_their_definition(
        versions in arb_versions_with(Links::Honest),
    ) {
        let mut store = MemoryStore::new();
        apply_remote(&mut store, &mut clock(), versions, NOW);
        for item in (1..=3u128).filter_map(|n| store.get(&uuid(n))) {
            let all: Vec<&EncryptedItem> = item.history.iter().chain([&item.current]).collect();
            let seen = ancestors(all.iter().copied(), item.current.hlc);
            let unseen: Vec<Hlc> = hlcs(&item.history)
                .into_iter()
                .filter(|h| !seen.contains(h))
                .collect();
            let want: Vec<Hlc> = unseen
                .iter()
                .filter(|h| {
                    !unseen
                        .iter()
                        .any(|other| other != *h && ancestors(all.iter().copied(), *other).contains(h))
                })
                .copied()
                .collect();
            prop_assert_eq!(unresolved_heads(&item), want);
        }
    }

    #[test]
    fn naming_the_unresolved_heads_always_clears_the_conflict(
        versions in arb_versions_with(Links::Honest),
    ) {
        let mut store = MemoryStore::new();
        let mut clock = clock();
        apply_remote(&mut store, &mut clock, versions, NOW);
        for n in 1..=3u128 {
            let Some(before) = store.get(&uuid(n)) else { continue };
            let heads = unresolved_heads(&before);
            prop_assert_eq!(before.conflict, !heads.is_empty());

            // The list is one that `encrypt_item` accepts.
            let prev = before.current.hlc;
            let stamp = edit_hlc(&mut clock, Some(&prev), NOW);
            let version = encrypt_item(&account_key(), &note(n), stamp, Some(prev), &heads);
            apply_local(&mut store, version.unwrap());

            let after = stored(&store, n);
            prop_assert!(!after.conflict);
            prop_assert!(unresolved_heads(&after).is_empty());
        }
    }

    #[test]
    fn heads_cover_every_unseen_version_whatever_the_links(
        versions in arb_versions_with(Links::Any),
    ) {
        let mut store = MemoryStore::new();
        apply_remote(&mut store, &mut clock(), versions, NOW);
        for item in (1..=3u128).filter_map(|n| store.get(&uuid(n))) {
            let all: Vec<&EncryptedItem> = item.history.iter().chain([&item.current]).collect();
            let heads = unresolved_heads(&item);
            prop_assert_eq!(item.conflict, !heads.is_empty());
            let mut covered = ancestors(all.iter().copied(), item.current.hlc);
            for head in &heads {
                prop_assert!(!covered.contains(head));
            }
            for head in &heads {
                let line = ancestors(all.iter().copied(), *head);
                prop_assert!(heads.iter().all(|h| h == head || !line.contains(h)));
                covered.extend(line);
            }
            prop_assert!(hlcs(&item.history).iter().all(|h| covered.contains(h)));
        }
    }

    #[test]
    fn dropping_old_versions_never_creates_a_conflict(
        versions in arb_versions_with(Links::Honest),
    ) {
        // The flag of the capped item is what the kept versions would give with nothing dropped:
        // whatever is unreachable now was unreachable all along.
        let mut store = MemoryStore::new();
        apply_remote(&mut store, &mut clock(), versions.clone(), NOW);
        for item in (1..=3u128).filter_map(|n| store.get(&uuid(n))) {
            let everything = versions.iter().filter(|v| v.id == item.current.id);
            let seen = ancestors(everything, item.current.hlc);
            let unseen = hlcs(&item.history).iter().any(|h| !seen.contains(h));
            prop_assert_eq!(item.conflict, unseen);
        }
    }
}
