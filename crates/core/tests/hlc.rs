use sanctum_core::identity::DeviceId;
use sanctum_core::sync::hlc::{Hlc, HlcClock, MAX_DRIFT_MS};
use sanctum_core::CoreError;

/// A plausible "now", in milliseconds since the Unix epoch (January 2027).
const NOW: u64 = 1_800_000_000_000;
/// 2099-01-01T00:00:00Z, in milliseconds since the Unix epoch.
const YEAR_2099_MS: u64 = 4_070_908_800_000;

fn device(byte: u8) -> DeviceId {
    DeviceId([byte; 16])
}

fn hlc(wall_ms: u64, counter: u32, device_byte: u8) -> Hlc {
    Hlc {
        wall_ms,
        counter,
        device: device(device_byte),
    }
}

fn is_clock_skew(err: &CoreError) -> bool {
    matches!(err, CoreError::Malformed(m) if m == "clock skew")
}

// ---------------------------------------------------------------------------
// Construction
// ---------------------------------------------------------------------------

#[test]
fn max_drift_is_one_day() {
    assert_eq!(MAX_DRIFT_MS, 86_400_000);
}

#[test]
fn new_clock_starts_at_zero_and_ticks_past_it() {
    let mut clock = HlcClock::new(device(1));
    assert_eq!(clock.last(), hlc(0, 0, 1));

    let first = clock.tick(NOW);
    assert_eq!(first, hlc(NOW, 0, 1));
    assert_eq!(clock.last(), first);
}

#[test]
fn restore_resumes_after_the_saved_timestamp() {
    // The saved timestamp is in the future of the (restarted) system clock.
    let saved = hlc(NOW + 5_000, 7, 1);
    let mut clock = HlcClock::restore(device(1), saved);
    assert_eq!(clock.last(), saved);

    let next = clock.tick(NOW);
    assert!(next > saved);
    assert_eq!(next, hlc(NOW + 5_000, 8, 1));
}

#[test]
fn restore_keeps_the_clocks_own_device() {
    let mut clock = HlcClock::restore(device(1), hlc(NOW, 3, 2));
    assert_eq!(clock.last().device, device(1));
    assert_eq!(clock.tick(NOW).device, device(1));
}

// ---------------------------------------------------------------------------
// tick (send rule)
// ---------------------------------------------------------------------------

#[test]
fn tick_is_strictly_monotonic() {
    let mut clock = HlcClock::new(device(1));
    // Includes a system clock that goes back by 10 s, then recovers.
    let nows = [
        NOW,
        NOW,
        NOW + 1,
        NOW + 1,
        NOW + 1,
        NOW - 10_000,
        NOW - 10_000,
        NOW - 9_999,
        NOW,
        NOW + 2,
        NOW + 20_000,
        NOW + 20_000,
    ];
    let mut previous = clock.last();
    for now in nows {
        let stamp = clock.tick(now);
        assert!(stamp > previous, "{stamp:?} must be after {previous:?}");
        assert!(
            stamp.wall_ms >= now,
            "wall time never lags behind the system clock"
        );
        assert_eq!(stamp.device, device(1));
        assert_eq!(clock.last(), stamp);
        previous = stamp;
    }
}

#[test]
fn tick_follows_the_send_rule() {
    let mut clock = HlcClock::new(device(1));
    // Same millisecond: the counter counts, the wall time stays put.
    assert_eq!(clock.tick(NOW), hlc(NOW, 0, 1));
    assert_eq!(clock.tick(NOW), hlc(NOW, 1, 1));
    // The system clock goes back by 10 s: the logical clock does not.
    assert_eq!(clock.tick(NOW - 10_000), hlc(NOW, 2, 1));
    // The system clock moves on: the counter restarts at 0.
    assert_eq!(clock.tick(NOW + 1), hlc(NOW + 1, 0, 1));
}

#[test]
fn many_ticks_in_one_millisecond_stay_ordered() {
    let mut clock = HlcClock::new(device(1));
    let mut previous = clock.tick(NOW);
    for i in 1..=1_000u32 {
        let stamp = clock.tick(NOW);
        assert_eq!(stamp.wall_ms, NOW);
        assert_eq!(stamp.counter, i);
        assert!(stamp > previous);
        previous = stamp;
    }
}

// ---------------------------------------------------------------------------
// observe (receive rule)
// ---------------------------------------------------------------------------

#[test]
fn observe_then_tick_is_after_remote() {
    let mut clock = HlcClock::new(device(1));
    clock.tick(NOW);

    // A remote device whose clock is 5 s ahead.
    let remote = hlc(NOW + 5_000, 3, 2);
    clock.observe(&remote, NOW).unwrap();
    assert!(clock.last() > remote, "observing alone orders after remote");

    let local = clock.tick(NOW);
    assert!(local > remote);
    assert_eq!(local.device, device(1));
}

#[test]
fn observe_follows_the_receive_rule() {
    // (last, remote, now) -> expected (wall_ms, counter), one row per branch
    // of the algorithm of Kulkarni et al.
    let cases = [
        // Local and remote walls are equal and win: max of the counters, plus one.
        (
            "last=remote>now, remote counter larger",
            (NOW, 4),
            (NOW, 9),
            NOW - 5,
            (NOW, 10),
        ),
        (
            "last=remote>now, local counter larger",
            (NOW, 9),
            (NOW, 4),
            NOW - 5,
            (NOW, 10),
        ),
        // The local wall wins alone: its counter, plus one.
        (
            "last>remote, last>now",
            (NOW, 5),
            (NOW - 10, 99),
            NOW - 5,
            (NOW, 6),
        ),
        // The remote wall wins alone: its counter, plus one.
        (
            "remote>last, remote>now",
            (NOW - 10, 5),
            (NOW, 3),
            NOW - 20,
            (NOW, 4),
        ),
        // The remote wall ties with the system clock and beats the local wall.
        ("remote=now>last", (NOW - 10, 5), (NOW, 3), NOW, (NOW, 4)),
        // The local wall ties with the system clock and beats the remote wall.
        ("last=now>remote", (NOW, 5), (NOW - 10, 99), NOW, (NOW, 6)),
        // The system clock wins: new millisecond, counter restarts.
        (
            "now>last, now>remote",
            (NOW - 1, 5),
            (NOW - 2, 8),
            NOW,
            (NOW, 0),
        ),
    ];
    for (name, last, remote, now, expected) in cases {
        let mut clock = HlcClock::restore(device(1), hlc(last.0, last.1, 1));
        clock.observe(&hlc(remote.0, remote.1, 2), now).unwrap();
        assert_eq!(
            (clock.last().wall_ms, clock.last().counter),
            expected,
            "{name}"
        );
        assert_eq!(clock.last().device, device(1), "{name}: own device kept");
    }
}

#[test]
fn observe_never_moves_the_clock_backwards() {
    let mut clock = HlcClock::new(device(1));
    clock.tick(NOW);
    let before = clock.last();
    // An old remote timestamp, and a system clock that went back.
    clock
        .observe(&hlc(NOW - 3_600_000, 0, 2), NOW - 10_000)
        .unwrap();
    assert!(clock.last() > before);
    assert_eq!(clock.last().wall_ms, NOW);
}

#[test]
fn observe_keeps_the_own_device_id() {
    let mut clock = HlcClock::new(device(1));
    clock.observe(&hlc(NOW, 0, 9), NOW).unwrap();
    assert_eq!(clock.last().device, device(1));
    assert_eq!(clock.tick(NOW).device, device(1));
}

// ---------------------------------------------------------------------------
// Ordering of timestamps
// ---------------------------------------------------------------------------

#[test]
fn equal_wall_ordered_by_counter_then_device() {
    // Counter beats device; device breaks the remaining tie; wall beats both.
    assert!(hlc(NOW, 1, 9) < hlc(NOW, 2, 1));
    assert!(hlc(NOW, 2, 1) < hlc(NOW, 2, 2));
    assert!(hlc(NOW, u32::MAX, 9) < hlc(NOW + 1, 0, 1));

    let mut stamps = vec![
        hlc(NOW + 1, 0, 1),
        hlc(NOW, 2, 2),
        hlc(NOW, 1, 9),
        hlc(NOW, 2, 1),
        hlc(NOW, 0, 5),
    ];
    stamps.sort();
    assert_eq!(
        stamps,
        vec![
            hlc(NOW, 0, 5),
            hlc(NOW, 1, 9),
            hlc(NOW, 2, 1),
            hlc(NOW, 2, 2),
            hlc(NOW + 1, 0, 1),
        ]
    );
    // The canonical encoding sorts the same way.
    let mut by_bytes = stamps.clone();
    by_bytes.reverse();
    by_bytes.sort_by_key(|h| h.to_bytes());
    assert_eq!(by_bytes, stamps);
}

#[test]
fn two_devices_never_produce_equal_timestamps() {
    let mut a = HlcClock::new(device(1));
    let mut b = HlcClock::new(device(2));
    // Both tick in the same millisecond with identical logical state.
    let (ta, tb) = (a.tick(NOW), b.tick(NOW));
    assert_eq!((ta.wall_ms, ta.counter), (tb.wall_ms, tb.counter));
    assert_ne!(ta, tb);
    assert!(ta < tb);
}

// ---------------------------------------------------------------------------
// Clock skew
// ---------------------------------------------------------------------------

#[test]
fn far_future_remote_does_not_poison_clock() {
    let mut clock = HlcClock::new(device(1));
    clock.tick(NOW);
    let before = clock.last();

    let err = clock
        .observe(&hlc(YEAR_2099_MS, 0, 2), NOW + 1_000)
        .unwrap_err();
    assert!(is_clock_skew(&err), "{err:?}");
    assert_eq!(clock.last(), before, "a rejected observe must not advance");

    // The next tick follows the system clock, not the year 2099.
    let next = clock.tick(NOW + 1_000);
    assert_eq!(next, hlc(NOW + 1_000, 0, 1));
    assert!(next.wall_ms < NOW + MAX_DRIFT_MS);
}

#[test]
fn drift_limit_is_inclusive() {
    let mut clock = HlcClock::new(device(1));
    let at_limit = hlc(NOW + MAX_DRIFT_MS, 0, 2);
    let past_limit = hlc(NOW + MAX_DRIFT_MS + 1, 0, 2);

    let err = clock.observe(&past_limit, NOW).unwrap_err();
    assert!(is_clock_skew(&err), "{err:?}");
    assert_eq!(clock.last(), hlc(0, 0, 1));

    clock.observe(&at_limit, NOW).unwrap();
    assert_eq!(clock.last(), hlc(NOW + MAX_DRIFT_MS, 1, 1));
}

#[test]
fn drift_check_does_not_overflow_near_u64_max() {
    let mut clock = HlcClock::new(device(1));
    // `now + MAX_DRIFT_MS` would overflow: it saturates instead of panicking.
    let now = u64::MAX - 5;
    clock.observe(&hlc(u64::MAX, 0, 2), now).unwrap();
    assert_eq!(clock.last(), hlc(u64::MAX, 1, 1));

    // Whatever happens next must not panic, nor move the clock backwards.
    assert_eq!(clock.tick(now), hlc(u64::MAX, 2, 1));
    clock.observe(&hlc(u64::MAX, u32::MAX, 2), now).unwrap();
    assert_eq!(clock.last(), hlc(u64::MAX, u32::MAX, 1));
}

// ---------------------------------------------------------------------------
// Counter overflow
// ---------------------------------------------------------------------------

#[test]
fn counter_overflow_advances_wall() {
    let saved = hlc(NOW, u32::MAX, 1);
    let mut clock = HlcClock::restore(device(1), saved);

    let next = clock.tick(NOW);
    assert_eq!(next, hlc(NOW + 1, 0, 1));
    assert!(next > saved);

    // And the clock keeps going normally afterwards.
    let after = clock.tick(NOW);
    assert_eq!(after, hlc(NOW + 1, 1, 1));
    assert!(after > next);
}

#[test]
fn counter_overflow_advances_wall_on_observe() {
    // Local counter at the limit, equal walls.
    let mut clock = HlcClock::restore(device(1), hlc(NOW, u32::MAX, 1));
    clock.observe(&hlc(NOW, 5, 2), NOW).unwrap();
    assert_eq!(clock.last(), hlc(NOW + 1, 0, 1));

    // Remote counter at the limit, equal walls.
    let mut clock = HlcClock::restore(device(1), hlc(NOW, 0, 1));
    clock.observe(&hlc(NOW, u32::MAX, 2), NOW).unwrap();
    assert_eq!(clock.last(), hlc(NOW + 1, 0, 1));

    // Remote counter at the limit, remote wall alone in the lead.
    let mut clock = HlcClock::restore(device(1), hlc(NOW, 0, 1));
    clock.observe(&hlc(NOW + 10, u32::MAX, 2), NOW).unwrap();
    assert_eq!(clock.last(), hlc(NOW + 11, 0, 1));
    assert!(clock.tick(NOW) > hlc(NOW + 10, u32::MAX, 2));

    // Local counter at the limit, local wall alone in the lead (the remote
    // timestamp and the system clock are both behind).
    let mut clock = HlcClock::restore(device(1), hlc(NOW, u32::MAX, 1));
    clock.observe(&hlc(NOW - 10, 5, 2), NOW - 5).unwrap();
    assert_eq!(clock.last(), hlc(NOW + 1, 0, 1));
    assert!(clock.tick(NOW - 5) > hlc(NOW, u32::MAX, 1));
}

#[test]
fn counter_overflow_at_the_last_millisecond_is_still_strict() {
    // One step before the end of time: still strictly increasing.
    let mut clock = HlcClock::restore(device(1), hlc(u64::MAX - 1, u32::MAX, 1));
    assert_eq!(clock.tick(NOW), hlc(u64::MAX, 0, 1));

    let mut clock = HlcClock::restore(device(1), hlc(u64::MAX, u32::MAX - 1, 1));
    assert_eq!(clock.tick(NOW), hlc(u64::MAX, u32::MAX, 1));
}

#[test]
fn clock_holds_at_the_end_of_time() {
    // At the absolute maximum nothing is left to advance: the clock holds at
    // (u64::MAX, u32::MAX). It never panics and never goes back (in particular
    // not to counter 0).
    let max = hlc(u64::MAX, u32::MAX, 1);
    let mut clock = HlcClock::restore(device(1), max);

    let before = clock.last();
    let stamp = clock.tick(NOW);
    assert!(stamp >= before, "{stamp:?} must not be before {before:?}");
    assert_eq!(stamp, max);
    assert_eq!(clock.last(), max);

    // A remote timestamp that far ahead is refused with a realistic `now`...
    let remote = hlc(u64::MAX, u32::MAX, 2);
    let err = clock.observe(&remote, NOW).unwrap_err();
    assert!(is_clock_skew(&err), "{err:?}");
    assert!(clock.last() >= before);

    // ... and accepted when the system clock is itself at the end of time.
    clock.observe(&remote, u64::MAX).unwrap();
    assert!(clock.last() >= before);
    assert_eq!(clock.last(), max);

    // A lower remote counter at the same wall time does not pull it back either.
    clock.observe(&hlc(u64::MAX, 3, 2), u64::MAX).unwrap();
    assert_eq!(clock.last(), max);
}

#[test]
fn a_timestamp_above_2_to_the_53_needs_exact_integers() {
    // JavaScript's `JSON.parse` reads every number as a double: a relay that parses a record and
    // writes it again would change this one, and so break its authentication.
    let skewed = hlc((1 << 53) + 1, 0, 1);
    let text = serde_json::to_string(&skewed).unwrap();
    assert!(text.contains("9007199254740993"), "{text}");
    assert_eq!(serde_json::from_str::<Hlc>(&text).unwrap(), skewed);
    assert_ne!(skewed.wall_ms as f64 as u64, skewed.wall_ms);
}
