use std::fmt::Debug;
use std::sync::OnceLock;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hmac::{Hmac, KeyInit as _, Mac as _};
use proptest::prelude::*;
use sanctum_core::account::{create_account, devlist_root, AccountBundle, UnlockedAccount};
use sanctum_core::aead::seal;
use sanctum_core::devices::{DeviceList, DeviceOp, SignedDeviceOp, MAX_NAME_CHARS};
use sanctum_core::identity::{hybrid_encapsulate, DeviceIdentity, DevicePublic};
use sanctum_core::kdf::{hkdf32, KdfParams};
use sanctum_core::pairing::{
    create_offer, join, parse_offer, InviterAwaitingConfirm, JoinRequest, JoinerAwaitingWelcome,
    PairingChallenge, PairingOffer, Welcome, OFFER_TTL_MS,
};
use sanctum_core::sync::hlc::HlcClock;
use sanctum_core::{CoreError, SecretKey32};
use serde::{de::DeserializeOwned, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const PASSWORD: &str = "correct horse battery staple";
const ADDR: &str = "192.168.1.20:7443";
const NOW: u64 = 1_700_000_000_000;
const URI_PREFIX: &str = "sanctum://pair?d=";

/// An existing account with one device (the inviter), as the inviter's app holds it.
struct World {
    bundle: AccountBundle,
    acc: UnlockedAccount,
    /// The device-list root, as `devlist_root` gives it after the password is typed again.
    root: DeviceIdentity,
    inviter: DeviceIdentity,
    devices: DeviceList,
    clock: HlcClock,
}

fn seeded(byte: u8) -> DeviceIdentity {
    DeviceIdentity::from_seed(Zeroizing::new([byte; 32]))
}

fn world() -> World {
    let (bundle, acc) = create_account(PASSWORD, KdfParams::MIN).unwrap();
    let root = devlist_root(PASSWORD, &bundle).unwrap();
    let inviter = seeded(0x11);
    let mut clock = HlcClock::new(inviter.public().id());
    let (devices, _genesis) = DeviceList::genesis(
        &root,
        bundle.account_id,
        inviter.public(),
        "inviter laptop",
        clock.tick(NOW),
    )
    .unwrap();
    World {
        bundle,
        acc,
        root,
        inviter,
        devices,
        clock,
    }
}

/// The messages travel as JSON: send every one of them through it.
fn wire<T: Serialize + DeserializeOwned>(value: &T) -> T {
    serde_json::from_slice(&serde_json::to_vec(value).unwrap()).unwrap()
}

fn err_of<T: Debug>(result: Result<T, CoreError>) -> CoreError {
    result.unwrap_err()
}

/// Both sides after the exchange of the join request and the challenge.
struct Handshake {
    offer: PairingOffer,
    request: JoinRequest,
    challenge: PairingChallenge,
    inviter_wait: InviterAwaitingConfirm,
    joiner_wait: JoinerAwaitingWelcome,
}

fn handshake(w: &World, joiner: &DeviceIdentity, name: &str) -> Handshake {
    let (offer, state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    // The joiner reads the QR code: the offer goes through its URI.
    let offer = parse_offer(&offer.to_uri()).unwrap();
    let (request, joiner_state) = join(joiner, name, &offer, NOW + 1_000).unwrap();
    let (challenge, inviter_wait) = state.on_join(&wire(&request), NOW + 2_000).unwrap();
    let joiner_wait = joiner_state.on_challenge(&wire(&challenge)).unwrap();
    Handshake {
        offer,
        request,
        challenge,
        inviter_wait,
        joiner_wait,
    }
}

/// The inviter's confirmation, with the data of `w`.
fn confirm(w: &mut World, wait: InviterAwaitingConfirm, now_ms: u64) -> Result<Welcome, CoreError> {
    wait.confirm(
        &w.root,
        &w.acc,
        &w.bundle,
        &mut w.devices,
        &mut w.clock,
        now_ms,
    )
}

// ---------------------------------------------------------------------------
// An independent inviter, written from the documented formats only
// ---------------------------------------------------------------------------

fn json<T: Serialize>(value: &T) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

/// `SHA-256(offer || joiner_public || inviter_public)`, each as compact JSON.
fn ref_transcript(offer: &PairingOffer, joiner: &DevicePublic, inviter: &DevicePublic) -> [u8; 32] {
    Sha256::new()
        .chain_update(json(offer))
        .chain_update(json(joiner))
        .chain_update(json(inviter))
        .finalize()
        .into()
}

/// `HMAC-SHA-256(token, "sanctum/v2/pair/join" || joiner_public)`.
fn ref_mac(token: &[u8; 16], joiner: &DevicePublic) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(token).unwrap();
    mac.update(b"sanctum/v2/pair/join");
    mac.update(&json(joiner));
    mac.finalize().into_bytes().into()
}

/// The first four bytes of `HKDF(k, "sanctum/v2/pair/sas")`, big-endian, mod 10^6, six digits.
fn ref_sas(k: &SecretKey32) -> String {
    let digest = hkdf32(k.expose(), b"sanctum/v2/pair/sas");
    let number = u32::from_be_bytes(digest.expose()[..4].try_into().unwrap());
    format!("{:06}", number % 1_000_000)
}

/// What an inviter that follows the documentation does with a join request.
struct Reference {
    challenge: PairingChallenge,
    welcome_key: SecretKey32,
    transcript: [u8; 32],
    sas: String,
}

fn reference_challenge(
    offer: &PairingOffer,
    inviter: &DeviceIdentity,
    request: &JoinRequest,
) -> Reference {
    let inviter_public = inviter.public();
    let transcript = ref_transcript(offer, &request.joiner, &inviter_public);
    let (ct, k) = hybrid_encapsulate(&request.joiner, &transcript).unwrap();
    Reference {
        challenge: PairingChallenge {
            inviter: inviter_public,
            ct,
        },
        welcome_key: hkdf32(k.expose(), b"sanctum/v2/pair/welcome"),
        transcript,
        sas: ref_sas(&k),
    }
}

impl Reference {
    fn welcome(&self, plaintext: &serde_json::Value) -> Welcome {
        Welcome {
            sealed: seal(&self.welcome_key, &json(plaintext), &self.transcript),
        }
    }
}

/// The documented content of a Welcome.
fn welcome_json(
    bundle: &AccountBundle,
    account_key: &SecretKey32,
    list_id: [u8; 16],
    pinned_root: &DevicePublic,
    ops: &[SignedDeviceOp],
) -> serde_json::Value {
    serde_json::json!({
        "bundle": bundle,
        "account_key": URL_SAFE_NO_PAD.encode(account_key.expose()),
        "list_id": URL_SAFE_NO_PAD.encode(list_id),
        "pinned_root": pinned_root,
        "device_ops": ops,
    })
}

/// The joiner, waiting for a Welcome from the reference inviter.
fn reference_session(w: &World, joiner: &DeviceIdentity) -> (Reference, JoinerAwaitingWelcome) {
    let (offer, _unused_state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    let (request, joiner_state) = join(joiner, "phone", &offer, NOW + 1_000).unwrap();
    let reference = reference_challenge(&offer, &w.inviter, &request);
    let waiting = joiner_state.on_challenge(&reference.challenge).unwrap();
    (reference, waiting)
}

/// The operations of a list that authorizes `joiner`.
fn ops_authorizing(w: &mut World, joiner: &DevicePublic) -> Vec<SignedDeviceOp> {
    w.devices
        .add(&w.root, joiner.clone(), "phone", w.clock.tick(NOW + 5))
        .unwrap();
    w.devices.ops().to_vec()
}

// ---------------------------------------------------------------------------
// Happy path
// ---------------------------------------------------------------------------

#[test]
fn full_pairing_happy_path() {
    let mut w = world();
    let joiner = seeded(0x22);
    let h = handshake(&w, &joiner, "phone");

    // Both screens show the same six digits.
    let sas = h.inviter_wait.sas();
    assert_eq!(sas, h.joiner_wait.sas());
    assert_eq!(sas.len(), 6);
    assert!(sas.bytes().all(|b| b.is_ascii_digit()), "{sas}");

    // The user compares them and confirms: the password was typed again, so `root` exists.
    let confirmed_at = NOW + 60_000;
    let welcome = confirm(&mut w, h.inviter_wait, confirmed_at).unwrap();
    let joined = h.joiner_wait.on_welcome(&wire(&welcome)).unwrap();

    assert_eq!(joined.account_key, *w.acc.account_key());
    assert_eq!(joined.bundle, w.bundle);
    assert_eq!(joined.list_id, w.devices.list_id());
    assert_eq!(&joined.devlist_root, w.devices.pinned_root());
    assert_eq!(joined.devlist_root, w.root.public());
    assert_eq!(joined.device_ops.as_slice(), w.devices.ops());

    // The joiner rebuilds the list from what it was given, and is in it.
    let rebuilt = DeviceList::from_ops(
        joined.bundle.account_id,
        joined.list_id,
        joined.devlist_root.clone(),
        joined.device_ops.clone(),
    );
    assert!(rebuilt.is_authorized(&joiner.public().id()));
    assert!(rebuilt.is_authorized(&w.inviter.public().id()));
    // So is the inviter's own list, under the name the joiner gave.
    assert!(w.devices.is_authorized(&joiner.public().id()));
    assert!(w
        .devices
        .active()
        .iter()
        .any(|(public, name)| public.id() == joiner.public().id() && name == "phone"));

    // The Add is the root's, stamped by the inviter's clock at the confirmation.
    let add = w
        .devices
        .ops()
        .iter()
        .find(|op| matches!(&op.op, DeviceOp::Add { device, .. } if device.id() == joiner.public().id()))
        .expect("the Add of the joiner is in the list");
    assert_eq!(add.signer, w.root.public());
    assert_eq!(add.hlc.wall_ms, confirmed_at);
    assert_eq!(add.hlc, w.clock.last());
}

#[test]
fn messages_are_not_secrets_but_the_welcome_is_sealed() {
    let mut w = world();
    let h = handshake(&w, &seeded(0x22), "phone");
    let welcome = confirm(&mut w, h.inviter_wait, NOW + 10_000).unwrap();
    let key = w.acc.account_key().expose();
    assert!(
        !welcome.sealed.windows(32).any(|window| window == key),
        "the account key must not appear in the clear"
    );
    let text = URL_SAFE_NO_PAD.encode(key);
    assert!(
        !String::from_utf8_lossy(&welcome.sealed).contains(&text),
        "nor its base64"
    );
}

#[test]
fn sessions_are_independent() {
    let mut w = world();
    let first = handshake(&w, &seeded(0x22), "phone");
    let second = handshake(&w, &seeded(0x23), "tablet");
    assert_ne!(first.offer.token, second.offer.token);
    assert_ne!(first.challenge.ct, second.challenge.ct);

    // The Welcome of one session does not open in the other.
    let welcome_of_first = confirm(&mut w, first.inviter_wait, NOW + 10_000).unwrap();
    assert_eq!(
        err_of(second.joiner_wait.on_welcome(&welcome_of_first)),
        CoreError::Decrypt
    );
}

// ---------------------------------------------------------------------------
// The offer and its URI
// ---------------------------------------------------------------------------

#[test]
fn offer_uri_roundtrip() {
    let inviter = seeded(0x11);
    let account_id = Uuid::from_u128(0xACC0);
    let (offer, _state) = create_offer(&inviter, ADDR, account_id, NOW);

    assert_eq!(offer.v, 2);
    assert_eq!(offer.addr, ADDR);
    assert_eq!(offer.inviter_fp, inviter.public().fingerprint());
    assert_eq!(offer.account_id, account_id);
    assert_eq!(OFFER_TTL_MS, 300_000);
    assert_eq!(offer.expires_ms, NOW + OFFER_TTL_MS);
    assert_ne!(offer.token, [0u8; 16]);

    let uri = offer.to_uri();
    let payload = uri
        .strip_prefix(URI_PREFIX)
        .expect("sanctum://pair?d=<payload>");
    assert!(payload
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    // The payload is the JSON of the offer.
    let decoded: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
    assert_eq!(decoded["v"], 2);
    assert_eq!(decoded["addr"], ADDR);
    assert_eq!(decoded["expires_ms"], NOW + OFFER_TTL_MS);

    assert_eq!(parse_offer(&uri).unwrap(), offer);
    assert_eq!(parse_offer(&uri).unwrap().to_uri(), uri);
}

#[test]
fn a_typical_offer_fits_in_a_small_qr_code() {
    let (offer, _state) = create_offer(&seeded(0x11), ADDR, Uuid::from_u128(1), NOW);
    assert!(offer.to_uri().len() < 400, "{}", offer.to_uri().len());
}

#[test]
fn every_offer_has_its_own_token() {
    let inviter = seeded(0x11);
    let tokens: Vec<[u8; 16]> = (0..8)
        .map(|_| create_offer(&inviter, ADDR, Uuid::nil(), NOW).0.token)
        .collect();
    for (i, token) in tokens.iter().enumerate() {
        assert!(!tokens[i + 1..].contains(token));
    }
}

fn uri_of(json: &str) -> String {
    format!("{URI_PREFIX}{}", URL_SAFE_NO_PAD.encode(json))
}

fn offer_value() -> serde_json::Value {
    let (offer, _state) = create_offer(&seeded(0x11), ADDR, Uuid::from_u128(1), NOW);
    serde_json::to_value(offer).unwrap()
}

fn assert_malformed(result: Result<PairingOffer, CoreError>, what: &str) {
    assert!(
        matches!(result, Err(CoreError::Malformed(_))),
        "{what}: {result:?}"
    );
}

#[test]
fn parse_offer_rejects_any_other_version() {
    for v in [0u64, 1, 3, 255, 256, 1 << 40] {
        let mut value = offer_value();
        value["v"] = v.into();
        assert_malformed(parse_offer(&uri_of(&value.to_string())), &format!("v={v}"));
    }
    let mut value = offer_value();
    value["v"] = "2".into();
    assert_malformed(parse_offer(&uri_of(&value.to_string())), "v as a string");
    let mut value = offer_value();
    value.as_object_mut().unwrap().remove("v");
    assert_malformed(parse_offer(&uri_of(&value.to_string())), "no v");
}

#[test]
fn parse_offer_rejects_malformed_fields() {
    for field in ["addr", "inviter_fp", "token", "account_id", "expires_ms"] {
        let mut value = offer_value();
        value.as_object_mut().unwrap().remove(field);
        assert_malformed(
            parse_offer(&uri_of(&value.to_string())),
            &format!("no {field}"),
        );
        let mut value = offer_value();
        value[field] = serde_json::json!([1, 2, 3]);
        assert_malformed(
            parse_offer(&uri_of(&value.to_string())),
            &format!("{field} of the wrong type"),
        );
    }
    // Right types, wrong sizes.
    let mut value = offer_value();
    value["token"] = URL_SAFE_NO_PAD.encode([7u8; 15]).into();
    assert_malformed(parse_offer(&uri_of(&value.to_string())), "short token");
    let mut value = offer_value();
    value["inviter_fp"] = URL_SAFE_NO_PAD.encode([7u8; 33]).into();
    assert_malformed(parse_offer(&uri_of(&value.to_string())), "long fingerprint");
}

#[test]
fn parse_offer_rejects_a_wrong_scheme_or_path() {
    let good = offer_value().to_string();
    let payload = URL_SAFE_NO_PAD.encode(&good);
    assert!(parse_offer(&format!("{URI_PREFIX}{payload}")).is_ok());

    let bad = [
        format!("http://pair?d={payload}"),
        format!("https://pair?d={payload}"),
        format!("Sanctum://pair?d={payload}"),
        format!("sanctum:/pair?d={payload}"),
        format!("sanctum:pair?d={payload}"),
        format!("sanctum://Pair?d={payload}"),
        format!("sanctum://pairs?d={payload}"),
        format!("sanctum://pair/?d={payload}"),
        format!("sanctum://pair/x?d={payload}"),
        format!("sanctum://other?d={payload}"),
        format!("sanctum://pair?x={payload}"),
        format!("sanctum://pair?D={payload}"),
        format!("sanctum://pair?d%3D{payload}"),
        format!("sanctum://pair#d={payload}"),
        format!("sanctum://pair?{payload}"),
        format!("sanctum://pair?d={payload}&extra=1"),
        format!("sanctum://pair?e=1&d={payload}"),
        format!(" {URI_PREFIX}{payload}"),
        format!("{URI_PREFIX}{payload} "),
        format!("{URI_PREFIX}{payload}\n"),
        format!("{URI_PREFIX}{payload}="),
        format!("{URI_PREFIX}{payload}#fragment"),
        format!("{URI_PREFIX} {payload}"),
        payload.clone(),
        good.clone(),
        String::new(),
        "sanctum://pair?d=".to_owned(),
        "sanctum://pair".to_owned(),
    ];
    for uri in &bad {
        assert_malformed(parse_offer(uri), uri);
    }
}

#[test]
fn parse_offer_rejects_bad_base64_and_bad_json() {
    let good = offer_value().to_string();
    let standard = base64::engine::general_purpose::STANDARD.encode(&good);
    for payload in [
        // Not the URL-safe alphabet, or padded, or with a character that is no base64 at all.
        standard.replace('-', "+"),
        format!("{}=", URL_SAFE_NO_PAD.encode(&good)),
        format!("{}!", URL_SAFE_NO_PAD.encode(&good)),
        "!!!!".to_owned(),
        "A".to_owned(),
        // Valid base64, not JSON, or not an offer.
        URL_SAFE_NO_PAD.encode("not json"),
        URL_SAFE_NO_PAD.encode("null"),
        URL_SAFE_NO_PAD.encode("[]"),
        URL_SAFE_NO_PAD.encode("{}"),
        URL_SAFE_NO_PAD.encode(&good[..good.len() - 1]),
        URL_SAFE_NO_PAD.encode([0xff, 0xfe, 0x00]),
        URL_SAFE_NO_PAD.encode("[".repeat(3000)),
    ] {
        assert_malformed(parse_offer(&format!("{URI_PREFIX}{payload}")), &payload);
    }
}

#[test]
fn parse_offer_bounds_its_input() {
    let good = format!(
        "{URI_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(offer_value().to_string())
    );
    assert!(good.len() < 4096);
    // Exactly at the bound is read (and fails on its content); beyond it is refused untouched.
    for len in [4096usize, 4097, 10_000, 1 << 20] {
        let long = format!("{URI_PREFIX}{}", "A".repeat(len - URI_PREFIX.len()));
        assert_eq!(long.len(), len);
        assert_malformed(parse_offer(&long), &format!("{len} bytes"));
    }
    // A long but valid offer (a long address) is refused only above the bound.
    let mut value = offer_value();
    value["addr"] = "a".repeat(2000).into();
    let uri = uri_of(&value.to_string());
    assert!(uri.len() > 2000 && uri.len() < 4096);
    assert!(parse_offer(&uri).is_ok());
    value["addr"] = "a".repeat(3200).into();
    let uri = uri_of(&value.to_string());
    assert!(uri.len() > 4096);
    assert_malformed(parse_offer(&uri), "an address that does not fit");
}

// ---------------------------------------------------------------------------
// Expiry
// ---------------------------------------------------------------------------

#[test]
fn expired_offer_rejected() {
    let mut w = world();
    let joiner = seeded(0x22);
    let (offer, state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    let expires = offer.expires_ms;
    assert_eq!(expires, NOW + OFFER_TTL_MS);

    // The joiner scans too late.
    assert_eq!(
        err_of(join(&joiner, "phone", &offer, expires + 1)),
        CoreError::PairingExpired
    );

    // The request reaches the inviter too late.
    let (request, _) = join(&joiner, "phone", &offer, NOW + 1).unwrap();
    assert_eq!(
        err_of(state.on_join(&request, expires + 1)),
        CoreError::PairingExpired
    );

    // The SAS is compared too late: nothing is added to the list.
    let (offer, state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    let (request, joiner_state) = join(&joiner, "phone", &offer, NOW + 1).unwrap();
    let (challenge, wait) = state.on_join(&request, NOW + 2).unwrap();
    drop(joiner_state.on_challenge(&challenge).unwrap());
    let ops_before = w.devices.ops().to_vec();
    assert_eq!(
        err_of(confirm(&mut w, wait, offer.expires_ms + 1)),
        CoreError::PairingExpired
    );
    assert_eq!(w.devices.ops(), ops_before.as_slice());
    assert!(!w.devices.is_authorized(&joiner.public().id()));
}

#[test]
fn the_offer_is_valid_until_its_expiry_included() {
    let mut w = world();
    let joiner = seeded(0x22);
    let (offer, state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    let last = offer.expires_ms;
    let (request, joiner_state) = join(&joiner, "phone", &offer, last).unwrap();
    let (challenge, wait) = state.on_join(&request, last).unwrap();
    let joiner_wait = joiner_state.on_challenge(&challenge).unwrap();
    let welcome = confirm(&mut w, wait, last).unwrap();
    assert!(joiner_wait.on_welcome(&welcome).is_ok());
}

#[test]
fn an_offer_never_overflows_the_clock() {
    let (offer, _state) = create_offer(&seeded(0x11), ADDR, Uuid::nil(), u64::MAX - 5);
    assert_eq!(offer.expires_ms, u64::MAX);
}

// ---------------------------------------------------------------------------
// The token
// ---------------------------------------------------------------------------

#[test]
fn join_request_carries_the_documented_mac() {
    let w = world();
    let joiner = seeded(0x22);
    let h = handshake(&w, &joiner, "phone");
    assert_eq!(h.request.joiner, joiner.public());
    assert_eq!(h.request.joiner_name, "phone");
    assert_eq!(h.request.mac, ref_mac(&h.offer.token, &joiner.public()));
}

#[test]
fn wrong_token_mac_rejected() {
    let w = world();
    let joiner = seeded(0x22);

    // A joiner that scanned another offer (another token) is refused.
    let (_offer, state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    let (other_offer, _other_state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    let (request, _) = join(&joiner, "phone", &other_offer, NOW + 1).unwrap();
    assert_eq!(
        err_of(state.on_join(&request, NOW + 2)),
        CoreError::PairingMismatch
    );

    // A flipped bit of the MAC, whichever bit.
    for bit in [0usize, 7, 100, 255] {
        let (offer, state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
        let (mut request, _) = join(&joiner, "phone", &offer, NOW + 1).unwrap();
        request.mac[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(
            err_of(state.on_join(&request, NOW + 2)),
            CoreError::PairingMismatch,
            "bit {bit}"
        );
    }

    // The MAC was made for one joiner key: it does not carry over to another one.
    let (offer, state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    let (mut request, _) = join(&joiner, "phone", &offer, NOW + 1).unwrap();
    request.joiner = seeded(0x33).public();
    assert_eq!(
        err_of(state.on_join(&request, NOW + 2)),
        CoreError::PairingMismatch
    );

    // An all-zero MAC.
    let (offer, state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    let (mut request, _) = join(&joiner, "phone", &offer, NOW + 1).unwrap();
    request.mac = [0; 32];
    assert_eq!(
        err_of(state.on_join(&request, NOW + 2)),
        CoreError::PairingMismatch
    );
}

// ---------------------------------------------------------------------------
// The inviter, as the joiner sees it
// ---------------------------------------------------------------------------

#[test]
fn substituted_inviter_rejected() {
    let w = world();
    let joiner = seeded(0x22);
    let (offer, state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    let (request, joiner_state) = join(&joiner, "phone", &offer, NOW + 1).unwrap();
    let (real, _wait) = state.on_join(&request, NOW + 2).unwrap();

    // The key is the real challenge's, the identity is not the one of the QR code.
    let mallory = seeded(0x66);
    assert_ne!(mallory.public().fingerprint(), offer.inviter_fp);
    let substituted = PairingChallenge {
        inviter: mallory.public(),
        ct: real.ct.clone(),
    };
    assert_eq!(
        err_of(joiner_state.on_challenge(&substituted)),
        CoreError::PairingMismatch
    );

    // A whole challenge made by Mallory for this joiner: same outcome.
    let (offer, _state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    let (request, joiner_state) = join(&joiner, "phone", &offer, NOW + 1).unwrap();
    let forged = reference_challenge(&offer, &mallory, &request).challenge;
    assert_eq!(
        err_of(joiner_state.on_challenge(&forged)),
        CoreError::PairingMismatch
    );
}

#[test]
fn an_invalid_inviter_record_is_malformed() {
    let w = world();
    let joiner = seeded(0x22);
    let (offer, state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    let (request, joiner_state) = join(&joiner, "phone", &offer, NOW + 1).unwrap();
    let (mut challenge, _wait) = state.on_join(&request, NOW + 2).unwrap();
    challenge.inviter.mldsa65_vk.pop();
    assert!(matches!(
        err_of(joiner_state.on_challenge(&challenge)),
        CoreError::Malformed(_)
    ));
}

#[test]
fn a_tampered_challenge_is_caught_by_the_sas_and_the_welcome() {
    let mut w = world();
    let joiner = seeded(0x22);
    let (offer, state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    let (request, joiner_state) = join(&joiner, "phone", &offer, NOW + 1).unwrap();
    let (challenge, wait) = state.on_join(&request, NOW + 2).unwrap();

    // A man in the middle swaps the key exchange for one of its own (it can: the public key is
    // public), keeping the real inviter's record, so the fingerprint check passes.
    let (ct, _k) = hybrid_encapsulate(&request.joiner, b"mallory").unwrap();
    let tampered = PairingChallenge {
        inviter: challenge.inviter.clone(),
        ct,
    };
    let joiner_wait = joiner_state.on_challenge(&tampered).unwrap();
    // The two screens disagree (a chance of 1 in 10^6 that they do not)...
    assert_ne!(wait.sas(), joiner_wait.sas());
    // ...and whatever the inviter confirms anyway, the joiner cannot open the Welcome.
    let welcome = confirm(&mut w, wait, NOW + 10_000).unwrap();
    assert_eq!(err_of(joiner_wait.on_welcome(&welcome)), CoreError::Decrypt);
}

#[test]
fn a_flipped_ml_kem_ciphertext_is_caught_too() {
    let mut w = world();
    let joiner = seeded(0x22);
    let (offer, state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    let (request, joiner_state) = join(&joiner, "phone", &offer, NOW + 1).unwrap();
    let (mut challenge, wait) = state.on_join(&request, NOW + 2).unwrap();
    challenge.ct.mlkem768_ct[0] ^= 1;
    let joiner_wait = joiner_state.on_challenge(&challenge).unwrap();
    assert_ne!(wait.sas(), joiner_wait.sas());
    let welcome = confirm(&mut w, wait, NOW + 10_000).unwrap();
    assert_eq!(err_of(joiner_wait.on_welcome(&welcome)), CoreError::Decrypt);
}

// ---------------------------------------------------------------------------
// Single use
// ---------------------------------------------------------------------------

/// Every transition takes `self`: a state cannot be used twice. That is a property of the types,
/// which no running test can observe; the `compile_fail` example of the `pairing` module shows
/// the compiler refusing a second `on_join` (error E0382). What is checked here is what an
/// application can do with the single state it holds.
#[test]
fn offer_is_single_use() {
    let w = world();
    let (offer, state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    let first = join(&seeded(0x22), "phone", &offer, NOW + 1).unwrap().0;
    let second = join(&seeded(0x23), "tablet", &offer, NOW + 1).unwrap().0;

    let mut slot = Some(state);
    let state = slot
        .take()
        .expect("the state is there for the first request");
    assert!(state.on_join(&first, NOW + 2).is_ok());
    assert!(
        slot.take().is_none(),
        "nothing is left for a second request"
    );
    drop(second);

    // A failed attempt uses the offer up as well: the inviter shows a new QR code.
    let (offer, state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    let (mut bad, _) = join(&seeded(0x22), "phone", &offer, NOW + 1).unwrap();
    bad.mac = [0; 32];
    assert_eq!(
        err_of(state.on_join(&bad, NOW + 2)),
        CoreError::PairingMismatch
    );
}

// ---------------------------------------------------------------------------
// Names and key records
// ---------------------------------------------------------------------------

#[test]
fn joiner_name_is_limited() {
    let w = world();
    let joiner = seeded(0x22);
    let (offer, state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);

    // 64 characters are fine, whatever their size in bytes.
    let max = "é".repeat(MAX_NAME_CHARS);
    assert!(max.len() > MAX_NAME_CHARS);
    assert!(join(&joiner, &max, &offer, NOW + 1).is_ok());
    // 65 are not.
    let long = "é".repeat(MAX_NAME_CHARS + 1);
    assert!(matches!(
        err_of(join(&joiner, &long, &offer, NOW + 1)),
        CoreError::Malformed(_)
    ));

    // The inviter does not rely on the joiner for that: a request with a long name (the MAC does
    // not depend on the name) is refused as well.
    let (mut request, _) = join(&joiner, "phone", &offer, NOW + 1).unwrap();
    request.joiner_name = long;
    assert!(matches!(
        err_of(state.on_join(&request, NOW + 2)),
        CoreError::Malformed(_)
    ));
}

#[test]
fn an_invalid_joiner_record_is_malformed() {
    let w = world();
    let joiner = seeded(0x22);
    let (offer, _state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    let (request, _) = join(&joiner, "phone", &offer, NOW + 1).unwrap();

    // 32 bytes that are no Ed25519 point (about half of the strings are not).
    let not_a_point = (0u8..=255)
        .map(|byte| [byte; 32])
        .find(|bytes| {
            let mut public = joiner.public();
            public.ed25519 = *bytes;
            public.validate().is_err()
        })
        .expect("some string is no Ed25519 point");

    type Break<'a> = Box<dyn Fn(&mut DevicePublic) + 'a>;
    let breaks: Vec<(&str, Break)> = vec![
        (
            "short ml-kem key",
            Box::new(|p| {
                p.mlkem768_ek.pop();
            }),
        ),
        (
            "short ml-dsa key",
            Box::new(|p| {
                p.mldsa65_vk.pop();
            }),
        ),
        (
            "ml-kem key that is no key",
            Box::new(|p| p.mlkem768_ek.fill(0xff)),
        ),
        // Only `DevicePublic::validate` notices this one: the key exchange does not use it.
        (
            "ed25519 key that is no point",
            Box::new(|p| p.ed25519 = not_a_point),
        ),
        // The key exchange refuses this one.
        ("small-order x25519 key", Box::new(|p| p.x25519 = [0; 32])),
    ];
    for (what, break_it) in breaks {
        // The MAC is the one the attacker who knows the token would compute for that record.
        let (offer, state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
        let mut broken = request.clone();
        break_it(&mut broken.joiner);
        broken.mac = ref_mac(&offer.token, &broken.joiner);
        assert!(
            matches!(
                err_of(state.on_join(&broken, NOW + 2)),
                CoreError::Malformed(_)
            ),
            "{what}"
        );
    }
}

#[test]
fn an_unsupported_offer_version_cannot_be_joined() {
    let w = world();
    let (mut offer, _state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    offer.v = 3;
    assert!(matches!(
        err_of(join(&seeded(0x22), "phone", &offer, NOW + 1)),
        CoreError::Malformed(_)
    ));
}

// ---------------------------------------------------------------------------
// The inviter's confirmation
// ---------------------------------------------------------------------------

#[test]
fn confirm_needs_the_current_root() {
    let mut w = world();
    let h = handshake(&w, &seeded(0x22), "phone");
    // Not the root: a device of the account, here the inviter itself.
    let before = w.devices.ops().to_vec();
    let result = h.inviter_wait.confirm(
        &w.inviter,
        &w.acc,
        &w.bundle,
        &mut w.devices,
        &mut w.clock,
        NOW + 10_000,
    );
    assert_eq!(err_of(result), CoreError::Unauthorized);
    assert_eq!(w.devices.ops(), before.as_slice());
}

#[test]
fn confirm_refuses_data_of_another_account() {
    let w = world();
    let joiner = seeded(0x22);
    let other_account = Uuid::from_u128(0xBAD0);

    // The device list of another account.
    let h = handshake(&w, &joiner, "phone");
    let mut other_list = DeviceList::new(other_account, [9; 16], w.root.public());
    let mut clock = HlcClock::new(w.inviter.public().id());
    let result = h.inviter_wait.confirm(
        &w.root,
        &w.acc,
        &w.bundle,
        &mut other_list,
        &mut clock,
        NOW + 10_000,
    );
    assert_eq!(err_of(result), CoreError::PairingMismatch);
    assert!(other_list.ops().is_empty());

    // An offer made for another account than the one confirmed.
    let mut w = w;
    let (offer, state) = create_offer(&w.inviter, ADDR, other_account, NOW);
    let (request, joiner_state) = join(&joiner, "phone", &offer, NOW + 1).unwrap();
    let (challenge, wait) = state.on_join(&request, NOW + 2).unwrap();
    drop(joiner_state.on_challenge(&challenge).unwrap());
    let before = w.devices.ops().to_vec();
    assert_eq!(
        err_of(confirm(&mut w, wait, NOW + 10_000)),
        CoreError::PairingMismatch
    );
    assert_eq!(w.devices.ops(), before.as_slice());
}

#[test]
fn a_revoked_device_cannot_be_paired_again() {
    let mut w = world();
    let joiner = seeded(0x22);
    let id = joiner.public().id();
    // Revoked for good (a device can be revoked before it is added).
    w.devices
        .revoke(&w.root, id, w.clock.tick(NOW + 1))
        .unwrap();
    let h = handshake(&w, &joiner, "phone");
    assert_eq!(
        err_of(confirm(&mut w, h.inviter_wait, NOW + 10_000)),
        CoreError::Unauthorized
    );
    assert!(!w.devices.is_authorized(&id));
}

// ---------------------------------------------------------------------------
// The Welcome, as the joiner sees it
// ---------------------------------------------------------------------------

#[test]
fn a_welcome_in_the_documented_format_is_accepted() {
    let mut w = world();
    let joiner = seeded(0x22);
    let (reference, waiting) = reference_session(&w, &joiner);
    assert_eq!(waiting.sas(), reference.sas);

    let ops = ops_authorizing(&mut w, &joiner.public());
    let plaintext = welcome_json(
        &w.bundle,
        w.acc.account_key(),
        w.devices.list_id(),
        &w.root.public(),
        &ops,
    );
    let joined = waiting.on_welcome(&reference.welcome(&plaintext)).unwrap();
    assert_eq!(joined.account_key, *w.acc.account_key());
    assert_eq!(joined.device_ops, ops);
    assert_eq!(joined.list_id, w.devices.list_id());
}

#[test]
fn the_sas_is_the_documented_one_for_many_sessions() {
    let w = world();
    let joiner = seeded(0x22);
    let mut leading_zero = false;
    for _ in 0..300 {
        let (reference, waiting) = reference_session(&w, &joiner);
        let sas = waiting.sas();
        assert_eq!(sas, reference.sas);
        assert_eq!(sas.len(), 6, "{sas}");
        leading_zero |= sas.starts_with('0');
    }
    assert!(leading_zero, "no leading zero in 300 codes (p < 1e-13)");
}

#[test]
fn a_welcome_for_another_account_is_a_mismatch() {
    let mut w = world();
    let joiner = seeded(0x22);
    let (reference, waiting) = reference_session(&w, &joiner);
    let ops = ops_authorizing(&mut w, &joiner.public());
    let mut other = w.bundle.clone();
    other.account_id = Uuid::from_u128(0xBAD0);
    let plaintext = welcome_json(
        &other,
        w.acc.account_key(),
        w.devices.list_id(),
        &w.root.public(),
        &ops,
    );
    assert_eq!(
        err_of(waiting.on_welcome(&reference.welcome(&plaintext))),
        CoreError::PairingMismatch
    );
}

#[test]
fn a_welcome_for_a_consistent_other_account_is_a_mismatch() {
    // Everything in it agrees with itself (its bundle, list and root are those of another
    // account, and the list authorizes the joiner): only the offer says it is not the account the
    // joiner was invited to.
    let w = world();
    let mut other = world();
    assert_ne!(w.bundle.account_id, other.bundle.account_id);
    let joiner = seeded(0x22);
    let ops = ops_authorizing(&mut other, &joiner.public());
    let plaintext = welcome_json(
        &other.bundle,
        other.acc.account_key(),
        other.devices.list_id(),
        &other.root.public(),
        &ops,
    );
    let (reference, waiting) = reference_session(&w, &joiner);
    assert_eq!(
        err_of(waiting.on_welcome(&reference.welcome(&plaintext))),
        CoreError::PairingMismatch
    );
}

#[test]
fn a_welcome_whose_list_does_not_authorize_the_joiner_is_a_mismatch() {
    let w = world();
    let joiner = seeded(0x22);
    let (reference, waiting) = reference_session(&w, &joiner);
    // The list as it was before the Add: the joiner is not in it.
    let without = w.devices.ops().to_vec();
    assert_eq!(without.len(), 1);
    let plaintext = welcome_json(
        &w.bundle,
        w.acc.account_key(),
        w.devices.list_id(),
        &w.root.public(),
        &without,
    );
    assert_eq!(
        err_of(waiting.on_welcome(&reference.welcome(&plaintext))),
        CoreError::PairingMismatch
    );
}

#[test]
fn a_welcome_for_another_list_or_root_is_a_mismatch() {
    let mut w = world();
    let joiner = seeded(0x22);
    let ops = ops_authorizing(&mut w, &joiner.public());

    // Another list id: the operations were signed for the real one and are dropped.
    let (reference, waiting) = reference_session(&w, &joiner);
    let plaintext = welcome_json(
        &w.bundle,
        w.acc.account_key(),
        [0xEE; 16],
        &w.root.public(),
        &ops,
    );
    assert_eq!(
        err_of(waiting.on_welcome(&reference.welcome(&plaintext))),
        CoreError::PairingMismatch
    );

    // Another pinned root: the operations are not signed by it and are dropped.
    let (reference, waiting) = reference_session(&w, &joiner);
    let plaintext = welcome_json(
        &w.bundle,
        w.acc.account_key(),
        w.devices.list_id(),
        &seeded(0x66).public(),
        &ops,
    );
    assert_eq!(
        err_of(waiting.on_welcome(&reference.welcome(&plaintext))),
        CoreError::PairingMismatch
    );
}

#[test]
fn a_welcome_that_is_not_sealed_for_this_session_is_rejected() {
    let mut w = world();
    let joiner = seeded(0x22);
    let ops = ops_authorizing(&mut w, &joiner.public());
    let plaintext = welcome_json(
        &w.bundle,
        w.acc.account_key(),
        w.devices.list_id(),
        &w.root.public(),
        &ops,
    );

    // Sealed under the right key, but bound to another transcript.
    let (reference, waiting) = reference_session(&w, &joiner);
    let welcome = Welcome {
        sealed: seal(&reference.welcome_key, &json(&plaintext), &[0u8; 32]),
    };
    assert_eq!(err_of(waiting.on_welcome(&welcome)), CoreError::Decrypt);

    // Sealed under another key.
    let (reference, waiting) = reference_session(&w, &joiner);
    let welcome = Welcome {
        sealed: seal(
            &SecretKey32::from_bytes([5; 32]),
            &json(&plaintext),
            &reference.transcript,
        ),
    };
    assert_eq!(err_of(waiting.on_welcome(&welcome)), CoreError::Decrypt);

    // Altered after sealing.
    let (reference, waiting) = reference_session(&w, &joiner);
    let mut welcome = reference.welcome(&plaintext);
    let middle = welcome.sealed.len() / 2;
    welcome.sealed[middle] ^= 1;
    assert_eq!(err_of(waiting.on_welcome(&welcome)), CoreError::Decrypt);

    // Not even an envelope.
    let (_reference, waiting) = reference_session(&w, &joiner);
    assert!(matches!(
        err_of(waiting.on_welcome(&Welcome {
            sealed: vec![1, 2, 3]
        })),
        CoreError::Malformed(_)
    ));
}

#[test]
fn an_authenticated_welcome_with_the_wrong_content_is_malformed() {
    let w = world();
    let joiner = seeded(0x22);
    for content in [
        serde_json::json!(null),
        serde_json::json!({}),
        serde_json::json!({"bundle": "nope"}),
        serde_json::json!([1, 2, 3]),
    ] {
        let (reference, waiting) = reference_session(&w, &joiner);
        assert!(
            matches!(
                err_of(waiting.on_welcome(&reference.welcome(&content))),
                CoreError::Malformed(_)
            ),
            "{content}"
        );
    }
    // An account key of the wrong size.
    let mut w = w;
    let ops = ops_authorizing(&mut w, &joiner.public());
    let mut plaintext = welcome_json(
        &w.bundle,
        w.acc.account_key(),
        w.devices.list_id(),
        &w.root.public(),
        &ops,
    );
    plaintext["account_key"] = URL_SAFE_NO_PAD.encode([1u8; 31]).into();
    let (reference, waiting) = reference_session(&w, &joiner);
    assert!(matches!(
        err_of(waiting.on_welcome(&reference.welcome(&plaintext))),
        CoreError::Malformed(_)
    ));
}

// ---------------------------------------------------------------------------
// Never panic
// ---------------------------------------------------------------------------

fn valid_uri() -> &'static str {
    static URI: OnceLock<String> = OnceLock::new();
    URI.get_or_init(|| {
        create_offer(&seeded(1), ADDR, Uuid::from_u128(5), NOW)
            .0
            .to_uri()
    })
}

/// `parse_offer` may only succeed with a version 2 offer, and otherwise fails with `Malformed`.
fn check_outcome(result: Result<PairingOffer, CoreError>) -> Result<(), TestCaseError> {
    match result {
        Ok(offer) => prop_assert_eq!(offer.v, 2),
        Err(CoreError::Malformed(_)) => {}
        Err(other) => prop_assert!(false, "unexpected error: {other:?}"),
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn parse_offer_never_panics(text in any::<String>()) {
        check_outcome(parse_offer(&text))?;
    }

    #[test]
    fn parse_offer_never_panics_on_long_text(text in "\\PC{0,6000}") {
        check_outcome(parse_offer(&text))?;
    }

    #[test]
    fn parse_offer_never_panics_after_the_prefix(payload in "[A-Za-z0-9_=%&?#/+ -]{0,5000}") {
        check_outcome(parse_offer(&format!("{URI_PREFIX}{payload}")))?;
    }

    #[test]
    fn parse_offer_never_panics_on_base64_of_anything(
        bytes in prop::collection::vec(any::<u8>(), 0..3000),
    ) {
        check_outcome(parse_offer(&format!("{URI_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes))))?;
    }

    #[test]
    fn parse_offer_never_panics_on_a_mutated_offer(
        at in any::<prop::sample::Index>(),
        replacement in any::<char>(),
        keep in any::<prop::sample::Index>(),
    ) {
        let uri = valid_uri();
        let at = at.index(uri.len());
        let mut mutated = uri.to_owned();
        mutated.replace_range(at..at + 1, &replacement.to_string());
        check_outcome(parse_offer(&mutated))?;
        // And cut anywhere.
        let cut = keep.index(uri.len() + 1);
        check_outcome(parse_offer(&uri[..cut]))?;
        // And with something inserted.
        let mut inserted = uri.to_owned();
        inserted.insert(at, replacement);
        check_outcome(parse_offer(&inserted))?;
    }
}
