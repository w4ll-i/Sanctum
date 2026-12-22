use std::fmt::Debug;
use std::sync::OnceLock;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hmac::{Hmac, KeyInit as _, Mac as _};
use proptest::prelude::*;
use sanctum_core::account::{
    change_password, change_password_and_rotate_key, create_account, devlist_root,
    rotate_account_key, AccountBundle, UnlockedAccount,
};
use sanctum_core::aead::seal;
use sanctum_core::devices::{sign_op, DeviceList, DeviceOp, SignedDeviceOp, MAX_NAME_CHARS};
use sanctum_core::identity::{
    hybrid_encapsulate, DeviceIdentity, DevicePublic, HybridCiphertext, HybridSignature,
};
use sanctum_core::kdf::{hkdf32, KdfParams};
use sanctum_core::pairing::{
    create_offer, join, parse_offer, InviterAwaitingConfirm, JoinRequest, JoinedAccount,
    JoinerAwaitingConfirm, PairingChallenge, PairingOffer, Welcome, OFFER_TTL_MS,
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
    world_with(PASSWORD)
}

/// The same, for an account with another master password.
fn world_with(password: &str) -> World {
    let (bundle, acc) = create_account(password, KdfParams::MIN).unwrap();
    let root = devlist_root(password, &bundle).unwrap();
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
    joiner_wait: JoinerAwaitingConfirm,
}

fn handshake(w: &World, joiner: &DeviceIdentity, name: &str) -> Handshake {
    let (offer, state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    // The joiner reads the QR code: the offer goes through its URI.
    let offer = parse_offer(&offer.to_uri()).unwrap();
    let (request, joiner_state) = join(joiner, name, &offer, NOW + 1_000).unwrap();
    let (challenge, inviter_wait) = state.on_join(&wire(&request), NOW + 2_000).unwrap();
    let joiner_wait = joiner_state
        .on_challenge(&wire(&challenge), NOW + 3_000)
        .unwrap();
    Handshake {
        offer,
        request,
        challenge,
        inviter_wait,
        joiner_wait,
    }
}

/// When the joiner receives the Welcome and its user types the password.
const WELCOME_AT: u64 = NOW + 70_000;

/// The joiner's user compares the codes, then types the master password.
fn finish(wait: JoinerAwaitingConfirm, welcome: &Welcome) -> Result<JoinedAccount, CoreError> {
    wait.confirm_sas().on_welcome(welcome, PASSWORD, WELCOME_AT)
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

/// The name behind its length in bytes (four big-endian bytes).
fn ref_name(name: &str) -> Vec<u8> {
    let mut field = (name.len() as u32).to_be_bytes().to_vec();
    field.extend_from_slice(name.as_bytes());
    field
}

/// `SHA-256(offer || joiner_public || name_len || name || inviter_public)`, the records as compact
/// JSON.
fn ref_transcript(
    offer: &PairingOffer,
    joiner: &DevicePublic,
    name: &str,
    inviter: &DevicePublic,
) -> [u8; 32] {
    Sha256::new()
        .chain_update(json(offer))
        .chain_update(json(joiner))
        .chain_update(ref_name(name))
        .chain_update(json(inviter))
        .finalize()
        .into()
}

/// `HMAC-SHA-256(token, "sanctum/v2/pair/join" || joiner_public || name_len || name)`.
fn ref_mac(token: &[u8; 16], joiner: &DevicePublic, name: &str) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(token).unwrap();
    mac.update(b"sanctum/v2/pair/join");
    mac.update(&json(joiner));
    mac.update(&ref_name(name));
    mac.finalize().into_bytes().into()
}

/// What the inviter signs: `"sanctum/v2/pair/challenge" || transcript || x25519_eph || mlkem_ct`.
fn ref_challenge_message(transcript: &[u8; 32], ct: &HybridCiphertext) -> Vec<u8> {
    let mut message = b"sanctum/v2/pair/challenge".to_vec();
    message.extend_from_slice(transcript);
    message.extend_from_slice(&ct.x25519_eph);
    message.extend_from_slice(&ct.mlkem768_ct);
    message
}

/// What the root signs for the joiner: `"sanctum/v2/pair/root" || transcript || list_id ||
/// fingerprint(pinned_root)`.
fn ref_root_message(transcript: &[u8; 32], list_id: &[u8], pinned: &DevicePublic) -> Vec<u8> {
    [
        b"sanctum/v2/pair/root".as_slice(),
        transcript,
        list_id,
        &pinned.fingerprint(),
    ]
    .concat()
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

/// The challenge `inviter` makes for `request` when it holds `offer`.
fn reference_challenge(
    offer: &PairingOffer,
    inviter: &DeviceIdentity,
    request: &JoinRequest,
) -> Reference {
    let inviter_public = inviter.public();
    let transcript = ref_transcript(
        offer,
        &request.joiner,
        &request.joiner_name,
        &inviter_public,
    );
    let (ct, k) = hybrid_encapsulate(&request.joiner, &transcript).unwrap();
    let sig = inviter.sign(&ref_challenge_message(&transcript, &ct));
    Reference {
        challenge: PairingChallenge {
            inviter: inviter_public,
            ct,
            sig,
        },
        welcome_key: hkdf32(k.expose(), b"sanctum/v2/pair/welcome"),
        transcript,
        sas: ref_sas(&k),
    }
}

impl Reference {
    /// Signs what `plaintext` says about the list with `root`, as the inviter's `confirm` does,
    /// and seals it all.
    fn welcome(&self, root: &DeviceIdentity, plaintext: &serde_json::Value) -> Welcome {
        let list_id = URL_SAFE_NO_PAD
            .decode(plaintext["list_id"].as_str().unwrap())
            .unwrap();
        let pinned = serde_json::from_value(plaintext["pinned_root"].clone()).unwrap();
        let sig = root.sign(&ref_root_message(&self.transcript, &list_id, &pinned));
        self.welcome_with(&sig, plaintext)
    }

    /// Seals `plaintext` with `sig` as the root's signature.
    fn welcome_with(&self, sig: &HybridSignature, plaintext: &serde_json::Value) -> Welcome {
        let mut plaintext = plaintext.clone();
        plaintext["root_sig"] = serde_json::to_value(sig).unwrap();
        self.seal(&plaintext)
    }

    fn seal(&self, plaintext: &serde_json::Value) -> Welcome {
        Welcome {
            sealed: seal(&self.welcome_key, &json(plaintext), &self.transcript),
        }
    }
}

/// The documented content of a Welcome, without `root_sig`.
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
fn reference_session(w: &World, joiner: &DeviceIdentity) -> (Reference, JoinerAwaitingConfirm) {
    let (offer, _unused_state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    let (request, joiner_state) = join(joiner, "phone", &offer, NOW + 1_000).unwrap();
    let reference = reference_challenge(&offer, &w.inviter, &request);
    let waiting = joiner_state
        .on_challenge(&reference.challenge, NOW + 3_000)
        .unwrap();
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
    let joined = finish(h.joiner_wait, &wire(&welcome)).unwrap();

    assert_eq!(joined.account_key, *w.acc.account_key());
    assert_eq!(joined.bundle, w.bundle);
    assert_eq!(joined.list_id, w.devices.list_id());
    assert_eq!(&joined.pinned_root, w.devices.pinned_root());
    assert_eq!(joined.pinned_root, w.root.public());
    assert_eq!(joined.device_ops.as_slice(), w.devices.ops());

    // The joiner rebuilds the list from what it was given, and is in it.
    let rebuilt = DeviceList::from_ops(
        joined.bundle.account_id,
        joined.list_id,
        joined.pinned_root.clone(),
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
        err_of(finish(second.joiner_wait, &welcome_of_first)),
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
    drop(joiner_state.on_challenge(&challenge, NOW + 3).unwrap());
    let ops_before = w.devices.ops().to_vec();
    assert_eq!(
        err_of(confirm(&mut w, wait, offer.expires_ms + 1)),
        CoreError::PairingExpired
    );
    assert_eq!(w.devices.ops(), ops_before.as_slice());
    assert!(!w.devices.is_authorized(&joiner.public().id()));
}

#[test]
fn the_joiners_steps_expire_too() {
    let mut w = world();
    let joiner = seeded(0x22);
    let expires = NOW + OFFER_TTL_MS;

    // The challenge reaches the joiner too late.
    let (offer, state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    let (request, joiner_state) = join(&joiner, "phone", &offer, NOW + 1).unwrap();
    let (challenge, _wait) = state.on_join(&request, NOW + 2).unwrap();
    assert_eq!(
        err_of(joiner_state.on_challenge(&challenge, expires + 1)),
        CoreError::PairingExpired
    );

    // The Welcome (made in time) reaches the joiner, or its user types the password, too late.
    let (offer, state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    let (request, joiner_state) = join(&joiner, "phone", &offer, NOW + 1).unwrap();
    let (challenge, wait) = state.on_join(&request, NOW + 2).unwrap();
    let joiner_wait = joiner_state.on_challenge(&challenge, NOW + 3).unwrap();
    let welcome = confirm(&mut w, wait, NOW + 4).unwrap();
    let joiner_wait = joiner_wait.confirm_sas();
    assert_eq!(
        err_of(joiner_wait.on_welcome(&welcome, PASSWORD, expires + 1)),
        CoreError::PairingExpired
    );
}

#[test]
fn the_offer_is_valid_until_its_expiry_included() {
    let mut w = world();
    let joiner = seeded(0x22);
    let (offer, state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    let last = offer.expires_ms;
    let (request, joiner_state) = join(&joiner, "phone", &offer, last).unwrap();
    let (challenge, wait) = state.on_join(&request, last).unwrap();
    let joiner_wait = joiner_state.on_challenge(&challenge, last).unwrap();
    let welcome = confirm(&mut w, wait, last).unwrap();
    assert!(joiner_wait
        .confirm_sas()
        .on_welcome(&welcome, PASSWORD, last)
        .is_ok());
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
    assert_eq!(
        h.request.mac,
        ref_mac(&h.offer.token, &joiner.public(), "phone")
    );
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

    // The key exchange and signature are the real challenge's, the identity is not the one of
    // the QR code.
    let mallory = seeded(0x66);
    assert_ne!(mallory.public().fingerprint(), offer.inviter_fp);
    let substituted = PairingChallenge {
        inviter: mallory.public(),
        ..real.clone()
    };
    assert_eq!(
        err_of(joiner_state.on_challenge(&substituted, NOW + 3)),
        CoreError::PairingMismatch
    );

    // A whole challenge made, and correctly signed, by Mallory for this joiner: same outcome.
    let (offer, _state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    let (request, joiner_state) = join(&joiner, "phone", &offer, NOW + 1).unwrap();
    let forged = reference_challenge(&offer, &mallory, &request).challenge;
    assert_eq!(
        err_of(joiner_state.on_challenge(&forged, NOW + 3)),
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
        err_of(joiner_state.on_challenge(&challenge, NOW + 3)),
        CoreError::Malformed(_)
    ));
}

/// The attack of the review: somebody who holds the QR code (a camera, a shoulder, or a man in
/// the middle who drops the joiner's request) has the token and the inviter's public record.
/// They compute the transcript correctly, make a key exchange with the real joiner and a
/// Welcome of their own, and hope the joiner accepts the challenge, so that the two screens can
/// be made to show the same code.
#[test]
fn forged_challenge_by_qr_holder_rejected() {
    let w = world();
    let joiner = seeded(0x22);
    let mallory = seeded(0x66);
    let (offer, inviter_state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    let offer = parse_offer(&offer.to_uri()).unwrap(); // Mallory holds the QR code.
    let (request, joiner_state) = join(&joiner, "phone", &offer, NOW + 1).unwrap();

    // What Mallory can do: everything but sign as the inviter.
    let inviter_public = w.inviter.public(); // copied from the network
    let transcript = ref_transcript(
        &offer,
        &request.joiner,
        &request.joiner_name,
        &inviter_public,
    );
    let (ct, k) = hybrid_encapsulate(&request.joiner, &transcript).unwrap();
    let message = ref_challenge_message(&transcript, &ct);
    let fake_welcome = Welcome {
        sealed: seal(
            &hkdf32(k.expose(), b"sanctum/v2/pair/welcome"),
            b"{\"not\":\"a real welcome\"}",
            &transcript,
        ),
    };
    drop(fake_welcome);

    // A genuine signature of the inviter, but for another request: Mallory sent the inviter its
    // own request (it has the token), and got this challenge for it.
    let (genuine_for_mallory, _wait) = {
        let (mallory_request, _) = join(&mallory, "mallory", &offer, NOW + 1).unwrap();
        inviter_state.on_join(&mallory_request, NOW + 2).unwrap()
    };
    // Mallory's own signature of the right message, and one half of each.
    let signed_by_mallory = mallory.sign(&message);
    let signed_by_inviter_elsewhere = genuine_for_mallory.sig.clone();
    let signed_by_inviter_here = w.inviter.sign(&message); // what only the inviter can make
    let sigs = [
        (
            "no signature",
            HybridSignature {
                ed25519: vec![],
                mldsa65: vec![],
            },
        ),
        (
            "zeroes",
            HybridSignature {
                ed25519: vec![0; 64],
                mldsa65: vec![0; 3309],
            },
        ),
        ("mallory's key", signed_by_mallory.clone()),
        (
            "the inviter's, for another request",
            signed_by_inviter_elsewhere,
        ),
        (
            "ed25519 of the inviter, ml-dsa of mallory",
            HybridSignature {
                ed25519: signed_by_inviter_here.ed25519.clone(),
                mldsa65: signed_by_mallory.mldsa65.clone(),
            },
        ),
        (
            "ed25519 of mallory, ml-dsa of the inviter",
            HybridSignature {
                ed25519: signed_by_mallory.ed25519,
                mldsa65: signed_by_inviter_here.mldsa65.clone(),
            },
        ),
    ];
    // Each attempt is a new session (a state is used once).
    for (what, sig) in sigs {
        let (offer, _state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
        let (request, joiner_state) = join(&joiner, "phone", &offer, NOW + 1).unwrap();
        let transcript = ref_transcript(
            &offer,
            &request.joiner,
            &request.joiner_name,
            &inviter_public,
        );
        let (ct, _k) = hybrid_encapsulate(&request.joiner, &transcript).unwrap();
        let forged = PairingChallenge {
            inviter: inviter_public.clone(),
            ct,
            sig,
        };
        assert_eq!(
            err_of(joiner_state.on_challenge(&forged, NOW + 3)),
            CoreError::PairingMismatch,
            "{what}"
        );
    }

    // The genuine challenge that the inviter made for Mallory's request does not work on the
    // real joiner either, however it is dressed up.
    assert_eq!(
        err_of(joiner_state.on_challenge(&genuine_for_mallory, NOW + 3)),
        CoreError::PairingMismatch
    );
}

#[test]
fn a_challenge_for_another_request_is_rejected() {
    // The same inviter, the same offer, two joiners: the second to ask gets a challenge that
    // verifies for it only.
    let w = world();
    let (offer, state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    let (_request_a, state_a) = join(&seeded(0x22), "phone", &offer, NOW + 1).unwrap();
    let (request_b, state_b) = join(&seeded(0x23), "phone", &offer, NOW + 1).unwrap();
    let challenge_b = reference_challenge(&offer, &w.inviter, &request_b).challenge;
    drop(state);
    assert_eq!(
        err_of(state_a.on_challenge(&challenge_b, NOW + 3)),
        CoreError::PairingMismatch
    );
    assert!(state_b.on_challenge(&challenge_b, NOW + 3).is_ok());
}

#[test]
fn a_tampered_key_exchange_is_rejected_before_any_code_is_shown() {
    let w = world();
    let joiner = seeded(0x22);
    type Tamper = fn(&mut PairingChallenge);
    let tampers: [(&str, Tamper); 4] = [
        // A man in the middle swaps the key exchange for one of its own.
        ("swapped key exchange", |c| {
            c.ct = hybrid_encapsulate(&seeded(0x22).public(), b"mallory")
                .unwrap()
                .0;
        }),
        ("flipped ml-kem byte", |c| c.ct.mlkem768_ct[0] ^= 1),
        ("flipped x25519 byte", |c| c.ct.x25519_eph[0] ^= 1),
        ("truncated ml-kem ciphertext", |c| {
            c.ct.mlkem768_ct.pop();
        }),
    ];
    for (what, tamper) in tampers {
        let (offer, state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
        let (request, joiner_state) = join(&joiner, "phone", &offer, NOW + 1).unwrap();
        let (mut challenge, _wait) = state.on_join(&request, NOW + 2).unwrap();
        tamper(&mut challenge);
        assert_eq!(
            err_of(joiner_state.on_challenge(&challenge, NOW + 3)),
            CoreError::PairingMismatch,
            "{what}"
        );
    }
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
        broken.mac = ref_mac(&offer.token, &broken.joiner, &broken.joiner_name);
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
    drop(joiner_state.on_challenge(&challenge, NOW + 3).unwrap());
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
    let joined = finish(waiting, &reference.welcome(&w.root, &plaintext)).unwrap();
    assert_eq!(joined.account_key, *w.acc.account_key());
    assert_eq!(joined.device_ops, ops);
    assert_eq!(joined.list_id, w.devices.list_id());
}

#[test]
fn the_sas_is_the_documented_one_for_many_sessions() {
    // (That a code keeps its leading zeros is checked, deterministically, in the unit tests.)
    let w = world();
    let joiner = seeded(0x22);
    for _ in 0..40 {
        let (reference, waiting) = reference_session(&w, &joiner);
        let sas = waiting.sas();
        assert_eq!(sas, reference.sas);
        assert_eq!(sas.len(), 6, "{sas}");
    }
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
        err_of(finish(waiting, &reference.welcome(&w.root, &plaintext))),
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
        err_of(finish(waiting, &reference.welcome(&w.root, &plaintext))),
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
        err_of(finish(waiting, &reference.welcome(&w.root, &plaintext))),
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
        err_of(finish(waiting, &reference.welcome(&w.root, &plaintext))),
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
        err_of(finish(waiting, &reference.welcome(&w.root, &plaintext))),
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
    assert_eq!(err_of(finish(waiting, &welcome)), CoreError::Decrypt);

    // Sealed under another key.
    let (reference, waiting) = reference_session(&w, &joiner);
    let welcome = Welcome {
        sealed: seal(
            &SecretKey32::from_bytes([5; 32]),
            &json(&plaintext),
            &reference.transcript,
        ),
    };
    assert_eq!(err_of(finish(waiting, &welcome)), CoreError::Decrypt);

    // Altered after sealing.
    let (reference, waiting) = reference_session(&w, &joiner);
    let mut welcome = reference.welcome(&w.root, &plaintext);
    let middle = welcome.sealed.len() / 2;
    welcome.sealed[middle] ^= 1;
    assert_eq!(err_of(finish(waiting, &welcome)), CoreError::Decrypt);

    // Not even an envelope.
    let (_reference, waiting) = reference_session(&w, &joiner);
    assert!(matches!(
        err_of(finish(
            waiting,
            &Welcome {
                sealed: vec![1, 2, 3]
            }
        )),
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
                err_of(finish(waiting, &reference.seal(&content))),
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
        err_of(finish(waiting, &reference.welcome(&w.root, &plaintext))),
        CoreError::Malformed(_)
    ));
}

// ---------------------------------------------------------------------------
// The master password, as the joiner checks the Welcome with it
// ---------------------------------------------------------------------------

/// A Welcome in the documented format with `bundle`, `key`, `root` and `ops`, made by the
/// inviter of `w` (whose key the QR code pins) for a session with `joiner`.
fn welcome_of(
    w: &World,
    joiner: &DeviceIdentity,
    bundle: &AccountBundle,
    key: &SecretKey32,
    list_id: [u8; 16],
    root: &DevicePublic,
    ops: &[SignedDeviceOp],
) -> (Welcome, JoinerAwaitingConfirm) {
    let (reference, waiting) = reference_session(w, joiner);
    let plaintext = welcome_json(bundle, key, list_id, root, ops);
    (reference.welcome(&w.root, &plaintext), waiting)
}

#[test]
fn phishing_offer_vault_rejected_by_password_check() {
    // The QR code is an attacker's: their own device, their own account, their own password.
    // Everything the protocol authenticates is genuine (the signature is the inviter's, the SAS
    // is equal on both screens, the Welcome opens), and the account is not the user's.
    let mut evil = world_with("the attacker's password");
    let joiner = seeded(0x22);
    let h = handshake(&evil, &joiner, "phone");
    assert_eq!(h.inviter_wait.sas(), h.joiner_wait.sas());
    let welcome = confirm(&mut evil, h.inviter_wait, NOW + 10_000).unwrap();
    // The user types their own password (not the attacker's).
    assert_eq!(
        err_of(finish(h.joiner_wait, &welcome)),
        CoreError::WrongPassword
    );

    // The same Welcome is accepted with the password it was made for (so the rejection above
    // is about the password and nothing else).
    let mut evil = world_with("the attacker's password");
    let h = handshake(&evil, &seeded(0x22), "phone");
    let welcome = confirm(&mut evil, h.inviter_wait, NOW + 10_000).unwrap();
    let joined = h
        .joiner_wait
        .confirm_sas()
        .on_welcome(&welcome, "the attacker's password", WELCOME_AT)
        .unwrap();
    assert_eq!(joined.account_key, *evil.acc.account_key());
}

#[test]
fn a_welcome_with_the_users_bundle_but_another_key_or_root_is_a_mismatch() {
    // A phishing inviter that serves the user's public bundle (it is on the server), and the
    // user's public device list and root, or a list and root of its own. The bundle is the
    // user's, so the user's password unlocks it: what the Welcome says next to the bundle must
    // agree with it.
    let mut user = world();
    let joiner = seeded(0x22);
    let user_ops = ops_authorizing(&mut user, &joiner.public());

    // Control: the user's bundle, key, root and list.
    let (welcome, waiting) = welcome_of(
        &user,
        &joiner,
        &user.bundle,
        user.acc.account_key(),
        user.devices.list_id(),
        &user.root.public(),
        &user_ops,
    );
    assert!(finish(waiting, &welcome).is_ok());

    // Only the key is not the user's (the attacker does not have it): the bundle and the list
    // are public and right, the password unlocks the bundle to another key.
    let (welcome, waiting) = welcome_of(
        &user,
        &joiner,
        &user.bundle,
        &SecretKey32::from_bytes([0x5A; 32]),
        user.devices.list_id(),
        &user.root.public(),
        &user_ops,
    );
    assert_eq!(
        err_of(finish(waiting, &welcome)),
        CoreError::PairingMismatch
    );

    // Only the root (and the list it signs) is not the user's: an attacker that even had the
    // key. Both devices are authorized in it, the account is the right one, the key is right.
    let attacker_root = seeded(0x77);
    let mut clock = HlcClock::new(joiner.public().id());
    let (mut list, _) = DeviceList::genesis(
        &attacker_root,
        user.bundle.account_id,
        user.inviter.public(),
        "inviter",
        clock.tick(NOW),
    )
    .unwrap();
    list.add(
        &attacker_root,
        joiner.public(),
        "phone",
        clock.tick(NOW + 1),
    )
    .unwrap();
    assert!(list.is_authorized(&joiner.public().id()));
    assert!(list.is_authorized(&user.inviter.public().id()));
    let (welcome, waiting) = welcome_of(
        &user,
        &joiner,
        &user.bundle,
        user.acc.account_key(),
        list.list_id(),
        &attacker_root.public(),
        list.ops(),
    );
    assert_eq!(
        err_of(finish(waiting, &welcome)),
        CoreError::PairingMismatch
    );
}

#[test]
fn a_wrong_password_is_wrong_password() {
    let mut w = world();
    let h = handshake(&w, &seeded(0x22), "phone");
    let welcome = confirm(&mut w, h.inviter_wait, NOW + 10_000).unwrap();
    let waiting = h.joiner_wait.confirm_sas();
    assert_eq!(
        err_of(waiting.on_welcome(&welcome, "not my password", WELCOME_AT)),
        CoreError::WrongPassword
    );
}

#[test]
fn the_bundles_kdf_parameters_are_checked_before_deriving_anything() {
    let mut w = world();
    let joiner = seeded(0x22);
    let ops = ops_authorizing(&mut w, &joiner.public());
    for (what, kdf) in [
        (
            "weaker than the floor",
            KdfParams {
                t: 1,
                ..KdfParams::MIN
            },
        ),
        (
            "less memory than the floor",
            KdfParams {
                m_kib: 1024,
                ..KdfParams::MIN
            },
        ),
        (
            "no lanes",
            KdfParams {
                p: 0,
                ..KdfParams::MIN
            },
        ),
        (
            "memory above the ceiling",
            KdfParams {
                m_kib: u32::MAX,
                ..KdfParams::MIN
            },
        ),
        (
            "passes above the ceiling",
            KdfParams {
                t: u32::MAX,
                ..KdfParams::MIN
            },
        ),
    ] {
        let mut bundle = w.bundle.clone();
        bundle.kdf = kdf;
        let (welcome, waiting) = welcome_of(
            &w,
            &joiner,
            &bundle,
            w.acc.account_key(),
            w.devices.list_id(),
            &w.root.public(),
            &ops,
        );
        assert_eq!(
            err_of(finish(waiting, &welcome)),
            CoreError::WeakKdfParams,
            "{what}"
        );
    }

    // And before anything that costs more than a comparison: a list that authorizes nobody does
    // not get to be the reason for the refusal.
    let mut bundle = w.bundle.clone();
    bundle.kdf.t = 1;
    let (welcome, waiting) = welcome_of(
        &w,
        &joiner,
        &bundle,
        w.acc.account_key(),
        w.devices.list_id(),
        &w.root.public(),
        &[],
    );
    assert_eq!(
        err_of(finish(waiting, &welcome)),
        CoreError::WeakKdfParams,
        "an empty list"
    );
}

#[test]
fn a_welcome_whose_list_does_not_authorize_the_inviter_is_a_mismatch() {
    // The list authorizes the joiner, but the device that made the QR code is not in it.
    let w = world();
    let joiner = seeded(0x22);
    let mut clock = HlcClock::new(joiner.public().id());
    let (list, _) = DeviceList::genesis(
        &w.root,
        w.bundle.account_id,
        joiner.public(),
        "phone",
        clock.tick(NOW),
    )
    .unwrap();
    assert!(list.is_authorized(&joiner.public().id()));
    assert!(!list.is_authorized(&w.inviter.public().id()));
    let (welcome, waiting) = welcome_of(
        &w,
        &joiner,
        &w.bundle,
        w.acc.account_key(),
        list.list_id(),
        &w.root.public(),
        list.ops(),
    );
    assert_eq!(
        err_of(finish(waiting, &welcome)),
        CoreError::PairingMismatch
    );
}

// ---------------------------------------------------------------------------
// After the root or the account key has changed
// ---------------------------------------------------------------------------

/// The master password and the account key of `w` as they change over its life, with the root
/// rotated each time the password does.
impl World {
    fn follow(&mut self, new_password: &str, old_root: DeviceIdentity) {
        self.root = devlist_root(new_password, &self.bundle).unwrap();
        self.devices
            .rotate_root(&old_root, &self.root, self.clock.tick(NOW))
            .unwrap();
    }

    fn change_password(&mut self, old: &str, new: &str) {
        let old_root = devlist_root(old, &self.bundle).unwrap();
        (self.bundle, self.acc) =
            change_password(&self.acc, &self.bundle, old, new, KdfParams::MIN).unwrap();
        self.follow(new, old_root);
    }

    fn rotate_key(&mut self, password: &str) {
        (self.bundle, self.acc, _) = rotate_account_key(&self.acc, &self.bundle, password).unwrap();
    }

    fn change_both(&mut self, old: &str, new: &str) {
        let old_root = devlist_root(old, &self.bundle).unwrap();
        (self.bundle, self.acc, _) =
            change_password_and_rotate_key(&self.acc, &self.bundle, old, new, KdfParams::MIN)
                .unwrap();
        self.follow(new, old_root);
    }
}

/// Pairs a new device, whose user types `password`, and checks what it gets.
fn pairs(w: &mut World, byte: u8, password: &str) {
    let joiner = seeded(byte);
    let h = handshake(w, &joiner, "phone");
    let welcome = confirm(w, h.inviter_wait, NOW + 10_000).unwrap();
    let joined = h
        .joiner_wait
        .confirm_sas()
        .on_welcome(&wire(&welcome), password, WELCOME_AT)
        .unwrap();
    assert_eq!(joined.account_key, *w.acc.account_key());
    assert_eq!(&joined.pinned_root, w.devices.pinned_root());
    let list = DeviceList::from_ops(
        joined.bundle.account_id,
        joined.list_id,
        joined.pinned_root,
        joined.device_ops,
    );
    assert_eq!(list.current_root(), Some(&w.root.public()));
    assert_eq!(list.active(), w.devices.active());
    assert!(list.is_authorized(&joiner.public().id()));
}

#[test]
fn pairing_works_after_password_changes() {
    let mut w = world();
    let first_root = w.root.public();
    w.change_password(PASSWORD, "two");
    pairs(&mut w, 0x22, "two");
    w.change_password("two", "three");
    pairs(&mut w, 0x23, "three");
    // The list still starts from the first root, which the password no longer derives.
    assert_eq!(w.devices.pinned_root(), &first_root);
    assert_ne!(w.root.public(), first_root);
    assert_eq!(w.devices.active().len(), 3);
}

#[test]
fn pairing_works_after_an_account_key_rotation() {
    let mut w = world();
    w.rotate_key(PASSWORD);
    pairs(&mut w, 0x22, PASSWORD);
}

#[test]
fn pairing_works_after_password_and_key_changes_together() {
    let mut w = world();
    w.rotate_key(PASSWORD);
    w.change_password(PASSWORD, "two");
    pairs(&mut w, 0x22, "two");
    w.change_both("two", "three");
    pairs(&mut w, 0x23, "three");
    w.rotate_key("three");
    pairs(&mut w, 0x24, "three");
}

#[test]
fn a_password_change_without_a_root_rotation_does_not_pair() {
    // The list's current root is then not the one the password derives.
    let mut w = world();
    (w.bundle, w.acc) =
        change_password(&w.acc, &w.bundle, PASSWORD, "two", KdfParams::MIN).unwrap();
    let h = handshake(&w, &seeded(0x22), "phone");
    let welcome = confirm(&mut w, h.inviter_wait, NOW + 10_000).unwrap();
    assert_eq!(
        err_of(
            h.joiner_wait
                .confirm_sas()
                .on_welcome(&welcome, "two", WELCOME_AT)
        ),
        CoreError::PairingMismatch
    );
}

#[test]
fn confirm_refuses_an_account_that_is_out_of_date() {
    // Another device rotated the account key: `acc` holds the old one.
    let mut w = world();
    let (rotated, _, _) = rotate_account_key(&w.acc, &w.bundle, PASSWORD).unwrap();
    w.bundle = rotated;
    let h = handshake(&w, &seeded(0x22), "phone");
    let before = w.devices.ops().to_vec();
    assert!(matches!(
        err_of(confirm(&mut w, h.inviter_wait, NOW + 10_000)),
        CoreError::Malformed(_)
    ));
    assert_eq!(w.devices.ops(), before.as_slice());
}

// ---------------------------------------------------------------------------
// The root's signature in the Welcome
// ---------------------------------------------------------------------------

/// What a stolen device that is still trusted can send: it has the account key and the bundle,
/// not the password. Its list starts from a root M of its own, which "hands over" to the user's
/// public root, with a device of the thief among the members.
fn forged_pin(w: &World, joiner: &DevicePublic) -> (DeviceIdentity, serde_json::Value) {
    let (own_root, extra) = (seeded(0x77), seeded(0x78));
    let list_id = [7; 16];
    let handover = sign_op(
        &own_root,
        w.bundle.account_id,
        list_id,
        DeviceOp::RotateRoot {
            new_root: w.root.public(),
            members: vec![
                (w.inviter.public(), "laptop".into()),
                (joiner.clone(), "phone".into()),
                (extra.public(), "extra".into()),
            ],
            revoked: vec![],
        },
        w.clock.last(),
    );
    // The list is valid, its current root is the user's, and the extra device is in it.
    let list = DeviceList::from_ops(
        w.bundle.account_id,
        list_id,
        own_root.public(),
        vec![handover.clone()],
    );
    assert_eq!(list.current_root(), Some(&w.root.public()));
    assert!(list.is_authorized(&extra.public().id()));
    let content = welcome_json(
        &w.bundle,
        w.acc.account_key(),
        list_id,
        &own_root.public(),
        &[handover],
    );
    (own_root, content)
}

#[test]
fn a_forged_pin_that_hands_over_to_the_users_root_is_rejected() {
    let w = world();
    let joiner = seeded(0x22);
    let (own_root, content) = forged_pin(&w, &joiner.public());

    // Signed by whatever the thief has.
    for signer in [&own_root, &w.inviter] {
        let (reference, waiting) = reference_session(&w, &joiner);
        assert_eq!(
            err_of(finish(waiting, &reference.welcome(signer, &content))),
            CoreError::PairingMismatch
        );
    }
    // Not signed at all.
    let (reference, waiting) = reference_session(&w, &joiner);
    assert!(matches!(
        err_of(finish(waiting, &reference.seal(&content))),
        CoreError::Malformed(_)
    ));
    // Only the user's root makes it pass: nothing but the signature stopped it above.
    let (reference, waiting) = reference_session(&w, &joiner);
    assert!(finish(waiting, &reference.welcome(&w.root, &content)).is_ok());
}

#[test]
fn a_root_signature_from_another_pairing_does_not_verify() {
    // The thief's device was the inviter of an honest pairing, so it has seen a genuine signature
    // of the user's root, for the same list, pin and even the same joiner.
    let mut w = world();
    let joiner = seeded(0x22);
    let ops = ops_authorizing(&mut w, &joiner.public());
    let content = welcome_json(
        &w.bundle,
        w.acc.account_key(),
        w.devices.list_id(),
        w.devices.pinned_root(),
        &ops,
    );
    let sign_for = |reference: &Reference| {
        w.root.sign(&ref_root_message(
            &reference.transcript,
            &w.devices.list_id(),
            w.devices.pinned_root(),
        ))
    };
    let (first, first_waiting) = reference_session(&w, &joiner);
    let replayed = sign_for(&first);
    assert!(finish(first_waiting, &first.welcome_with(&replayed, &content)).is_ok());

    let (second, waiting) = reference_session(&w, &joiner);
    assert_ne!(first.transcript, second.transcript);
    assert_eq!(
        err_of(finish(waiting, &second.welcome_with(&replayed, &content))),
        CoreError::PairingMismatch
    );
}

/// The message that is signed for a session, from its transcript.
type MessageFor<'a> = &'a dyn Fn(&[u8; 32]) -> Vec<u8>;

#[test]
fn the_root_signature_covers_the_transcript_the_list_and_the_pin() {
    let mut w = world();
    let joiner = seeded(0x22);
    let ops = ops_authorizing(&mut w, &joiner.public());
    let (list_id, pinned) = (w.devices.list_id(), w.devices.pinned_root().clone());
    let content = welcome_json(&w.bundle, w.acc.account_key(), list_id, &pinned, &ops);
    let try_with = |message: MessageFor| {
        let (reference, waiting) = reference_session(&w, &joiner);
        let sig = w.root.sign(&message(&reference.transcript));
        finish(waiting, &reference.welcome_with(&sig, &content)).map(|_| ())
    };

    assert_eq!(
        try_with(&|transcript| ref_root_message(transcript, &list_id, &pinned)),
        Ok(())
    );
    let mut other_list = list_id;
    other_list[0] ^= 1;
    let other_pin = seeded(0x77).public();
    let altered: [(&str, MessageFor); 5] = [
        ("transcript", &|transcript| {
            let mut other = *transcript;
            other[31] ^= 1;
            ref_root_message(&other, &list_id, &pinned)
        }),
        ("list id", &|transcript| {
            ref_root_message(transcript, &other_list, &pinned)
        }),
        ("pin", &|transcript| {
            ref_root_message(transcript, &list_id, &other_pin)
        }),
        ("label", &|transcript| {
            let mut message = ref_root_message(transcript, &list_id, &pinned);
            message[0] ^= 1;
            message
        }),
        ("no label", &|transcript| {
            ref_root_message(transcript, &list_id, &pinned)[20..].to_vec()
        }),
    ];
    for (what, message) in altered {
        assert_eq!(try_with(message), Err(CoreError::PairingMismatch), "{what}");
    }
}

#[test]
fn a_joiner_revoked_in_the_list_is_a_mismatch() {
    let mut w = world();
    let joiner = seeded(0x22);
    let mut ops = ops_authorizing(&mut w, &joiner.public());
    ops.push(
        w.devices
            .revoke(&w.root, joiner.public().id(), w.clock.tick(NOW + 6))
            .unwrap(),
    );
    let (welcome, waiting) = welcome_of(
        &w,
        &joiner,
        &w.bundle,
        w.acc.account_key(),
        w.devices.list_id(),
        &w.root.public(),
        &ops,
    );
    assert_eq!(
        err_of(finish(waiting, &welcome)),
        CoreError::PairingMismatch
    );
}

// ---------------------------------------------------------------------------
// The name
// ---------------------------------------------------------------------------

#[test]
fn renamed_joiner_detected() {
    let w = world();
    let joiner = seeded(0x22);

    // Somebody on the path changes the name of the request: the MAC no longer matches.
    let (offer, state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    let (mut request, _) = join(&joiner, "phone", &offer, NOW + 1).unwrap();
    request.joiner_name = "Léa's phone".to_owned();
    assert_eq!(
        err_of(state.on_join(&request, NOW + 2)),
        CoreError::PairingMismatch
    );

    // Somebody who holds the QR code can make a request with another name and a good MAC, and
    // the inviter answers it; the joiner, who asked as "phone", rejects that answer: its
    // transcript has its own name.
    let (offer, state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    let (request, joiner_state) = join(&joiner, "phone", &offer, NOW + 1).unwrap();
    let renamed = JoinRequest {
        joiner_name: "tablet".to_owned(),
        mac: ref_mac(&offer.token, &request.joiner, "tablet"),
        ..request
    };
    let (challenge, _wait) = state.on_join(&renamed, NOW + 2).unwrap();
    assert_eq!(
        err_of(joiner_state.on_challenge(&challenge, NOW + 3)),
        CoreError::PairingMismatch
    );

    // The name of the request is the one of the Add.
    let mut w = w;
    let h = handshake(&w, &joiner, "phone");
    assert_eq!(h.request.joiner_name, "phone");
    confirm(&mut w, h.inviter_wait, NOW + 10_000).unwrap();
    assert!(w
        .devices
        .active()
        .iter()
        .any(|(public, name)| public.id() == joiner.public().id() && name == "phone"));
}

#[test]
fn bad_names_are_refused_on_both_sides() {
    let w = world();
    let joiner = seeded(0x22);
    // Characters that change the direction of the text (e.g. a right-to-left override), that are
    // invisible or zero-width, or that end a line or a paragraph, at the end of a name, or in the
    // middle of one.
    let hidden = ['\u{061C}', '\u{200E}', '\u{200F}']
        .into_iter()
        .chain('\u{202A}'..='\u{202E}')
        .chain('\u{2066}'..='\u{2069}')
        .chain(['\u{00AD}', '\u{180E}', '\u{200B}'])
        .chain('\u{2060}'..='\u{2064}')
        .chain(['\u{FEFF}'])
        .chain('\u{FFF9}'..='\u{FFFB}')
        .chain(['\u{2028}', '\u{2029}'])
        .flat_map(|c| [format!("phone{c}"), format!("ph{c}one")]);
    let bad: Vec<String> = [
        "",
        "ph\none",
        "phone\r",
        "\tphone",
        "ph\u{0}one",
        "phone\u{7f}",
        "phone\u{85}",
        "phone\u{9b}",
    ]
    .into_iter()
    .map(str::to_owned)
    .chain(hidden)
    .collect();
    let (offer, _state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    let (request, _) = join(&joiner, "phone", &offer, NOW + 1).unwrap();
    for name in &bad {
        assert!(
            matches!(
                err_of(join(&joiner, name, &offer, NOW + 1)),
                CoreError::Malformed(_)
            ),
            "join {name:?}"
        );
        // A request that a hostile joiner makes by hand, with a good MAC.
        let (offer, state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
        let hand_made = JoinRequest {
            joiner_name: name.clone(),
            mac: ref_mac(&offer.token, &request.joiner, name),
            ..request.clone()
        };
        assert!(
            matches!(
                err_of(state.on_join(&hand_made, NOW + 2)),
                CoreError::Malformed(_)
            ),
            "on_join {name:?}"
        );
    }
    // Ordinary names, with accents, emoji, spaces and punctuation, are fine.
    for name in ["Léa's phone", "Bureau 📱", "x", "PC (travail) - 2"] {
        assert!(join(&joiner, name, &offer, NOW + 1).is_ok(), "{name:?}");
    }
    // The joiner and the non-joiner (family emoji, Persian) and the tag characters (the flag of
    // England) are not on the list: those names cannot be written without them.
    for name in [
        "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}",
        "\u{0645}\u{06CC}\u{200C}\u{062E}\u{0648}\u{0627}\u{0647}\u{0645}",
        "\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}",
    ] {
        assert!(join(&joiner, name, &offer, NOW + 1).is_ok(), "{name:?}");
        let (offer, state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
        let hand_made = JoinRequest {
            joiner_name: name.to_owned(),
            mac: ref_mac(&offer.token, &request.joiner, name),
            ..request.clone()
        };
        assert!(
            state.on_join(&hand_made, NOW + 2).is_ok(),
            "on_join {name:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// The offer is bound into the session
// ---------------------------------------------------------------------------

type Change = fn(&mut PairingOffer);

/// One change per field of the offer.
fn offer_changes() -> [(&'static str, Change); 6] {
    [
        ("addr", |o| o.addr.push('x')),
        ("expires_ms", |o| o.expires_ms += 1),
        ("token", |o| o.token[0] ^= 1),
        ("account_id", |o| o.account_id = Uuid::from_u128(9)),
        ("inviter_fp", |o| o.inviter_fp[0] ^= 1),
        ("v", |o| o.v = 3),
    ]
}

#[test]
fn every_field_of_the_offer_is_in_the_transcript() {
    // The inviter (here a stand-in that holds the true key) answers for an offer that differs
    // from the joiner's in one field: the signature is over another transcript.
    let w = world();
    let joiner = seeded(0x22);

    // Control: no change, accepted.
    let (offer, _state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    let (request, joiner_state) = join(&joiner, "phone", &offer, NOW + 1).unwrap();
    let challenge = reference_challenge(&offer, &w.inviter, &request).challenge;
    assert!(joiner_state.on_challenge(&challenge, NOW + 3).is_ok());

    for (field, change) in offer_changes() {
        let (offer, _state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
        let (request, joiner_state) = join(&joiner, "phone", &offer, NOW + 1).unwrap();
        let mut altered = offer.clone();
        change(&mut altered);
        assert_ne!(altered, offer, "{field}");
        let challenge = reference_challenge(&altered, &w.inviter, &request).challenge;
        assert_eq!(
            err_of(joiner_state.on_challenge(&challenge, NOW + 3)),
            CoreError::PairingMismatch,
            "{field}"
        );
    }
}

#[test]
fn an_offer_altered_on_the_joiners_side_fails_somewhere() {
    // The joiner scanned something else than the inviter showed. Whatever the field, the
    // exchange does not complete.
    let w = world();
    let joiner = seeded(0x22);
    for (field, change) in offer_changes() {
        let (offer, state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
        let mut altered = offer.clone();
        change(&mut altered);

        let outcome = (|| -> Result<(), CoreError> {
            let (request, joiner_state) = join(&joiner, "phone", &altered, NOW + 1)?;
            let (challenge, _wait) = state.on_join(&request, NOW + 2)?;
            joiner_state.on_challenge(&challenge, NOW + 3)?;
            Ok(())
        })();
        let expected = match field {
            // The joiner's own check of the version.
            "v" => CoreError::Malformed("unsupported pairing offer version".into()),
            // The inviter's check of the MAC.
            "token" => CoreError::PairingMismatch,
            // The joiner's check of the signature, or of the pinned fingerprint.
            _ => CoreError::PairingMismatch,
        };
        assert_eq!(outcome, Err(expected), "{field}");
    }
}

#[test]
fn parse_offer_rejects_unknown_fields() {
    let mut value = offer_value();
    value["extra"] = 1.into();
    assert_malformed(parse_offer(&uri_of(&value.to_string())), "an extra field");
    let mut value = offer_value();
    value["V"] = 2.into();
    assert_malformed(
        parse_offer(&uri_of(&value.to_string())),
        "a field in another case",
    );
    // Control: the offer itself.
    assert!(parse_offer(&uri_of(&offer_value().to_string())).is_ok());
}

// ---------------------------------------------------------------------------
// The token is a secret
// ---------------------------------------------------------------------------

#[test]
fn debug_never_shows_the_token() {
    let w = world();
    let joiner = seeded(0x22);
    let (offer, inviter_state) = create_offer(&w.inviter, ADDR, w.bundle.account_id, NOW);
    let token_text = URL_SAFE_NO_PAD.encode(offer.token);
    let token_array = format!("{:?}", offer.token);
    let token_hex: String = offer.token.iter().map(|b| format!("{b:02x}")).collect();
    let check = |what: &str, text: String| {
        for secret in [&token_text, &token_array, &token_hex] {
            assert!(!text.contains(secret.as_str()), "{what}: {text}");
        }
    };

    let shown = format!("{offer:?}");
    assert!(shown.contains("***") && shown.contains(ADDR), "{shown}");
    check("offer", shown);
    check("offer, pretty", format!("{offer:#?}"));
    check("inviter state", format!("{inviter_state:?}"));
    check("inviter state, pretty", format!("{inviter_state:#?}"));

    let (request, joiner_state) = join(&joiner, "phone", &offer, NOW + 1).unwrap();
    check("joiner state", format!("{joiner_state:?}"));
    check("joiner state, pretty", format!("{joiner_state:#?}"));
    let (challenge, inviter_wait) = inviter_state.on_join(&request, NOW + 2).unwrap();
    check("inviter awaiting confirm", format!("{inviter_wait:?}"));
    let joiner_wait = joiner_state.on_challenge(&challenge, NOW + 3).unwrap();
    check("joiner awaiting confirm", format!("{joiner_wait:?}"));
    let joiner_wait = joiner_wait.confirm_sas();
    check("joiner awaiting welcome", format!("{joiner_wait:?}"));
    // Nor the code, nor the keys.
    let sas = inviter_wait.sas();
    for text in [format!("{inviter_wait:?}"), format!("{joiner_wait:?}")] {
        assert!(!text.contains(&sas), "{text}");
    }
    // The offer is still an offer (clone, compare, serialize).
    assert_eq!(offer.clone(), offer);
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
