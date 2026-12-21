//! Pairing a new device by QR code.
//!
//! A device that already belongs to the account (the **inviter**) shows a QR
//! code; the new device (the **joiner**) scans it. Out of that comes a shared
//! secret that nobody else on the network can compute, a six-digit code
//! (the **SAS**) that both screens show and the user compares, and, once the
//! user has confirmed *and typed the master password again*, a **Welcome**: the
//! account key, the account bundle and the signed device list, sealed for the
//! joiner.
//!
//! ```text
//!   inviter                                         joiner
//!   create_offer ──── QR code (PairingOffer) ────▶  parse_offer
//!                                                   join
//!   InviterState::on_join  ◀── JoinRequest ───────  (joiner public key, name, MAC)
//!        │                 ─── PairingChallenge ──▶ JoinerState::on_challenge
//!        ▼                     (inviter public key, KEM ciphertext)
//!   InviterAwaitingConfirm                          JoinerAwaitingWelcome
//!        │   sas()  ═══ both show the same six digits; the user compares ═══  sas()
//!        ▼
//!   confirm (master password typed again)
//!        │                 ─────── Welcome ───────▶ on_welcome ─▶ JoinedAccount
//! ```
//!
//! # The messages
//!
//! - **Offer** (the QR code): `sanctum://pair?d=<base64url(JSON)>`, the JSON of a
//!   [`PairingOffer`]: the format version `v` (always `2`), the inviter's
//!   address `addr`, the fingerprint of its device keys `inviter_fp`, a random
//!   16-byte one-time `token`, the `account_id`, and `expires_ms`
//!   ([`OFFER_TTL_MS`] after the offer was made). The QR code travels from one
//!   screen to one camera: it is the only thing in the whole exchange that does
//!   not go over the (untrusted) network, and it carries the token, so whoever
//!   can read it can pair a device until it expires or is used.
//! - **[`JoinRequest`]**: the joiner's public keys and a name for the device, and
//!   `mac = HMAC-SHA-256(token, "sanctum/v2/pair/join" || joiner_public)`, which
//!   proves that the sender has seen the QR code.
//! - **[`PairingChallenge`]**: the inviter's public keys, and the
//!   [`HybridCiphertext`] of a key exchange with the joiner (X25519 and
//!   ML-KEM-768, see [`hybrid_encapsulate`]).
//! - **[`Welcome`]**: the sealed content, see below.
//!
//! Every public key record is `serde_json` of a [`DevicePublic`], and
//! "`offer`" in the formulas is `serde_json` of a [`PairingOffer`] (compact, the
//! fields in declaration order, binary fields as URL-safe base64 without
//! padding). Concatenated JSON values cannot be confused with each other.
//!
//! # The key and the SAS
//!
//! ```text
//! transcript = SHA-256(offer || joiner_public || inviter_public)
//! k          = hybrid_encapsulate(joiner_public, context = transcript)   (inviter)
//!            = decapsulate(ciphertext, context = transcript)             (joiner)
//! sas        = u32 big-endian of the first 4 bytes of HKDF(k, "sanctum/v2/pair/sas"),
//!              mod 1 000 000, as six digits with leading zeros
//! welcome    = seal(HKDF(k, "sanctum/v2/pair/welcome"), JSON(content), aad = transcript)
//! ```
//!
//! (HKDF is HKDF-SHA-512, as everywhere in the core.) The key `k` depends on
//! both public keys and on the offer, so the two sides only get the same one if
//! they saw the same keys and the same offer.
//!
//! # What authenticates whom
//!
//! - **The inviter authenticates the joiner by the token**, in the MAC. Nobody
//!   who has not seen the QR code can make a request that is accepted (the token
//!   has 128 bits). The MAC is constant-time compared.
//! - **The joiner authenticates the inviter by the fingerprint in the QR code**:
//!   the challenge must carry the key record that hashes to `inviter_fp`
//!   (constant-time comparison), so a server that answers in the inviter's place
//!   cannot present keys of its own.
//! - **The SAS authenticates the key exchange.** The inviter's key record is
//!   public, so anybody on the network can send the joiner a challenge that
//!   carries it and a key exchange *they* made: the joiner would derive a key the
//!   impostor knows. The impostor cannot also make the inviter derive that key:
//!   the two screens then show different codes (and the Welcome the inviter
//!   seals does not open). That is why the user must compare the two codes and
//!   confirm on the inviter only when they are equal; **nothing in this module
//!   can replace that comparison.** A guess at the code succeeds with a chance of
//!   one in a million, once per offer.
//! - The joiner's **name** is shown to the user, but the MAC does not cover it:
//!   somebody on the network who changes it in transit changes what the user
//!   sees, not who is paired. Compare it on the two screens as well.
//!
//! # One offer, one try
//!
//! Every step takes `self` and gives the next state, so an offer, a join and a
//! confirmation can each be used **once**: a second [`InviterState::on_join`] on
//! the same offer does not compile.
//!
//! ```compile_fail,E0382
//! use sanctum_core::identity::DeviceIdentity;
//! use sanctum_core::pairing::{create_offer, JoinRequest};
//! use uuid::Uuid;
//!
//! fn two_requests_one_offer(first: &JoinRequest, second: &JoinRequest) {
//!     let inviter = DeviceIdentity::generate();
//!     let (_offer, state) = create_offer(&inviter, "192.168.1.20:7443", Uuid::nil(), 0);
//!     let _ = state.on_join(first, 1);
//!     let _ = state.on_join(second, 2); // error[E0382]: use of moved value: `state`
//! }
//! ```
//!
//! A request that fails (wrong MAC, expired, malformed) uses the offer up as
//! well: whoever knows the address gets one try per offer, and a try without the
//! token cannot succeed. The cost is that anyone who can reach the inviter can
//! make the inviter show a new QR code; the application should treat a failed
//! `on_join` as "start again with a new offer".
//!
//! # Expiry
//!
//! An offer is valid until `expires_ms`, **included**; the clock is the caller's
//! (`now_ms`, like every function of the core). It is checked by [`join`], by
//! [`InviterState::on_join`] and by [`InviterAwaitingConfirm::confirm`]
//! (a user who takes more than five minutes to compare six digits starts again),
//! with [`CoreError::PairingExpired`]. The inviter uses the expiry it set itself,
//! not the one the joiner read.
//!
//! # The Welcome
//!
//! Its plaintext is the JSON object
//!
//! ```text
//! { "bundle":      AccountBundle,
//!   "account_key": base64url(32 bytes),
//!   "list_id":     base64url(16 bytes),
//!   "pinned_root": DevicePublic,
//!   "device_ops":  [SignedDeviceOp, …] }
//! ```
//!
//! `pinned_root` and `list_id` are what [`DeviceList::from_ops`] needs with the
//! operations (see [`DeviceList::pinned_root`]), and they reach the joiner only
//! here, inside the authenticated message: a device never takes the root of
//! its device list from the relay. The operations are the **whole** list of the
//! inviter, **including the `Add` of the joiner**, which
//! [`confirm`](InviterAwaitingConfirm::confirm) signs with the device-list root
//! (derived from the master password, [`devlist_root`]) and inserts in the
//! inviter's list: the inviter shares the new operation with the other devices as
//! it does any other.
//!
//! The joiner ([`JoinerAwaitingWelcome::on_welcome`]) rebuilds the list with
//! [`DeviceList::from_ops`], and accepts the Welcome only if that list
//! authorizes **its own** device id and the bundle belongs to the account of the
//! offer ([`CoreError::PairingMismatch`] otherwise).
//!
//! The plaintext and the account key are wiped from memory as soon as they are
//! not needed.
//!
//! # No panics, no clock, no network
//!
//! Nothing here panics on external input, reads a clock or opens a connection:
//! `addr` is only carried, the times are passed in, and the messages are values
//! for the caller to send. (The only randomness is the token of the offer and
//! what the key exchange draws.)
//!
//! [`devlist_root`]: crate::account::devlist_root

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hmac::{Hmac, KeyInit as _, Mac as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::account::{AccountBundle, UnlockedAccount};
use crate::aead::{open, seal};
use crate::devices::{DeviceList, SignedDeviceOp, MAX_NAME_CHARS};
use crate::identity::{hybrid_encapsulate, DeviceIdentity, DevicePublic, HybridCiphertext};
use crate::kdf::hkdf32;
use crate::sync::hlc::HlcClock;
use crate::{CoreError, SecretKey32};

/// How long an offer stays valid: five minutes, in milliseconds.
pub const OFFER_TTL_MS: u64 = 300_000;

/// The only offer format version this code reads and writes.
const OFFER_VERSION: u8 = 2;
/// What every pairing URI starts with.
const URI_PREFIX: &str = "sanctum://pair?d=";
/// The longest URI [`parse_offer`] looks at, in bytes. (A QR code of version 40 holds less.)
const MAX_URI_LEN: usize = 4096;
/// Prefix of the MAC input of a [`JoinRequest`].
const JOIN_MAC_LABEL: &[u8] = b"sanctum/v2/pair/join";
/// HKDF `info` deriving the SAS from the session key.
const SAS_INFO: &[u8] = b"sanctum/v2/pair/sas";
/// HKDF `info` deriving the key of the Welcome from the session key.
const WELCOME_INFO: &[u8] = b"sanctum/v2/pair/welcome";

// ---------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------

/// What the QR code of an inviter says (see the module documentation).
///
/// In JSON, `inviter_fp` and `token` are URL-safe base64 without padding and
/// `account_id` is the hyphenated UUID string. The `token` is a secret for the
/// time the offer lives: do not log it.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct PairingOffer {
    /// Format version; always `2`.
    pub v: u8,
    /// Where the inviter can be reached (carried, never interpreted here).
    pub addr: String,
    /// The fingerprint of the inviter's device keys
    /// ([`DevicePublic::fingerprint`]).
    #[serde(with = "crate::encoding::base64_array")]
    pub inviter_fp: [u8; 32],
    /// The one-time secret that proves that a request comes from somebody who
    /// has seen the QR code.
    #[serde(with = "crate::encoding::base64_array")]
    pub token: [u8; 16],
    /// The account the joiner is invited to.
    pub account_id: Uuid,
    /// The last millisecond at which the offer is valid.
    pub expires_ms: u64,
}

impl PairingOffer {
    /// The text of the QR code: `sanctum://pair?d=<base64url(JSON)>`.
    pub fn to_uri(&self) -> String {
        format!(
            "{URI_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(canonical_json(self))
        )
    }
}

/// Reads the text of a QR code.
///
/// # Errors
///
/// [`CoreError::Malformed`] for anything that is not a version 2 offer: more
/// than 4096 bytes, another scheme or path (the text must start with exactly
/// `sanctum://pair?d=`, and nothing may follow the payload), a payload that is
/// not URL-safe base64 without padding, JSON that is not a [`PairingOffer`], or
/// a version other than `2`. Whatever the text, this never panics.
pub fn parse_offer(uri: &str) -> Result<PairingOffer, CoreError> {
    if uri.len() > MAX_URI_LEN {
        return Err(malformed("pairing link is too long"));
    }
    let payload = uri
        .strip_prefix(URI_PREFIX)
        .ok_or_else(|| malformed("not a sanctum pairing link"))?;
    let json = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| malformed("pairing link is not valid base64url"))?;
    let offer: PairingOffer = serde_json::from_slice(&json)
        .map_err(|_| malformed("pairing link does not hold a pairing offer"))?;
    if offer.v != OFFER_VERSION {
        return Err(malformed("unsupported pairing offer version"));
    }
    Ok(offer)
}

/// The joiner's first message.
///
/// In JSON, `mac` is URL-safe base64 without padding.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct JoinRequest {
    /// The joiner's public keys.
    pub joiner: DevicePublic,
    /// A name for the device, at most [`MAX_NAME_CHARS`] characters.
    pub joiner_name: String,
    /// `HMAC-SHA-256(token, "sanctum/v2/pair/join" || joiner_public)`.
    #[serde(with = "crate::encoding::base64_array")]
    pub mac: [u8; 32],
}

/// The inviter's answer to a [`JoinRequest`].
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct PairingChallenge {
    /// The inviter's public keys: the joiner checks them against the
    /// fingerprint of the offer.
    pub inviter: DevicePublic,
    /// The key exchange with the joiner.
    pub ct: HybridCiphertext,
}

/// The sealed account data, sent once the inviter has confirmed (see the
/// module documentation).
///
/// In JSON, `sealed` is URL-safe base64 without padding.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct Welcome {
    /// An [`aead`](crate::aead) envelope of the content, bound to the session
    /// transcript.
    #[serde(with = "crate::encoding::base64_bytes")]
    pub sealed: Vec<u8>,
}

/// What a joiner gets from a [`Welcome`]: everything it needs to unlock the
/// account (with the master password), and to check the device list.
///
/// The account key is wiped when this is dropped.
#[derive(Debug)]
pub struct JoinedAccount {
    /// The account bundle (no secret in it).
    pub bundle: AccountBundle,
    /// The key of the vault: what the account's master password unwraps from
    /// the bundle. Keep it as the device keeps any other secret.
    pub account_key: SecretKey32,
    /// The identity of the device list (see [`DeviceList::list_id`]).
    pub list_id: [u8; 16],
    /// The root that the device list starts from, delivered inside the
    /// authenticated Welcome (see [`DeviceList::pinned_root`]).
    pub devlist_root: DevicePublic,
    /// The operations of the device list, the joiner's own `Add` included, as
    /// [`DeviceList::from_ops`] kept them.
    pub device_ops: Vec<SignedDeviceOp>,
}

// ---------------------------------------------------------------------------
// Inviter
// ---------------------------------------------------------------------------

/// An offer that waits for a join request.
#[derive(Debug)]
pub struct InviterState {
    offer: PairingOffer,
    inviter: DevicePublic,
}

/// Makes an offer for the account `account_id`, from the device `id`, valid for
/// [`OFFER_TTL_MS`] from `now_ms`.
///
/// Returns the offer (to show as a QR code, see [`PairingOffer::to_uri`]) and
/// the state that receives the join request.
///
/// # Panics
///
/// Panics if the OS random number generator is unavailable.
pub fn create_offer(
    id: &DeviceIdentity,
    addr: &str,
    account_id: Uuid,
    now_ms: u64,
) -> (PairingOffer, InviterState) {
    let inviter = id.public();
    let mut token = [0u8; 16];
    getrandom::fill(&mut token).expect("OS random number generator unavailable");
    let offer = PairingOffer {
        v: OFFER_VERSION,
        addr: addr.to_owned(),
        inviter_fp: inviter.fingerprint(),
        token,
        account_id,
        expires_ms: now_ms.saturating_add(OFFER_TTL_MS),
    };
    (offer.clone(), InviterState { offer, inviter })
}

impl InviterState {
    /// Receives the join request: checks it, makes the key exchange with the
    /// joiner, and returns the challenge to send back and the state that waits
    /// for the user's confirmation.
    ///
    /// Consumes the state, whether it succeeds or not (see the module
    /// documentation).
    ///
    /// # Errors
    ///
    /// - [`CoreError::PairingExpired`] if `now_ms` is after the expiry of the
    ///   offer.
    /// - [`CoreError::Malformed`] if the name is longer than [`MAX_NAME_CHARS`]
    ///   characters, or the joiner's key record is invalid
    ///   ([`DevicePublic::validate`], and a small-order X25519 key).
    /// - [`CoreError::PairingMismatch`] if the MAC is not the one of this
    ///   offer's token for that joiner.
    ///
    /// # Panics
    ///
    /// Panics if the OS random number generator is unavailable.
    pub fn on_join(
        self,
        req: &JoinRequest,
        now_ms: u64,
    ) -> Result<(PairingChallenge, InviterAwaitingConfirm), CoreError> {
        let InviterState { offer, inviter } = self;
        check_not_expired(&offer, now_ms)?;
        check_name(&req.joiner_name)?;
        req.joiner.validate()?;
        if !equal(&join_mac(&offer.token, &req.joiner), &req.mac) {
            return Err(CoreError::PairingMismatch);
        }

        let transcript = transcript(&offer, &req.joiner, &inviter);
        let (ct, k) = hybrid_encapsulate(&req.joiner, &transcript)?;
        let Session { welcome_key, sas } = Session::derive(&k);
        Ok((
            PairingChallenge { inviter, ct },
            InviterAwaitingConfirm {
                account_id: offer.account_id,
                expires_ms: offer.expires_ms,
                joiner: req.joiner.clone(),
                joiner_name: req.joiner_name.clone(),
                welcome_key,
                sas,
                transcript,
            },
        ))
    }
}

/// A key exchange is done; the user compares the codes of the two screens.
#[derive(Debug)]
pub struct InviterAwaitingConfirm {
    account_id: Uuid,
    expires_ms: u64,
    joiner: DevicePublic,
    joiner_name: String,
    welcome_key: SecretKey32,
    sas: String,
    transcript: [u8; 32],
}

impl InviterAwaitingConfirm {
    /// The six-digit code to show, to compare with the one the joiner shows.
    pub fn sas(&self) -> String {
        self.sas.clone()
    }

    /// Admits the joiner: the user has compared the codes and confirms.
    ///
    /// Signs the joiner's `Add` with `root` and inserts it in `devices`
    /// ([`DeviceList::add`]), under the name the joiner gave and the timestamp
    /// `clock.tick(now_ms)`, and seals the Welcome: the account key of `acc`,
    /// `bundle`, and the whole of `devices` (its [`list_id`](DeviceList::list_id),
    /// [pinned root](DeviceList::pinned_root) and [operations](DeviceList::ops)).
    ///
    /// `root` is [`devlist_root`](crate::account::devlist_root): ask the user for
    /// the master password again, derive it, call this, and drop it. The caller
    /// then shares the new operation (the last one of `devices`) with the other
    /// devices, as any other.
    ///
    /// `acc` must come from `bundle` (see [`account`](crate::account)), and
    /// `devices` is the device list of the account.
    ///
    /// Nothing is changed unless the Welcome is made, except when the joiner is
    /// revoked (see Errors); `clock` may have moved on in any case.
    ///
    /// # Errors
    ///
    /// - [`CoreError::PairingExpired`] if `now_ms` is after the expiry of the
    ///   offer.
    /// - [`CoreError::PairingMismatch`] if the account of `acc`, `bundle` or
    ///   `devices` is not the one of the offer.
    /// - [`CoreError::Unauthorized`] if `root` is not the current root of
    ///   `devices` ([`DeviceList::add`]), or the joiner is not authorized in the
    ///   list after the `Add`: its id was revoked (revocation is for good: it
    ///   needs a new identity; the `Add` stays in the list, as the list
    ///   documents, without effect).
    /// - Whatever else [`DeviceList::add`] reports (a list that is full).
    pub fn confirm(
        self,
        root: &DeviceIdentity,
        acc: &UnlockedAccount,
        bundle: &AccountBundle,
        devices: &mut DeviceList,
        clock: &mut HlcClock,
        now_ms: u64,
    ) -> Result<Welcome, CoreError> {
        if now_ms > self.expires_ms {
            return Err(CoreError::PairingExpired);
        }
        if [acc.account_id, bundle.account_id, devices.account_id()]
            .iter()
            .any(|id| *id != self.account_id)
        {
            return Err(CoreError::PairingMismatch);
        }

        devices.add(
            root,
            self.joiner.clone(),
            &self.joiner_name,
            clock.tick(now_ms),
        )?;
        if !devices.is_authorized(&self.joiner.id()) {
            return Err(CoreError::Unauthorized);
        }

        let content = wiped_json(&WelcomeOut {
            bundle,
            account_key: KeyOut(acc.account_key()),
            list_id: devices.list_id(),
            pinned_root: devices.pinned_root(),
            device_ops: devices.ops(),
        });
        Ok(Welcome {
            sealed: seal(&self.welcome_key, &content, &self.transcript),
        })
    }
}

// ---------------------------------------------------------------------------
// Joiner
// ---------------------------------------------------------------------------

/// A join request has been made; waits for the inviter's challenge.
#[derive(Debug)]
pub struct JoinerState {
    identity: DeviceIdentity,
    joiner: DevicePublic,
    offer: PairingOffer,
}

/// Joins the account of an offer from the device `id`, under the name `name`.
///
/// Returns the request to send to the inviter (at the address of the offer) and
/// the state that receives its challenge.
///
/// # Errors
///
/// - [`CoreError::Malformed`] if the offer's version is not `2`, or `name` is
///   longer than [`MAX_NAME_CHARS`] characters.
/// - [`CoreError::PairingExpired`] if `now_ms` is after the expiry of the offer.
pub fn join(
    id: &DeviceIdentity,
    name: &str,
    offer: &PairingOffer,
    now_ms: u64,
) -> Result<(JoinRequest, JoinerState), CoreError> {
    if offer.v != OFFER_VERSION {
        return Err(malformed("unsupported pairing offer version"));
    }
    check_not_expired(offer, now_ms)?;
    check_name(name)?;

    let joiner = id.public();
    let request = JoinRequest {
        mac: join_mac(&offer.token, &joiner),
        joiner: joiner.clone(),
        joiner_name: name.to_owned(),
    };
    let state = JoinerState {
        // The identity is borrowed; the state keeps a copy of its seed (wiped when dropped).
        identity: DeviceIdentity::from_seed(id.seed()),
        joiner,
        offer: offer.clone(),
    };
    Ok((request, state))
}

impl JoinerState {
    /// Receives the inviter's challenge: checks that it comes from the device of
    /// the QR code, and derives the session key.
    ///
    /// # Errors
    ///
    /// - [`CoreError::Malformed`] if the inviter's key record is invalid
    ///   ([`DevicePublic::validate`]) or the key exchange cannot be read.
    /// - [`CoreError::PairingMismatch`] if the inviter's keys are not the ones
    ///   whose fingerprint is in the offer.
    pub fn on_challenge(self, ch: &PairingChallenge) -> Result<JoinerAwaitingWelcome, CoreError> {
        ch.inviter.validate()?;
        if !equal(&ch.inviter.fingerprint(), &self.offer.inviter_fp) {
            return Err(CoreError::PairingMismatch);
        }

        let transcript = transcript(&self.offer, &self.joiner, &ch.inviter);
        let k = self.identity.decapsulate(&ch.ct, &transcript)?;
        let Session { welcome_key, sas } = Session::derive(&k);
        Ok(JoinerAwaitingWelcome {
            account_id: self.offer.account_id,
            joiner: self.joiner,
            welcome_key,
            sas,
            transcript,
        })
    }
}

/// The key exchange is done; the user compares the codes of the two screens,
/// and the inviter confirms.
#[derive(Debug)]
pub struct JoinerAwaitingWelcome {
    account_id: Uuid,
    joiner: DevicePublic,
    welcome_key: SecretKey32,
    sas: String,
    transcript: [u8; 32],
}

impl JoinerAwaitingWelcome {
    /// The six-digit code to show, to compare with the one the inviter shows.
    pub fn sas(&self) -> String {
        self.sas.clone()
    }

    /// Opens the Welcome and rebuilds the device list.
    ///
    /// # Errors
    ///
    /// - [`CoreError::Decrypt`] if the Welcome does not open: it was not made
    ///   with this session's key (the SAS of the two sides did not match), or
    ///   was altered.
    /// - [`CoreError::Malformed`] if it opens but does not hold what the module
    ///   documentation says.
    /// - [`CoreError::PairingMismatch`] if the account of the bundle is not the
    ///   one of the offer, or the device list it holds (rebuilt with
    ///   [`DeviceList::from_ops`] from its pinned root) does not authorize this
    ///   device.
    pub fn on_welcome(self, w: &Welcome) -> Result<JoinedAccount, CoreError> {
        let content = open(&self.welcome_key, &w.sealed, &self.transcript)?;
        let WelcomeIn {
            bundle,
            account_key,
            list_id,
            pinned_root,
            device_ops,
        } = serde_json::from_slice(&content)
            .map_err(|_| malformed("welcome does not hold an account"))?;
        // Done with the plaintext (it holds the account key's base64): wipe it now.
        drop(content);

        if bundle.account_id != self.account_id {
            return Err(CoreError::PairingMismatch);
        }
        let list =
            DeviceList::from_ops(bundle.account_id, list_id, pinned_root.clone(), device_ops);
        if !list.is_authorized(&self.joiner.id()) {
            return Err(CoreError::PairingMismatch);
        }
        Ok(JoinedAccount {
            bundle,
            account_key: account_key.0,
            list_id,
            devlist_root: pinned_root,
            device_ops: list.ops().to_vec(),
        })
    }
}

// ---------------------------------------------------------------------------
// Content of the Welcome
// ---------------------------------------------------------------------------

/// The Welcome as the inviter writes it: everything by reference, so that no
/// copy of the account key is made on the way.
#[derive(Serialize)]
struct WelcomeOut<'a> {
    bundle: &'a AccountBundle,
    account_key: KeyOut<'a>,
    #[serde(with = "crate::encoding::base64_array")]
    list_id: [u8; 16],
    pinned_root: &'a DevicePublic,
    device_ops: &'a [SignedDeviceOp],
}

/// The Welcome as the joiner reads it.
#[derive(Deserialize)]
struct WelcomeIn {
    bundle: AccountBundle,
    account_key: KeyIn,
    #[serde(with = "crate::encoding::base64_array")]
    list_id: [u8; 16],
    pinned_root: DevicePublic,
    device_ops: Vec<SignedDeviceOp>,
}

/// A secret key as base64url text, written straight from the key.
struct KeyOut<'a>(&'a SecretKey32);

impl Serialize for KeyOut<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        crate::encoding::base64_array::serialize(self.0.expose(), serializer)
    }
}

/// A secret key read from base64url text, into a type that wipes itself.
struct KeyIn(SecretKey32);

impl<'de> Deserialize<'de> for KeyIn {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // The array itself is a by-value return: wiped here as far as it can be.
        let mut bytes: [u8; 32] = crate::encoding::base64_array::deserialize(deserializer)?;
        let key = SecretKey32::from_bytes(bytes);
        bytes.zeroize();
        Ok(KeyIn(key))
    }
}

/// `value` as compact JSON in a buffer that is wiped when dropped.
///
/// The buffer is allocated at its final size (found by serializing once into a
/// counter), so that it never grows: growing a `Vec` frees the old buffer
/// without wiping it, and this one holds the account key.
fn wiped_json<T: Serialize>(value: &T) -> Zeroizing<Vec<u8>> {
    let mut counter = ByteCounter(0);
    serde_json::to_writer(&mut counter, value).expect("serializing a welcome cannot fail");
    let mut buffer = Zeroizing::new(Vec::with_capacity(counter.0));
    serde_json::to_writer(&mut *buffer, value).expect("serializing a welcome cannot fail");
    buffer
}

/// An [`std::io::Write`] that only counts.
struct ByteCounter(usize);

impl std::io::Write for ByteCounter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 += bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// What both sides derive from the session key `k`, which is then dropped (and
/// wiped).
struct Session {
    welcome_key: SecretKey32,
    sas: String,
}

impl Session {
    fn derive(k: &SecretKey32) -> Session {
        Session {
            welcome_key: hkdf32(k.expose(), WELCOME_INFO),
            sas: sas_code(k),
        }
    }
}

/// The six-digit code of a session key: the first 4 bytes of
/// `HKDF(k, "sanctum/v2/pair/sas")` as a big-endian `u32`, mod 1 000 000, with
/// leading zeros.
fn sas_code(k: &SecretKey32) -> String {
    let digest = hkdf32(k.expose(), SAS_INFO);
    let [a, b, c, d, ..] = *digest.expose();
    let number = u32::from_be_bytes([a, b, c, d]) % 1_000_000;
    format!("{number:06}")
}

/// `SHA-256(offer || joiner_public || inviter_public)`, each as compact JSON.
///
/// The records must have passed [`DevicePublic::validate`] (their lengths are
/// then fixed); the three JSON values are self-delimiting in any case.
fn transcript(offer: &PairingOffer, joiner: &DevicePublic, inviter: &DevicePublic) -> [u8; 32] {
    Sha256::new()
        .chain_update(canonical_json(offer))
        .chain_update(canonical_json(joiner))
        .chain_update(canonical_json(inviter))
        .finalize()
        .into()
}

/// `HMAC-SHA-256(token, "sanctum/v2/pair/join" || joiner_public)`.
fn join_mac(token: &[u8; 16], joiner: &DevicePublic) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(token).expect("HMAC takes a key of any length");
    mac.update(JOIN_MAC_LABEL);
    mac.update(&canonical_json(joiner));
    mac.finalize().into_bytes().into()
}

/// Constant-time equality of two 32-byte values.
fn equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.ct_eq(b).into()
}

/// The compact JSON of a message: what the formulas of the module
/// documentation hash and authenticate.
fn canonical_json<T: Serialize>(value: &T) -> Vec<u8> {
    // Cannot fail: no maps with non-string keys, no floats, and every `Serialize`
    // impl involved is infallible.
    serde_json::to_vec(value).expect("serializing a pairing message cannot fail")
}

fn check_not_expired(offer: &PairingOffer, now_ms: u64) -> Result<(), CoreError> {
    if now_ms > offer.expires_ms {
        Err(CoreError::PairingExpired)
    } else {
        Ok(())
    }
}

fn check_name(name: &str) -> Result<(), CoreError> {
    if name.chars().count() > MAX_NAME_CHARS {
        Err(malformed("device name is too long"))
    } else {
        Ok(())
    }
}

fn malformed(what: &str) -> CoreError {
    CoreError::Malformed(what.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sas_is_six_digits_with_leading_zeros() {
        // The first keys whose code starts with 0: the code is still six characters long.
        let keys = (0u8..=255).map(|byte| SecretKey32::from_bytes([byte; 32]));
        let mut zeros = 0;
        for key in keys {
            let sas = sas_code(&key);
            assert_eq!(sas.len(), 6, "{sas}");
            assert!(sas.bytes().all(|b| b.is_ascii_digit()), "{sas}");
            zeros += usize::from(sas.starts_with('0'));
        }
        assert!(
            zeros > 0,
            "no code with a leading zero among 256 (p < 1e-11)"
        );
    }

    #[test]
    fn sas_is_the_documented_function_of_the_key() {
        let key = SecretKey32::from_bytes([7; 32]);
        let digest = hkdf32(key.expose(), b"sanctum/v2/pair/sas");
        let number = u32::from_be_bytes(digest.expose()[..4].try_into().unwrap());
        assert_eq!(sas_code(&key), format!("{:06}", number % 1_000_000));
    }

    #[test]
    fn welcome_json_is_one_buffer_of_the_exact_size() {
        let value = ["a", "bc", "def"];
        let buffer = wiped_json(&value);
        assert_eq!(&buffer[..], br#"["a","bc","def"]"#);
        assert_eq!(buffer.capacity(), buffer.len());
    }
}
