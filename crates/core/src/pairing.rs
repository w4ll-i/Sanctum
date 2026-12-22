//! Pairing a new device by QR code.
//!
//! A device that already belongs to the account (the **inviter**) shows a QR
//! code; the new device (the **joiner**) scans it. Out of that come a shared
//! secret that nobody else can compute, a six-digit code (the **SAS**) that both
//! screens show and the user compares, and, once the inviter's user has
//! confirmed *and typed the master password again*, a **Welcome**: the account
//! key, the account bundle, the signed device list and a signature of the
//! device-list root over this very session, sealed for the joiner.
//! The joiner then asks its own user for the master password, and only accepts
//! the Welcome if that password opens what the Welcome holds.
//!
//! ```text
//!   inviter                                          joiner
//!   create_offer ──── QR code (PairingOffer) ─────▶  parse_offer
//!                                                    join
//!   InviterState::on_join  ◀── JoinRequest ────────  (joiner keys, name, MAC)
//!        │                 ─── PairingChallenge ───▶ JoinerState::on_challenge
//!        ▼                     (inviter keys, KEM ciphertext, SIGNATURE)
//!   InviterAwaitingConfirm                           JoinerAwaitingConfirm
//!        │   sas()  ══ both show the same six digits; the user compares ══  sas()
//!        ▼                                           │ confirm_sas
//!   confirm (master password typed again)            ▼
//!        │                 ─────── Welcome ───────▶ JoinerAwaitingWelcome
//!                                                    on_welcome (master password typed)
//!                                                    ─▶ JoinedAccount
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
//!   can read it can send a join request until it expires or is used.
//! - **[`JoinRequest`]**: the joiner's public keys, a name for the device, and
//!   `mac = HMAC-SHA-256(token, "sanctum/v2/pair/join" || joiner_public ||
//!   name_len || name)`, which proves that the sender has seen the QR code and
//!   that nobody changed the name on the way.
//! - **[`PairingChallenge`]**: the inviter's public keys, the
//!   [`HybridCiphertext`] of a key exchange with the joiner (X25519 and
//!   ML-KEM-768, see [`hybrid_encapsulate`]), and the inviter's **signature**
//!   over the transcript and that ciphertext.
//! - **[`Welcome`]**: the sealed content, see below.
//!
//! Every public key record is `serde_json` of a [`DevicePublic`], "`offer`" in
//! the formulas is `serde_json` of a [`PairingOffer`] (compact, the fields in
//! declaration order, binary fields as URL-safe base64 without padding), and
//! `name_len || name` is the device name in UTF-8 behind its length in bytes as
//! four big-endian bytes. Concatenated JSON values cannot be confused with each
//! other, and the name is length-prefixed.
//!
//! # The key, the signature and the SAS
//!
//! ```text
//! transcript = SHA-256(offer || joiner_public || name_len || name || inviter_public)
//! k          = hybrid_encapsulate(joiner_public, context = transcript)   (inviter)
//!            = decapsulate(ciphertext, context = transcript)             (joiner)
//! signature  = inviter.sign("sanctum/v2/pair/challenge" || transcript
//!                           || ct.x25519_eph || ct.mlkem768_ct)
//! root_sig   = root.sign("sanctum/v2/pair/root" || transcript || list_id
//!                        || fingerprint(pinned_root))
//! sas        = u32 big-endian of the first 4 bytes of HKDF(k, "sanctum/v2/pair/sas"),
//!              mod 1 000 000, as six digits with leading zeros
//! welcome    = seal(HKDF(k, "sanctum/v2/pair/welcome"), JSON(content), aad = transcript)
//! ```
//!
//! (HKDF is HKDF-SHA-512, as everywhere in the core; `sign` is the hybrid
//! Ed25519 + ML-DSA-65 signature of [`DeviceIdentity::sign`], both halves
//! required.) The key `k` depends on both public keys, the name and the offer,
//! so the two sides only get the same one if they saw the same of each.
//!
//! # Who relies on what
//!
//! - **The inviter trusts the joiner's request because of the token**, in the
//!   MAC (constant-time compared; the token has 128 bits). That only proves that
//!   the sender has seen the QR code, which more than one party may have: see
//!   *The SAS* below.
//! - **The joiner trusts the inviter because of the signature.** The QR code
//!   pins the fingerprint of the inviter's device keys, so the challenge must
//!   carry the key record that hashes to `inviter_fp` (constant-time
//!   comparison), and its signature must verify under that record. The signed
//!   message contains the transcript, which contains the joiner's own key and
//!   name, and the key exchange itself. So a challenge is good for **one**
//!   joiner and one key exchange: nobody who merely holds the QR code or listens
//!   to the network can make the joiner accept a key exchange of their own, and
//!   a genuine challenge made for another joiner (an attacker who sent the
//!   inviter their own request) does not verify for this one. This is checked
//!   before the joiner derives anything or shows any code ([`CoreError::PairingMismatch`]
//!   otherwise). The inviter's public record is public and is not what
//!   authenticates it: only the signature is.
//! - **The joiner trusts the account because of the master password.** The QR
//!   code pins a *device*, not an account: whoever shows a QR code from a device
//!   of their own, with an account of their own, passes the checks above. So
//!   [`JoinerAwaitingWelcome::on_welcome`] takes the master password the user
//!   types **on the new device** at this step (they have to type it there anyway,
//!   to use the vault) and accepts the Welcome only if, with the bundle it holds,
//!   that password unlocks the account **to the very account key it delivers**,
//!   derives the **current** root of the device list, and that root has signed
//!   this session (next point). A phishing offer, or an inviter that sends a
//!   vault of its own, does not know the user's password and cannot satisfy this
//!   ([`CoreError::WrongPassword`] or [`CoreError::PairingMismatch`]). The bundle's KDF parameters are checked
//!   against the security floor and ceiling first, so a Welcome cannot make the
//!   joiner run a cheap derivation, or an enormous one.
//! - **The joiner trusts the pinned root because the current root signed it.**
//!   The list may start from an older root than the one the password derives now
//!   (every password change rotates the root), and that older root cannot be
//!   derived any more. Comparing the password's root with the list's *current*
//!   root is not enough: a stolen device that is still trusted has the account
//!   key and the bundle, and could pin a root M of its own and sign a
//!   `RotateRoot` from M to the user's root, whose public key is no secret, with
//!   a device of the thief in the snapshot. So the inviter's
//!   [`confirm`](InviterAwaitingConfirm::confirm), which holds the root because
//!   the user has just typed the password, signs the `list_id` and the
//!   fingerprint of the pinned root together with the transcript (`root_sig`).
//!   Without the password nobody makes that signature, and one from another
//!   pairing is for another transcript.
//! - **The SAS protects the inviter against somebody who holds the QR code and
//!   races the real joiner.** The token is in the QR code, so anyone who saw it
//!   (a camera, a shoulder) can send a join request before the real joiner does;
//!   the inviter would answer them, show a code, and be waiting for a
//!   confirmation. What that party cannot do is make the *real* joiner show the
//!   same code: the real joiner only shows a code for a challenge signed for its
//!   own request, and it shows none (or the code of its own session) otherwise.
//!   **The user must confirm on the inviter only when the new device in their
//!   hands shows the same six digits**, and compare the device name as well; if
//!   it shows nothing, or something else, they do not confirm. Nothing in this
//!   module can replace that comparison. (The SAS is six digits long on purpose:
//!   it is not a secret and not an authenticator that can be attacked offline,
//!   because the key exchange it is derived from is signed; it only tells two
//!   sessions apart.)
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
//! (On stable Rust, rustdoc only checks that this example **fails to compile**;
//! it does not check the error code written after `compile_fail`. The code
//! documents what the compiler says, and was checked by hand.)
//!
//! A request that fails (wrong MAC, expired, malformed) uses the offer up as
//! well: whoever knows the address gets one try per offer, and a try without the
//! token cannot succeed. The cost is that anyone who can reach the inviter can
//! make the inviter show a new QR code; the application should treat a failed
//! `on_join` as "start again with a new offer". The same goes for the joiner:
//! [`JoinerAwaitingWelcome::on_welcome`] takes the Welcome and the password for
//! good, so ask for the password **before** calling it; a typing mistake costs a
//! new pairing.
//!
//! # Expiry
//!
//! An offer is valid until `expires_ms`, **included**; the clock is the caller's
//! (`now_ms`, like every function of the core). It is checked at every step that
//! takes the time: [`join`], [`InviterState::on_join`],
//! [`InviterAwaitingConfirm::confirm`] (a user who takes more than five minutes
//! to compare six digits starts again), [`JoinerState::on_challenge`] and
//! [`JoinerAwaitingWelcome::on_welcome`], with [`CoreError::PairingExpired`]. The
//! inviter uses the expiry it set itself, not the one the joiner read.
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
//!   "device_ops":  [SignedDeviceOp, …],
//!   "root_sig":    HybridSignature }
//! ```
//!
//! `pinned_root` and `list_id` are what [`DeviceList::from_ops`] needs with the
//! operations (see [`DeviceList::pinned_root`]), and they reach the joiner only
//! here, inside the authenticated message, **and are vouched for by the root that
//! the master password derives** (`root_sig`, see above): a device never takes the root of its device list from
//! the relay or from the inviter alone. The operations are the **whole** list of
//! the inviter, **including the `Add` of the joiner**, which
//! [`confirm`](InviterAwaitingConfirm::confirm) signs with the device-list root
//! (derived from the master password, [`devlist_root`]) and inserts in the
//! inviter's list: the inviter shares the new operation with the other devices as
//! it does any other.
//!
//! The joiner ([`JoinerAwaitingWelcome::on_welcome`]) rebuilds the list with
//! [`DeviceList::from_ops`], and accepts the Welcome only if that list
//! authorizes **its own** device, with the very keys it sent, **and the
//! inviter's**, the bundle belongs to the account of the offer, and the master
//! password agrees with it (see above).
//!
//! The plaintext and the account key are wiped from memory as soon as they are
//! not needed. Deriving the master key takes a while (Argon2id, twice in
//! `on_welcome`: once to unlock the account, once for the root).
//!
//! # Device names
//!
//! The name the joiner gives is at most [`MAX_NAME_CHARS`] characters, not empty,
//! and has none of the characters that make a name look like something else
//! than it is (the user compares it on two screens, and it ends up in the device
//! list): otherwise [`CoreError::Malformed`], on both sides. Refused:
//!
//! - the control characters (`char::is_control`: U+0000 to U+001F, U+007F to
//!   U+009F);
//! - the bidirectional-text controls: U+061C, U+200E, U+200F, U+202A to U+202E
//!   and U+2066 to U+2069;
//! - the invisible and zero-width characters: U+00AD (soft hyphen), U+180E,
//!   U+200B (zero-width space), U+2060 to U+2064 (word joiner and the invisible
//!   operators), U+FEFF and U+FFF9 to U+FFFB (interlinear annotation);
//! - the line and paragraph separators U+2028 and U+2029.
//!
//! The zero-width joiner and non-joiner (U+200C, U+200D), and the tag
//! characters (U+E0020 to U+E007F), are accepted: emoji sequences (families,
//! flags) and Persian, Indic and other scripts cannot be written without them.
//! The name is covered by the MAC and the transcript, so it cannot be changed on
//! the way.
//!
//! # No panics, no clock, no network
//!
//! Nothing here panics on external input, reads a clock or opens a connection:
//! `addr` is only carried, the times are passed in, and the messages are values
//! for the caller to send. (The only randomness is the token of the offer and
//! what the key exchange draws.) `Debug` never prints the token of an offer, in
//! the offer itself or in any state.
//!
//! [`devlist_root`]: crate::account::devlist_root

use std::fmt;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hmac::{Hmac, KeyInit as _, Mac as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::account::{check_same_account, devlist_root, unlock, AccountBundle, UnlockedAccount};
use crate::aead::{open, seal};
use crate::devices::{DeviceList, SignedDeviceOp, MAX_NAME_CHARS};
use crate::identity::{
    hybrid_encapsulate, DeviceId, DeviceIdentity, DevicePublic, HybridCiphertext, HybridSignature,
};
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
/// Prefix of the message the inviter signs in a [`PairingChallenge`].
const CHALLENGE_LABEL: &[u8] = b"sanctum/v2/pair/challenge";
/// Prefix of the message the device-list root signs for the joiner in a [`Welcome`].
const ROOT_LABEL: &[u8] = b"sanctum/v2/pair/root";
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
/// `account_id` is the hyphenated UUID string; unknown fields are refused. The
/// `token` is a secret for the time the offer lives: it is not printed by
/// `Debug`, and should not be logged.
#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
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

impl fmt::Debug for PairingOffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingOffer")
            .field("v", &self.v)
            .field("addr", &self.addr)
            .field("inviter_fp", &self.inviter_fp)
            .field("token", &Redacted)
            .field("account_id", &self.account_id)
            .field("expires_ms", &self.expires_ms)
            .finish()
    }
}

/// Stands for a secret in a `Debug` output.
struct Redacted;

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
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
/// not URL-safe base64 without padding, JSON that is not a [`PairingOffer`]
/// (unknown fields included), or a version other than `2`. Whatever the text,
/// this never panics.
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
    /// A name for the device (see the module documentation).
    pub joiner_name: String,
    /// `HMAC-SHA-256(token, "sanctum/v2/pair/join" || joiner_public || name_len
    /// || name)`.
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
    /// The inviter's signature over the transcript and the key exchange (see the
    /// module documentation): what makes the challenge the inviter's.
    pub sig: HybridSignature,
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
    /// the bundle (checked: [`JoinerAwaitingWelcome::on_welcome`] unlocked the
    /// bundle with the user's password and got this very key). Keep it as the
    /// device keeps any other secret.
    pub account_key: SecretKey32,
    /// The identity of the device list (see [`DeviceList::list_id`]).
    pub list_id: [u8; 16],
    /// The root that the device list starts from (see
    /// [`DeviceList::pinned_root`]), signed for this pairing by the root that the
    /// master password derives. The two differ once the password has changed:
    /// what [`devlist_root`] gives is the list's *current* root.
    pub pinned_root: DevicePublic,
    /// The operations of the device list, the joiner's own `Add` included, as
    /// [`DeviceList::from_ops`] kept them.
    pub device_ops: Vec<SignedDeviceOp>,
}

// ---------------------------------------------------------------------------
// Inviter
// ---------------------------------------------------------------------------

/// An offer that waits for a join request.
///
/// Keeps a copy of the inviter's seed (to sign the challenge), wiped when the
/// state is consumed.
pub struct InviterState {
    offer: PairingOffer,
    identity: DeviceIdentity,
    inviter: DevicePublic,
}

impl fmt::Debug for InviterState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviterState")
            .field("offer", &self.offer)
            .finish_non_exhaustive()
    }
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
    let state = InviterState {
        offer: offer.clone(),
        // The identity is borrowed; the state keeps a copy of its seed (wiped when dropped).
        identity: DeviceIdentity::from_seed(id.seed()),
        inviter,
    };
    (offer, state)
}

impl InviterState {
    /// Receives the join request: checks it, makes the key exchange with the
    /// joiner, signs it, and returns the challenge to send back and the state
    /// that waits for the user's confirmation.
    ///
    /// Consumes the state, whether it succeeds or not (see the module
    /// documentation).
    ///
    /// # Errors
    ///
    /// - [`CoreError::PairingExpired`] if `now_ms` is after the expiry of the
    ///   offer.
    /// - [`CoreError::Malformed`] if the name is not acceptable (see the module
    ///   documentation), or the joiner's key record is invalid
    ///   ([`DevicePublic::validate`], and a small-order X25519 key).
    /// - [`CoreError::PairingMismatch`] if the MAC is not the one of this
    ///   offer's token for that joiner and name.
    ///
    /// # Panics
    ///
    /// Panics if the OS random number generator is unavailable.
    pub fn on_join(
        self,
        req: &JoinRequest,
        now_ms: u64,
    ) -> Result<(PairingChallenge, InviterAwaitingConfirm), CoreError> {
        let InviterState {
            offer,
            identity,
            inviter,
        } = self;
        check_not_expired(offer.expires_ms, now_ms)?;
        check_name(&req.joiner_name)?;
        req.joiner.validate()?;
        let expected = join_mac(&offer.token, &req.joiner, &req.joiner_name);
        if !equal(&expected, &req.mac) {
            return Err(CoreError::PairingMismatch);
        }

        let transcript = transcript(&offer, &req.joiner, &req.joiner_name, &inviter);
        let (ct, k) = hybrid_encapsulate(&req.joiner, &transcript)?;
        let sig = identity.sign(&challenge_message(&transcript, &ct));
        let Session { welcome_key, sas } = Session::derive(&k);
        Ok((
            PairingChallenge { inviter, ct, sig },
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
pub struct InviterAwaitingConfirm {
    account_id: Uuid,
    expires_ms: u64,
    joiner: DevicePublic,
    joiner_name: String,
    welcome_key: SecretKey32,
    sas: String,
    transcript: [u8; 32],
}

impl fmt::Debug for InviterAwaitingConfirm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviterAwaitingConfirm")
            .field("account_id", &self.account_id)
            .field("joiner_name", &self.joiner_name)
            .finish_non_exhaustive()
    }
}

impl InviterAwaitingConfirm {
    /// The six-digit code to show, to compare with the one the new device shows.
    ///
    /// The user confirms only if the device in their hands shows the same code
    /// (see the module documentation).
    pub fn sas(&self) -> String {
        self.sas.clone()
    }

    /// Admits the joiner: the user has compared the codes and confirms.
    ///
    /// Signs the joiner's `Add` with `root` and inserts it in `devices`
    /// ([`DeviceList::add`]), under the name the joiner gave and the timestamp
    /// `clock.tick(now_ms)`, and seals the Welcome: the account key of `acc`,
    /// `bundle`, and the whole of `devices` (its [`list_id`](DeviceList::list_id),
    /// [pinned root](DeviceList::pinned_root) and [operations](DeviceList::ops)),
    /// with the signature of `root` over the session, the list and its pinned
    /// root.
    ///
    /// `root` is [`devlist_root`]: ask the user for
    /// the master password again, derive it, call this, and drop it. The caller
    /// then shares the new operation (the last one of `devices`) with the other
    /// devices, as any other.
    ///
    /// `acc` must come from `bundle` (see [`account`](crate::account)), and
    /// `devices` is the device list of the account. After a password change,
    /// rotate the root of `devices` ([`DeviceList::rotate_root`]) before pairing:
    /// otherwise its current root is not the one the new password derives, and
    /// the joiner refuses the Welcome.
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
    /// - [`CoreError::Malformed`] if `acc` does not hold the account key of
    ///   `bundle` (another device has rotated it), or `bundle` is not a valid
    ///   version 2 bundle.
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
        check_not_expired(self.expires_ms, now_ms)?;
        if [acc.account_id, bundle.account_id, devices.account_id()]
            .iter()
            .any(|id| *id != self.account_id)
        {
            return Err(CoreError::PairingMismatch);
        }
        check_same_account(acc, bundle)?;

        devices.add(
            root,
            self.joiner.clone(),
            &self.joiner_name,
            clock.tick(now_ms),
        )?;
        if !devices.is_authorized(&self.joiner.id()) {
            return Err(CoreError::Unauthorized);
        }

        // `root` is the current root of `devices`: `add` accepts no other.
        let (list_id, pinned_root) = (devices.list_id(), devices.pinned_root());
        let content = wiped_json(&WelcomeOut {
            bundle,
            account_key: KeyOut(acc.account_key()),
            list_id,
            pinned_root,
            device_ops: devices.ops(),
            root_sig: root.sign(&root_message(&self.transcript, &list_id, pinned_root)),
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
pub struct JoinerState {
    identity: DeviceIdentity,
    joiner: DevicePublic,
    joiner_name: String,
    offer: PairingOffer,
}

impl fmt::Debug for JoinerState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinerState")
            .field("offer", &self.offer)
            .field("joiner_name", &self.joiner_name)
            .finish_non_exhaustive()
    }
}

/// Joins the account of an offer from the device `id`, under the name `name`.
///
/// Returns the request to send to the inviter (at the address of the offer) and
/// the state that receives its challenge.
///
/// # Errors
///
/// - [`CoreError::Malformed`] if the offer's version is not `2`, or `name` is
///   not acceptable (see the module documentation).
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
    check_not_expired(offer.expires_ms, now_ms)?;
    check_name(name)?;

    let joiner = id.public();
    let request = JoinRequest {
        mac: join_mac(&offer.token, &joiner, name),
        joiner: joiner.clone(),
        joiner_name: name.to_owned(),
    };
    let state = JoinerState {
        // The identity is borrowed; the state keeps a copy of its seed (wiped when dropped).
        identity: DeviceIdentity::from_seed(id.seed()),
        joiner,
        joiner_name: name.to_owned(),
        offer: offer.clone(),
    };
    Ok((request, state))
}

impl JoinerState {
    /// Receives the inviter's challenge: checks that it is the inviter's, made
    /// for this very request, and derives the session key.
    ///
    /// Nothing is derived, and no code can be shown, unless the inviter's keys
    /// are the ones whose fingerprint is in the offer **and** their signature
    /// over this session's transcript and key exchange verifies.
    ///
    /// # Errors
    ///
    /// - [`CoreError::PairingExpired`] if `now_ms` is after the expiry of the
    ///   offer.
    /// - [`CoreError::Malformed`] if the inviter's key record is invalid
    ///   ([`DevicePublic::validate`]) or the key exchange cannot be read.
    /// - [`CoreError::PairingMismatch`] if the inviter's keys are not the ones
    ///   whose fingerprint is in the offer, or the signature does not verify
    ///   (a forged challenge, or one made for another request).
    pub fn on_challenge(
        self,
        ch: &PairingChallenge,
        now_ms: u64,
    ) -> Result<JoinerAwaitingConfirm, CoreError> {
        check_not_expired(self.offer.expires_ms, now_ms)?;
        ch.inviter.validate()?;
        if !equal(&ch.inviter.fingerprint(), &self.offer.inviter_fp) {
            return Err(CoreError::PairingMismatch);
        }
        let transcript = transcript(&self.offer, &self.joiner, &self.joiner_name, &ch.inviter);
        ch.inviter
            .verify(&challenge_message(&transcript, &ch.ct), &ch.sig)
            .map_err(|_| CoreError::PairingMismatch)?;

        let k = self.identity.decapsulate(&ch.ct, &transcript)?;
        let Session { welcome_key, sas } = Session::derive(&k);
        Ok(JoinerAwaitingConfirm {
            expires_ms: self.offer.expires_ms,
            account_id: self.offer.account_id,
            inviter_id: ch.inviter.id(),
            joiner: self.joiner,
            welcome_key,
            sas,
            transcript,
        })
    }
}

/// The inviter's challenge is verified, and this device shows a code: the user
/// compares it with the inviter's.
pub struct JoinerAwaitingConfirm {
    expires_ms: u64,
    account_id: Uuid,
    inviter_id: DeviceId,
    joiner: DevicePublic,
    welcome_key: SecretKey32,
    sas: String,
    transcript: [u8; 32],
}

impl fmt::Debug for JoinerAwaitingConfirm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinerAwaitingConfirm")
            .field("account_id", &self.account_id)
            .finish_non_exhaustive()
    }
}

impl JoinerAwaitingConfirm {
    /// The six-digit code to show, to compare with the one the inviter shows.
    pub fn sas(&self) -> String {
        self.sas.clone()
    }

    /// The user has seen that the inviter shows the same code: wait for the
    /// Welcome.
    ///
    /// (The inviter's user is the one who confirms for the account; this step
    /// is the new device's side of the comparison, and what moves the joiner on
    /// to the Welcome.)
    pub fn confirm_sas(self) -> JoinerAwaitingWelcome {
        JoinerAwaitingWelcome {
            expires_ms: self.expires_ms,
            account_id: self.account_id,
            inviter_id: self.inviter_id,
            joiner: self.joiner,
            welcome_key: self.welcome_key,
            transcript: self.transcript,
        }
    }
}

/// The codes agree; waits for the Welcome, and for the master password.
pub struct JoinerAwaitingWelcome {
    expires_ms: u64,
    account_id: Uuid,
    inviter_id: DeviceId,
    joiner: DevicePublic,
    welcome_key: SecretKey32,
    transcript: [u8; 32],
}

impl fmt::Debug for JoinerAwaitingWelcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinerAwaitingWelcome")
            .field("account_id", &self.account_id)
            .finish_non_exhaustive()
    }
}

impl JoinerAwaitingWelcome {
    /// Opens the Welcome, checks it against the master password the user types
    /// **on this device**, and rebuilds the device list.
    ///
    /// Ask for the password before calling this (it consumes the state: a
    /// typing mistake costs a new pairing). The user has to type the master
    /// password on the new device anyway, to use the vault; here it also proves
    /// that the Welcome is *their* account's (see the module documentation).
    ///
    /// The checks, in this order, the cheap ones before the two Argon2id
    /// derivations: the offer has not expired; the Welcome opens; it holds an
    /// account of the offer; its bundle's KDF parameters are within the
    /// security floor and ceiling; the device list rebuilt from its pinned root
    /// authorizes this device, with the keys it sent, **and the inviter**;
    /// `password` unlocks the bundle to the very account key the Welcome
    /// delivers; the device-list root that `password` derives is the list's
    /// current root; and that root signed this session, the list id and the
    /// pinned root.
    ///
    /// # Errors
    ///
    /// - [`CoreError::PairingExpired`] if `now_ms` is after the expiry of the
    ///   offer.
    /// - [`CoreError::Decrypt`] if the Welcome does not open: it was not made
    ///   with this session's key (the key exchange was not the inviter's), or
    ///   was altered.
    /// - [`CoreError::Malformed`] if it opens but does not hold what the module
    ///   documentation says, or its bundle is not a valid version 2 bundle.
    /// - [`CoreError::WeakKdfParams`] if the bundle's KDF parameters are outside
    ///   the accepted range.
    /// - [`CoreError::WrongPassword`] if `password` does not unlock the bundle
    ///   (or the bundle was tampered with: the two are not told apart): the
    ///   Welcome is not the user's account.
    /// - [`CoreError::PairingMismatch`] if the account of the bundle is not the
    ///   one of the offer, the device list does not authorize this device and
    ///   the inviter, the account key that `password` unlocks is not the one the
    ///   Welcome delivers, or the root `password` derives is not the current root
    ///   of the list or has not signed what the Welcome pins for this session.
    pub fn on_welcome(
        self,
        w: &Welcome,
        password: &str,
        now_ms: u64,
    ) -> Result<JoinedAccount, CoreError> {
        check_not_expired(self.expires_ms, now_ms)?;
        let content = open(&self.welcome_key, &w.sealed, &self.transcript)?;
        let WelcomeIn {
            bundle,
            account_key,
            list_id,
            pinned_root,
            device_ops,
            root_sig,
        } = serde_json::from_slice(&content)
            .map_err(|_| malformed("welcome does not hold an account"))?;
        // Done with the plaintext (it holds the account key's base64): wipe it now.
        drop(content);

        if bundle.account_id != self.account_id {
            return Err(CoreError::PairingMismatch);
        }
        bundle.kdf.validate()?;
        let list =
            DeviceList::from_ops(bundle.account_id, list_id, pinned_root.clone(), device_ops);
        let joined = list
            .active()
            .iter()
            .any(|(device, _)| *device == self.joiner);
        if !(joined && list.is_authorized(&self.inviter_id)) {
            return Err(CoreError::PairingMismatch);
        }

        // The user's own password, against what the Welcome says (see the module documentation).
        let account = unlock(password, &bundle)?;
        if account.account_key() != &account_key.0 {
            return Err(CoreError::PairingMismatch);
        }
        // The list's current root being the user's proves nothing about where the list starts:
        // anybody can sign a `RotateRoot` to a public key. The signature does.
        let root = devlist_root(password, &bundle)?.public();
        if list.current_root() != Some(&root) {
            return Err(CoreError::PairingMismatch);
        }
        root.verify(
            &root_message(&self.transcript, &list_id, &pinned_root),
            &root_sig,
        )
        .map_err(|_| CoreError::PairingMismatch)?;

        Ok(JoinedAccount {
            bundle,
            account_key: account_key.0,
            list_id,
            pinned_root,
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
    root_sig: HybridSignature,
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
    root_sig: HybridSignature,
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

/// The device name as it is hashed and MACed: its length in bytes (four
/// big-endian bytes), then the bytes. (Names are at most [`MAX_NAME_CHARS`]
/// characters, long before the length could overflow.)
fn name_field(name: &str) -> Vec<u8> {
    let len = u32::try_from(name.len()).unwrap_or(u32::MAX);
    [&len.to_be_bytes()[..], name.as_bytes()].concat()
}

/// `SHA-256(offer || joiner_public || name_len || name || inviter_public)`, the
/// records as compact JSON.
///
/// The records must have passed [`DevicePublic::validate`] (their lengths are
/// then fixed); the JSON values are self-delimiting in any case, and the name
/// is length-prefixed.
fn transcript(
    offer: &PairingOffer,
    joiner: &DevicePublic,
    joiner_name: &str,
    inviter: &DevicePublic,
) -> [u8; 32] {
    Sha256::new()
        .chain_update(canonical_json(offer))
        .chain_update(canonical_json(joiner))
        .chain_update(name_field(joiner_name))
        .chain_update(canonical_json(inviter))
        .finalize()
        .into()
}

/// What the inviter signs: `"sanctum/v2/pair/challenge" || transcript ||
/// ct.x25519_eph || ct.mlkem768_ct`.
fn challenge_message(transcript: &[u8; 32], ct: &HybridCiphertext) -> Vec<u8> {
    [CHALLENGE_LABEL, transcript, &ct.x25519_eph, &ct.mlkem768_ct].concat()
}

/// What the device-list root signs: `"sanctum/v2/pair/root" || transcript ||
/// list_id || fingerprint(pinned_root)`, all of fixed length.
fn root_message(transcript: &[u8; 32], list_id: &[u8; 16], pinned_root: &DevicePublic) -> Vec<u8> {
    [ROOT_LABEL, transcript, list_id, &pinned_root.fingerprint()].concat()
}

/// `HMAC-SHA-256(token, "sanctum/v2/pair/join" || joiner_public || name_len ||
/// name)`.
fn join_mac(token: &[u8; 16], joiner: &DevicePublic, joiner_name: &str) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(token).expect("HMAC takes a key of any length");
    mac.update(JOIN_MAC_LABEL);
    mac.update(&canonical_json(joiner));
    mac.update(&name_field(joiner_name));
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

fn check_not_expired(expires_ms: u64, now_ms: u64) -> Result<(), CoreError> {
    if now_ms > expires_ms {
        Err(CoreError::PairingExpired)
    } else {
        Ok(())
    }
}

/// Whether a device name may not contain `c` (see the module documentation,
/// *Device names*): a control character, a bidirectional-text control (U+061C,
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
/// [`is_refused_in_name`].
fn check_name(name: &str) -> Result<(), CoreError> {
    let mut chars = 0usize;
    for c in name.chars() {
        chars += 1;
        if chars > MAX_NAME_CHARS {
            return Err(malformed("device name is too long"));
        }
        if is_refused_in_name(c) {
            return Err(malformed(
                "device name has a control, invisible or direction-changing character",
            ));
        }
    }
    if chars == 0 {
        return Err(malformed("device name is empty"));
    }
    Ok(())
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

    #[test]
    fn the_name_is_length_prefixed() {
        assert_eq!(name_field(""), vec![0, 0, 0, 0]);
        assert_eq!(name_field("ab"), vec![0, 0, 0, 2, b'a', b'b']);
        // Bytes, not characters.
        assert_eq!(name_field("é"), vec![0, 0, 0, 2, 0xC3, 0xA9]);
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
