//! Hybrid post-quantum device identity.
//!
//! Every device owns one 32-byte random **seed**; everything else follows from
//! it. The seed yields four key pairs, so that a device can both *sign*
//! (authenticate itself and the changes it makes) and *receive secrets*
//! (be sent the account key when it is paired):
//!
//! | purpose       | classical | post-quantum  |
//! |---------------|-----------|---------------|
//! | key exchange  | X25519    | ML-KEM-768    |
//! | signature     | Ed25519   | ML-DSA-65     |
//!
//! Both halves are always used and both must succeed: breaking one algorithm is
//! not enough to forge a signature or recover a shared key. There is no
//! "classical only" or "post-quantum only" mode to be downgraded to.
//!
//! # Key derivation
//!
//! Each key is `hkdf32(seed, info)` (HKDF-SHA-512), with:
//!
//! | key                          | `info`                         |
//! |------------------------------|--------------------------------|
//! | X25519 secret                | `sanctum/v2/dev/x25519`        |
//! | ML-KEM-768 seed, `d` (first 32 bytes) | `sanctum/v2/dev/mlkem-d` |
//! | ML-KEM-768 seed, `z` (last 32 bytes)  | `sanctum/v2/dev/mlkem-z` |
//! | Ed25519 secret               | `sanctum/v2/dev/ed25519`       |
//! | ML-DSA-65 seed `ξ`           | `sanctum/v2/dev/mldsa`         |
//!
//! [`DeviceIdentity`] keeps nothing but the seed and derives the keys when it
//! needs them, so there is a single secret to store, back up and wipe.
//!
//! # Public identity
//!
//! [`DevicePublic`] holds the four public keys. Its identifier and fingerprint
//! are hashes of the canonical encoding
//!
//! ```text
//! "sanctum/v2/devpub" || x25519 (32) || mlkem768_ek (1184) || ed25519 (32) || mldsa65_vk (1952)
//! ```
//!
//! `fingerprint = SHA-256(encoding)` and `id` is its first 16 bytes. The
//! fingerprint is what two people compare out of band (see
//! [`DevicePublic::fingerprint_text`]).
//!
//! A `DevicePublic` that comes from outside (another device, the server) is
//! untrusted: [`DevicePublic::validate`] checks it completely, and
//! [`DevicePublic::verify`] and [`hybrid_encapsulate`] reject a record whose
//! key lengths are wrong. [`DevicePublic::id`] and [`DevicePublic::fingerprint`]
//! hash whatever bytes are present and are only meaningful for a validated
//! record (the encoding is unambiguous for the fixed key lengths only).
//!
//! # Signatures
//!
//! Both algorithms sign `"sanctum/v2/sig" || msg` (ML-DSA with an empty
//! context string, in its deterministic variant). The prefix keeps these
//! signatures from being valid for any other use of the same keys. Ed25519 is
//! checked with `verify_strict` (no malleable signatures, no small-order keys).
//!
//! # Key exchange
//!
//! [`hybrid_encapsulate`] draws a fresh ephemeral X25519 key and runs ML-KEM-768
//! encapsulation; [`DeviceIdentity::decapsulate`] is the other side. The two
//! shared secrets are combined, in the spirit of X-Wing, with the ciphertexts
//! and the recipient's X25519 key bound in:
//!
//! ```text
//! key = HKDF-SHA-512(ikm  = ss_mlkem || ss_x25519,
//!                    info = "sanctum/v2/kem" || mlkem_ct || x25519_eph || to.x25519 || context)
//! ```
//!
//! An all-zero X25519 shared secret (the peer sent a small-order point) is
//! refused on both sides. ML-KEM uses *implicit rejection*: decapsulating a
//! tampered ML-KEM ciphertext does not fail, it returns an unrelated key, so a
//! tampered ciphertext is detected by whatever authenticates data with the
//! derived key (the AEAD of the caller), not by this module.

use ed25519_dalek::{
    Signature as EdSignature, SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey,
};
use ml_dsa::{
    EncodedVerifyingKey as DsaEncodedVerifyingKey, KeyExport as _, Keypair as _, MlDsa65,
    Signature as DsaSignature, Signer as _, SigningKey as DsaSigningKey, Verifier as _,
    VerifyingKey as DsaVerifyingKey,
};
use ml_kem::{
    kem::{Decapsulate as _, Encapsulate as _, FromSeed as _},
    EncapsulationKey768, Key as KemKey, MlKem768, SharedKey as KemSharedKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey as XPublicKey, SharedSecret, StaticSecret};
use zeroize::Zeroizing;

use crate::kdf::hkdf32;
use crate::{CoreError, SecretKey32};

const INFO_X25519: &[u8] = b"sanctum/v2/dev/x25519";
const INFO_MLKEM_D: &[u8] = b"sanctum/v2/dev/mlkem-d";
const INFO_MLKEM_Z: &[u8] = b"sanctum/v2/dev/mlkem-z";
const INFO_ED25519: &[u8] = b"sanctum/v2/dev/ed25519";
const INFO_MLDSA: &[u8] = b"sanctum/v2/dev/mldsa";
/// Prefix of the canonical encoding of a [`DevicePublic`].
const PUBLIC_ENCODING_PREFIX: &[u8] = b"sanctum/v2/devpub";
/// Prefix of every signed message.
const SIGNATURE_PREFIX: &[u8] = b"sanctum/v2/sig";
/// Prefix of the HKDF `info` of the KEM combiner.
const KEM_INFO_PREFIX: &[u8] = b"sanctum/v2/kem";

// ---------------------------------------------------------------------------
// Public identity
// ---------------------------------------------------------------------------

/// Identifier of a device: the first 16 bytes of its fingerprint.
///
/// In JSON, a URL-safe base64 string without padding (22 characters).
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct DeviceId(#[serde(with = "crate::encoding::base64_array")] pub [u8; 16]);

/// The four public keys of a device. Safe to publish and synchronize.
///
/// In JSON every field is URL-safe base64 without padding.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct DevicePublic {
    /// X25519 key (key exchange, classical half).
    #[serde(with = "crate::encoding::base64_array")]
    pub x25519: [u8; 32],
    /// ML-KEM-768 encapsulation key, 1184 bytes (key exchange, post-quantum half).
    #[serde(with = "crate::encoding::base64_bytes")]
    pub mlkem768_ek: Vec<u8>,
    /// Ed25519 verifying key (signature, classical half).
    #[serde(with = "crate::encoding::base64_array")]
    pub ed25519: [u8; 32],
    /// ML-DSA-65 verifying key, 1952 bytes (signature, post-quantum half).
    #[serde(with = "crate::encoding::base64_bytes")]
    pub mldsa65_vk: Vec<u8>,
}

impl DevicePublic {
    /// The device identifier: the first 16 bytes of [`fingerprint`](Self::fingerprint).
    ///
    /// Hashes whatever bytes are present; only meaningful for a record that
    /// passed [`validate`](Self::validate).
    pub fn id(&self) -> DeviceId {
        let mut id = [0u8; 16];
        id.copy_from_slice(&self.fingerprint()[..16]);
        DeviceId(id)
    }

    /// SHA-256 of the canonical encoding of the four keys (see the module
    /// documentation).
    ///
    /// Hashes whatever bytes are present; only meaningful for a record that
    /// passed [`validate`](Self::validate).
    pub fn fingerprint(&self) -> [u8; 32] {
        Sha256::new()
            .chain_update(PUBLIC_ENCODING_PREFIX)
            .chain_update(self.x25519)
            .chain_update(&self.mlkem768_ek)
            .chain_update(self.ed25519)
            .chain_update(&self.mldsa65_vk)
            .finalize()
            .into()
    }

    /// The fingerprint as lowercase hex in 16 groups of four digits separated
    /// by spaces, for people to compare (`"0123 4567 89ab …"`).
    pub fn fingerprint_text(&self) -> String {
        let fingerprint = self.fingerprint();
        fingerprint
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[a, b]| format!("{a:02x}{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Checks everything that can be checked about the four keys: the lengths of
    /// the ML-KEM and ML-DSA keys, that the ML-KEM key passes the FIPS 203
    /// encapsulation-key check, and that the Ed25519 key is a curve point.
    ///
    /// Call it on any `DevicePublic` received from outside before trusting its
    /// [`id`](Self::id). (Every X25519 string is a valid key; a small-order one
    /// is refused when it is used, by [`hybrid_encapsulate`].)
    ///
    /// [`verify`](Self::verify) and [`hybrid_encapsulate`] do **not** call this:
    /// they make targeted checks only (the lengths of both long keys, plus
    /// decoding of the keys they actually use), so each pays for what it needs.
    ///
    /// # Errors
    ///
    /// [`CoreError::Malformed`] if any of the keys is invalid.
    pub fn validate(&self) -> Result<(), CoreError> {
        self.check_lengths()?;
        self.mlkem_key()?;
        self.ed25519_key()?;
        self.mldsa_key()?;
        Ok(())
    }

    /// Verifies a hybrid signature over `msg`.
    ///
    /// Both the Ed25519 and the ML-DSA half must verify.
    ///
    /// # Errors
    ///
    /// - [`CoreError::Malformed`] if this record is invalid (wrong key lengths,
    ///   Ed25519 key that is not a point).
    /// - [`CoreError::InvalidSignature`] if either half is missing, malformed or
    ///   does not verify (the cases are not told apart).
    pub fn verify(&self, msg: &[u8], sig: &HybridSignature) -> Result<(), CoreError> {
        self.check_lengths()?;
        let ed25519_key = self.ed25519_key()?;
        let mldsa_key = self.mldsa_key()?;

        let signed = signed_message(msg);
        let ed25519_ok = EdSignature::from_slice(&sig.ed25519)
            .is_ok_and(|sig| ed25519_key.verify_strict(&signed, &sig).is_ok());
        let mldsa_ok = DsaSignature::<MlDsa65>::try_from(sig.mldsa65.as_slice())
            .is_ok_and(|sig| mldsa_key.verify(&signed, &sig).is_ok());
        if ed25519_ok && mldsa_ok {
            Ok(())
        } else {
            Err(CoreError::InvalidSignature)
        }
    }

    /// The lengths of the two long keys (the other two have a fixed size by
    /// construction). The only place where these lengths are checked.
    fn check_lengths(&self) -> Result<(), CoreError> {
        self.mlkem_bytes()?;
        self.mldsa_bytes()?;
        Ok(())
    }

    fn mlkem_bytes(&self) -> Result<&KemKey<EncapsulationKey768>, CoreError> {
        <&KemKey<EncapsulationKey768>>::try_from(self.mlkem768_ek.as_slice()).map_err(|_| {
            CoreError::Malformed("ml-kem-768 encapsulation key has the wrong length".into())
        })
    }

    fn mldsa_bytes(&self) -> Result<&DsaEncodedVerifyingKey<MlDsa65>, CoreError> {
        <&DsaEncodedVerifyingKey<MlDsa65>>::try_from(self.mldsa65_vk.as_slice()).map_err(|_| {
            CoreError::Malformed("ml-dsa-65 verifying key has the wrong length".into())
        })
    }

    /// Decodes the ML-KEM key, including the FIPS 203 modulus check.
    fn mlkem_key(&self) -> Result<EncapsulationKey768, CoreError> {
        EncapsulationKey768::new(self.mlkem_bytes()?)
            .map_err(|_| CoreError::Malformed("invalid ml-kem-768 encapsulation key".into()))
    }

    fn ed25519_key(&self) -> Result<EdVerifyingKey, CoreError> {
        EdVerifyingKey::from_bytes(&self.ed25519)
            .map_err(|_| CoreError::Malformed("invalid ed25519 verifying key".into()))
    }

    fn mldsa_key(&self) -> Result<DsaVerifyingKey<MlDsa65>, CoreError> {
        // Every string of the right length decodes to a key: no further check.
        self.mldsa_bytes().map(DsaVerifyingKey::decode)
    }
}

/// A signature of a device: an Ed25519 and an ML-DSA-65 signature of the same
/// message. Both are required.
///
/// In JSON both fields are URL-safe base64 without padding.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct HybridSignature {
    /// Ed25519 signature, 64 bytes.
    #[serde(with = "crate::encoding::base64_bytes")]
    pub ed25519: Vec<u8>,
    /// ML-DSA-65 signature, 3309 bytes.
    #[serde(with = "crate::encoding::base64_bytes")]
    pub mldsa65: Vec<u8>,
}

/// What [`hybrid_encapsulate`] sends to the recipient, who passes it to
/// [`DeviceIdentity::decapsulate`].
///
/// In JSON both fields are URL-safe base64 without padding.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct HybridCiphertext {
    /// The sender's ephemeral X25519 public key.
    #[serde(with = "crate::encoding::base64_array")]
    pub x25519_eph: [u8; 32],
    /// ML-KEM-768 ciphertext, 1088 bytes.
    #[serde(with = "crate::encoding::base64_bytes")]
    pub mlkem768_ct: Vec<u8>,
}

// ---------------------------------------------------------------------------
// Device identity (secret)
// ---------------------------------------------------------------------------

/// The secret side of a device: one 32-byte seed from which the four key pairs
/// are derived on demand.
///
/// The seed is wiped when the identity is dropped. It is not `Clone`, and its
/// `Debug` output shows nothing.
pub struct DeviceIdentity {
    seed: Zeroizing<[u8; 32]>,
}

impl core::fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DeviceIdentity(***)")
    }
}

impl DeviceIdentity {
    /// A new identity from a fresh random seed.
    ///
    /// # Panics
    ///
    /// Panics if the OS random number generator is unavailable.
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut_slice()).expect("OS random number generator unavailable");
        Self { seed }
    }

    /// Restores an identity from its seed (the same seed gives the same keys).
    pub fn from_seed(seed: Zeroizing<[u8; 32]>) -> Self {
        Self { seed }
    }

    /// A copy of the seed, to be stored; it is wiped when dropped.
    pub fn seed(&self) -> Zeroizing<[u8; 32]> {
        let mut copy = Zeroizing::new([0u8; 32]);
        copy.copy_from_slice(&*self.seed);
        copy
    }

    /// The public keys of this identity.
    pub fn public(&self) -> DevicePublic {
        let (_, mlkem_ek) = self.mlkem_keys();
        DevicePublic {
            x25519: XPublicKey::from(&self.x25519_secret()).to_bytes(),
            mlkem768_ek: mlkem_ek.to_bytes().to_vec(),
            ed25519: self.ed25519_key().verifying_key().to_bytes(),
            mldsa65_vk: self.mldsa_key().verifying_key().to_bytes().to_vec(),
        }
    }

    /// Signs `msg` with both Ed25519 and ML-DSA-65 (see the module
    /// documentation for what exactly is signed).
    ///
    /// Signing is deterministic: the same identity and message always give the
    /// same signature.
    ///
    /// # Panics
    ///
    /// Panics if ML-DSA's rejection-sampling loop exhausts its iteration bound,
    /// which happens with negligible probability and does not depend on `msg`
    /// being well-formed.
    pub fn sign(&self, msg: &[u8]) -> HybridSignature {
        let signed = signed_message(msg);
        let ed25519: EdSignature = self.ed25519_key().sign(&signed);
        let mldsa65: DsaSignature<MlDsa65> = self.mldsa_key().sign(&signed);
        HybridSignature {
            ed25519: ed25519.to_bytes().to_vec(),
            mldsa65: mldsa65.encode().to_vec(),
        }
    }

    /// Recovers the key that [`hybrid_encapsulate`] produced for this device.
    ///
    /// `context` must be the one given to the sender. A different `context`, or
    /// a tampered ML-KEM ciphertext or ephemeral key, does not fail here: it
    /// yields a different key (see the module documentation).
    ///
    /// # Errors
    ///
    /// [`CoreError::Malformed`] if the ML-KEM ciphertext has the wrong length, or
    /// if the ephemeral X25519 key is a small-order point (all-zero shared
    /// secret).
    pub fn decapsulate(
        &self,
        ct: &HybridCiphertext,
        context: &[u8],
    ) -> Result<SecretKey32, CoreError> {
        let mlkem_ct = <&ml_kem::Ciphertext<MlKem768>>::try_from(ct.mlkem768_ct.as_slice())
            .map_err(|_| {
                CoreError::Malformed("ml-kem-768 ciphertext has the wrong length".into())
            })?;

        let x25519_secret = self.x25519_secret();
        let x25519_shared = x25519_secret.diffie_hellman(&XPublicKey::from(ct.x25519_eph));
        check_contributory(&x25519_shared)?;

        let (mlkem_dk, _) = self.mlkem_keys();
        let mlkem_shared = Zeroizing::new(mlkem_dk.decapsulate(mlkem_ct));

        Ok(combine(
            &mlkem_shared,
            &x25519_shared,
            &ct.mlkem768_ct,
            &ct.x25519_eph,
            XPublicKey::from(&x25519_secret).as_bytes(),
            context,
        ))
    }

    /// `hkdf32(seed, info)`.
    fn derive(&self, info: &[u8]) -> SecretKey32 {
        hkdf32(&*self.seed, info)
    }

    /// The derived bytes go through a local `Zeroizing` buffer so that this
    /// named temporary is wiped. `StaticSecret::from` takes its array by value,
    /// so a copy made by that move cannot be controlled: best effort.
    fn x25519_secret(&self) -> StaticSecret {
        let mut bytes = Zeroizing::new([0u8; 32]);
        bytes.copy_from_slice(self.derive(INFO_X25519).expose());
        StaticSecret::from(*bytes)
    }

    fn ed25519_key(&self) -> EdSigningKey {
        EdSigningKey::from_bytes(self.derive(INFO_ED25519).expose())
    }

    fn mldsa_key(&self) -> DsaSigningKey<MlDsa65> {
        DsaSigningKey::from_seed(self.derive(INFO_MLDSA).expose().into())
    }

    /// The ML-KEM-768 key pair, from the 64-byte seed `d || z`.
    fn mlkem_keys(&self) -> (ml_kem::DecapsulationKey768, EncapsulationKey768) {
        let mut seed = Zeroizing::new([0u8; 64]);
        seed[..32].copy_from_slice(self.derive(INFO_MLKEM_D).expose());
        seed[32..].copy_from_slice(self.derive(INFO_MLKEM_Z).expose());
        MlKem768::from_seed((&*seed).into())
    }
}

// ---------------------------------------------------------------------------
// Key exchange
// ---------------------------------------------------------------------------

/// Establishes a fresh shared key with the device `to`.
///
/// Returns the [`HybridCiphertext`] to send to that device and the key; the
/// device recovers the same key with [`DeviceIdentity::decapsulate`] and the
/// same `context`. `context` binds the key to its use (what is being sent, to
/// whom, in which session…): a different context gives an unrelated key.
///
/// # Errors
///
/// [`CoreError::Malformed`] if `to` is invalid (wrong key lengths, ML-KEM key
/// failing the FIPS 203 check) or its X25519 key is a small-order point.
///
/// # Panics
///
/// Panics if the OS random number generator is unavailable.
pub fn hybrid_encapsulate(
    to: &DevicePublic,
    context: &[u8],
) -> Result<(HybridCiphertext, SecretKey32), CoreError> {
    to.check_lengths()?;
    let mlkem_key = to.mlkem_key()?;

    let ephemeral = EphemeralSecret::random();
    let x25519_eph = XPublicKey::from(&ephemeral).to_bytes();
    let x25519_shared = ephemeral.diffie_hellman(&XPublicKey::from(to.x25519));
    check_contributory(&x25519_shared)?;

    let (mlkem_ct, mlkem_shared) = mlkem_key.encapsulate();
    let mlkem_shared = Zeroizing::new(mlkem_shared);
    let mlkem768_ct = mlkem_ct.to_vec();

    let key = combine(
        &mlkem_shared,
        &x25519_shared,
        &mlkem768_ct,
        &x25519_eph,
        &to.x25519,
        context,
    );
    Ok((
        HybridCiphertext {
            x25519_eph,
            mlkem768_ct,
        },
        key,
    ))
}

/// Refuses the all-zero X25519 shared secret: the peer's point has small order,
/// so the "shared" secret does not depend on our key.
fn check_contributory(shared: &SharedSecret) -> Result<(), CoreError> {
    if shared.was_contributory() {
        Ok(())
    } else {
        Err(CoreError::Malformed(
            "x25519 key has small order (all-zero shared secret)".into(),
        ))
    }
}

/// The KEM combiner (see the module documentation). The caller keeps
/// `mlkem_shared` in a `Zeroizing` wrapper; the concatenated input key material
/// built here is wiped on return.
fn combine(
    mlkem_shared: &KemSharedKey,
    x25519_shared: &SharedSecret,
    mlkem_ct: &[u8],
    x25519_eph: &[u8; 32],
    to_x25519: &[u8; 32],
    context: &[u8],
) -> SecretKey32 {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(mlkem_shared);
    ikm[32..].copy_from_slice(x25519_shared.as_bytes());

    // Public values and the caller's context: not secret.
    let info = [KEM_INFO_PREFIX, mlkem_ct, x25519_eph, to_x25519, context].concat();
    hkdf32(&*ikm, &info)
}

/// The bytes both signature algorithms sign.
fn signed_message(msg: &[u8]) -> Vec<u8> {
    [SIGNATURE_PREFIX, msg].concat()
}
