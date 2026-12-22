//! Test-only exports (feature `test-vectors`): the primitives replayed by
//! `tests/parity.mjs` against the native vectors. They take and return key
//! material, so they must never be part of a shipped build;
//! `tests/check-exports.mjs` enforces that. All their names start with
//! `testVector`.

use sanctum_core::aead::{open, seal_with_nonce};
use sanctum_core::identity::{DeviceIdentity, DevicePublic, HybridCiphertext, HybridSignature};
use sanctum_core::kdf::{derive_master_key, hkdf32, KdfParams};
use sanctum_core::SecretKey32;
use serde::Serialize;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::boundary::{core_error, error};

fn unhex(text: &str) -> Result<Vec<u8>, JsValue> {
    let invalid = || error("Malformed", "invalid hex");
    if !text.is_ascii() || !text.len().is_multiple_of(2) {
        return Err(invalid());
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| invalid()))
        .collect()
}

fn array<const N: usize>(text: &str) -> Result<[u8; N], JsValue> {
    unhex(text)?
        .try_into()
        .map_err(|_| error("Malformed", "wrong length"))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn parse<T: serde::de::DeserializeOwned>(json: &str) -> Result<T, JsValue> {
    serde_json::from_str(json).map_err(|_| error("Malformed", "invalid test JSON"))
}

fn to_json<T: Serialize>(value: &T) -> Result<String, JsValue> {
    serde_json::to_string(value).map_err(|_| error("Malformed", "cannot serialize"))
}

fn device(seed_hex: &str) -> Result<DeviceIdentity, JsValue> {
    Ok(DeviceIdentity::from_seed(Zeroizing::new(array(seed_hex)?)))
}

#[wasm_bindgen(js_name = testVectorArgon2id)]
pub fn argon2id(password: &str, salt_hex: &str, kdf_json: &str) -> Result<String, JsValue> {
    let kdf: KdfParams = parse(kdf_json)?;
    let key = derive_master_key(password, &array(salt_hex)?, &kdf).map_err(core_error)?;
    Ok(hex(key.expose()))
}

#[wasm_bindgen(js_name = testVectorHkdf32)]
pub fn hkdf(ikm_hex: &str, info: &str) -> Result<String, JsValue> {
    Ok(hex(hkdf32(&unhex(ikm_hex)?, info.as_bytes()).expose()))
}

#[wasm_bindgen(js_name = testVectorSeal)]
pub fn seal(key_hex: &str, nonce_hex: &str, plaintext: &str, aad: &str) -> Result<String, JsValue> {
    let key = SecretKey32::from_bytes(array(key_hex)?);
    Ok(hex(&seal_with_nonce(
        &key,
        &array(nonce_hex)?,
        plaintext.as_bytes(),
        aad.as_bytes(),
    )))
}

/// Opens an envelope; the plaintext in hex.
#[wasm_bindgen(js_name = testVectorOpen)]
pub fn open_envelope(key_hex: &str, envelope_hex: &str, aad_hex: &str) -> Result<String, JsValue> {
    let key = SecretKey32::from_bytes(array(key_hex)?);
    let plaintext = open(&key, &unhex(envelope_hex)?, &unhex(aad_hex)?).map_err(core_error)?;
    Ok(hex(&plaintext))
}

#[wasm_bindgen(js_name = testVectorDevice)]
pub fn device_public(seed_hex: &str) -> Result<String, JsValue> {
    #[derive(Serialize)]
    struct Device {
        public: DevicePublic,
        fingerprint_text: String,
    }
    let public = device(seed_hex)?.public();
    to_json(&Device {
        fingerprint_text: public.fingerprint_text(),
        public,
    })
}

#[wasm_bindgen(js_name = testVectorSign)]
pub fn sign(seed_hex: &str, message: &str) -> Result<String, JsValue> {
    to_json(&device(seed_hex)?.sign(message.as_bytes()))
}

#[wasm_bindgen(js_name = testVectorVerify)]
pub fn verify(public_json: &str, message: &str, signature_json: &str) -> Result<(), JsValue> {
    let public: DevicePublic = parse(public_json)?;
    let signature: HybridSignature = parse(signature_json)?;
    public
        .verify(message.as_bytes(), &signature)
        .map_err(core_error)
}

#[wasm_bindgen(js_name = testVectorDecapsulate)]
pub fn decapsulate(
    seed_hex: &str,
    ciphertext_json: &str,
    context: &str,
) -> Result<String, JsValue> {
    let ciphertext: HybridCiphertext = parse(ciphertext_json)?;
    let key = device(seed_hex)?
        .decapsulate(&ciphertext, context.as_bytes())
        .map_err(core_error)?;
    Ok(hex(key.expose()))
}
