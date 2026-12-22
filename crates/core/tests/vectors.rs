//! Cross-target vectors: `tests/vectors/core-vectors.json` is produced by the
//! native build and replayed by the WASM build (`crates/wasm/tests/parity.mjs`).
//!
//! The committed file must match what this test computes. To rewrite it:
//!
//! ```text
//! SANCTUM_WRITE_VECTORS=1 cargo test -p sanctum-core --features test-vectors --test vectors
//! ```
//!
//! The `deterministic` entries are recomputed on every run. The `generated`
//! ones hold random values (nonces, salt, ephemeral keys), so the committed
//! values are kept and checked by *using* them.
#![cfg(feature = "test-vectors")]

use sanctum_core::account::{create_account, unlock, AccountBundle};
use sanctum_core::aead::{open, seal_with_nonce};
use sanctum_core::generator::hibp_prefix_suffix;
use sanctum_core::identity::{
    hybrid_encapsulate, DeviceIdentity, DevicePublic, HybridCiphertext, HybridSignature,
};
use sanctum_core::kdf::{derive_master_key, hkdf32, KdfParams};
use sanctum_core::sync::hlc::Hlc;
use sanctum_core::vault::{decrypt_item, encrypt_item, EncryptedItem, Item, ItemKind, LoginData};
use sanctum_core::SecretKey32;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/vectors/core-vectors.json"
);
const WRITE_VAR: &str = "SANCTUM_WRITE_VECTORS";
const COMMENT: &str = "TEST DATA ONLY. Every password, key, seed, nonce, account and item in this \
                       file is made up for tests; none of it protects anything.";

#[derive(Serialize, Deserialize)]
struct Vectors {
    comment: String,
    deterministic: Deterministic,
    generated: Generated,
}

#[derive(Serialize, Deserialize)]
struct Deterministic {
    argon2id: Argon2Vector,
    /// Several lanes, which WASM runs one after the other.
    argon2id_p4: Argon2Vector,
    hkdf32: HkdfVector,
    seal: SealVector,
    device: DeviceVector,
    signature: SignatureVector,
    hibp: HibpVector,
}

#[derive(Serialize, Deserialize)]
struct Argon2Vector {
    password: String,
    salt_hex: String,
    kdf: KdfParams,
    master_key_hex: String,
}

#[derive(Serialize, Deserialize)]
struct HkdfVector {
    ikm_hex: String,
    info: String,
    key_hex: String,
}

#[derive(Serialize, Deserialize)]
struct SealVector {
    key_hex: String,
    nonce_hex: String,
    plaintext: String,
    aad: String,
    envelope_hex: String,
}

#[derive(Serialize, Deserialize)]
struct DeviceVector {
    seed_hex: String,
    public: DevicePublic,
    fingerprint_text: String,
}

/// Signed with the device of `DeviceVector`.
#[derive(Serialize, Deserialize)]
struct SignatureVector {
    message: String,
    signature: HybridSignature,
}

#[derive(Serialize, Deserialize)]
struct HibpVector {
    password: String,
    prefix: String,
    suffix: String,
}

#[derive(Serialize, Deserialize)]
struct Generated {
    kem: KemVector,
    vault: VaultVector,
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct VaultKeys {
    master_key_hex: String,
    wrap_key_hex: String,
    auth_key_hex: String,
    account_key_hex: String,
    item_key_hex: String,
}

fn vault_keys(password: &str, bundle: &AccountBundle, item: &EncryptedItem) -> VaultKeys {
    let account = unlock(password, bundle).unwrap();
    let master = derive_master_key(password, &bundle.salt, &bundle.kdf).unwrap();
    let aad = [b"sanctum/v2/itemkey".as_slice(), item.id.as_bytes()].concat();
    let item_key = open(account.account_key(), &item.wrapped_item_key, &aad).unwrap();
    VaultKeys {
        master_key_hex: hex(master.expose()),
        wrap_key_hex: hex(hkdf32(master.expose(), b"sanctum/v2/wrap").expose()),
        auth_key_hex: hex(account.auth_key.expose()),
        account_key_hex: hex(account.account_key().expose()),
        item_key_hex: hex(&item_key),
    }
}

/// Encapsulated to the device of `DeviceVector`.
#[derive(Serialize, Deserialize)]
struct KemVector {
    context: String,
    ciphertext: HybridCiphertext,
    shared_key_hex: String,
}

#[derive(Serialize, Deserialize)]
struct VaultVector {
    password: String,
    bundle: AccountBundle,
    /// The keys behind `bundle` and `encrypted_item`: what the parity test
    /// searches the WASM memory for.
    keys: VaultKeys,
    item: Item,
    encrypted_item: EncryptedItem,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn sequence<const N: usize>(start: u8) -> [u8; N] {
    core::array::from_fn(|i| start.wrapping_add(i as u8))
}

fn device() -> DeviceIdentity {
    DeviceIdentity::from_seed(Zeroizing::new(sequence(0xA0)))
}

fn argon2_vector(password: &str, salt: [u8; 32], kdf: KdfParams) -> Argon2Vector {
    let master = derive_master_key(password, &salt, &kdf).unwrap();
    Argon2Vector {
        password: password.into(),
        salt_hex: hex(&salt),
        kdf,
        master_key_hex: hex(master.expose()),
    }
}

fn deterministic() -> Deterministic {
    // Accented, to cover the NFC normalization on both targets.
    let password = "caf\u{e9} s\u{e9}same";
    let salt: [u8; 32] = sequence(0);
    let four_lanes = KdfParams {
        p: 4,
        ..KdfParams::MIN
    };

    let ikm: [u8; 32] = sequence(0x20);
    let info = "sanctum/v2/test-vector";

    let key: [u8; 32] = sequence(0x40);
    let nonce: [u8; 24] = sequence(0x60);
    let (plaintext, aad) = ("made-up plaintext", "made-up aad");
    let envelope = seal_with_nonce(
        &SecretKey32::from_bytes(key),
        &nonce,
        plaintext.as_bytes(),
        aad.as_bytes(),
    );

    let device = device();
    let public = device.public();
    let message = "made-up signed message";

    let (prefix, suffix) = hibp_prefix_suffix("password");

    Deterministic {
        argon2id: argon2_vector(password, salt, KdfParams::MIN),
        argon2id_p4: argon2_vector(password, salt, four_lanes),
        hkdf32: HkdfVector {
            ikm_hex: hex(&ikm),
            info: info.into(),
            key_hex: hex(hkdf32(&ikm, info.as_bytes()).expose()),
        },
        seal: SealVector {
            key_hex: hex(&key),
            nonce_hex: hex(&nonce),
            plaintext: plaintext.into(),
            aad: aad.into(),
            envelope_hex: hex(&envelope),
        },
        device: DeviceVector {
            seed_hex: hex(&*device.seed()),
            fingerprint_text: public.fingerprint_text(),
            public,
        },
        signature: SignatureVector {
            message: message.into(),
            signature: device.sign(message.as_bytes()),
        },
        hibp: HibpVector {
            password: "password".into(),
            prefix,
            suffix: suffix.to_string(),
        },
    }
}

fn generate() -> Generated {
    let context = "sanctum/v2/test-vector-context";
    let (ciphertext, shared) = hybrid_encapsulate(&device().public(), context.as_bytes()).unwrap();

    let password = "correct horse battery staple (test)";
    let (bundle, account) = create_account(password, KdfParams::MIN).unwrap();
    let item = Item {
        id: "11111111-2222-4333-8444-555555555555".parse().unwrap(),
        kind: ItemKind::Login(LoginData {
            username: "alice@example.com".into(),
            password: "made-up-item-password".into(),
            uris: vec!["https://example.com".into()],
            totp: None,
        }),
        name: "Exemple \u{e9}t\u{e9}".into(),
        folder_id: None,
        favorite: true,
        icon: None,
        notes: "made-up note".into(),
        custom_fields: Vec::new(),
        password_history: Vec::new(),
        created_ms: 1_700_000_000_000,
        updated_ms: 1_700_000_000_000,
    };
    let hlc = Hlc {
        wall_ms: 1_700_000_000_000,
        counter: 0,
        device: device().public().id(),
    };
    // A full lineage, so that the whole AAD is covered on both targets.
    let earlier = |ms| Hlc {
        wall_ms: hlc.wall_ms - ms,
        ..hlc
    };
    let encrypted_item = encrypt_item(
        account.account_key(),
        &item,
        hlc,
        Some(earlier(1)),
        &[earlier(3), earlier(2)],
    )
    .unwrap();

    Generated {
        kem: KemVector {
            context: context.into(),
            ciphertext,
            shared_key_hex: hex(shared.expose()),
        },
        vault: VaultVector {
            password: password.into(),
            keys: vault_keys(password, &bundle, &encrypted_item),
            bundle,
            item,
            encrypted_item,
        },
    }
}

/// Uses the committed values that cannot be regenerated.
fn check(vectors: &Vectors) {
    let kem = &vectors.generated.kem;
    let shared = device()
        .decapsulate(&kem.ciphertext, kem.context.as_bytes())
        .unwrap();
    assert_eq!(hex(shared.expose()), kem.shared_key_hex);

    let signed = &vectors.deterministic.signature;
    device()
        .public()
        .verify(signed.message.as_bytes(), &signed.signature)
        .unwrap();

    let vault = &vectors.generated.vault;
    let account = unlock(&vault.password, &vault.bundle).unwrap();
    let item = decrypt_item(account.account_key(), &vault.encrypted_item).unwrap();
    assert!(item == vault.item);
    assert_eq!(
        vault_keys(&vault.password, &vault.bundle, &vault.encrypted_item),
        vault.keys
    );

    let seal = &vectors.deterministic.seal;
    let envelope: Vec<u8> = (0..seal.envelope_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&seal.envelope_hex[i..i + 2], 16).unwrap())
        .collect();
    let plaintext = open(
        &SecretKey32::from_bytes(sequence(0x40)),
        &envelope,
        seal.aad.as_bytes(),
    )
    .unwrap();
    assert_eq!(plaintext.as_slice(), seal.plaintext.as_bytes());
}

fn render(vectors: &Vectors) -> String {
    let mut json = serde_json::to_string_pretty(vectors).unwrap();
    json.push('\n');
    json
}

#[test]
fn committed_vectors_are_up_to_date() {
    if std::env::var_os(WRITE_VAR).is_some_and(|value| value == "1") {
        let vectors = Vectors {
            comment: COMMENT.into(),
            deterministic: deterministic(),
            generated: generate(),
        };
        check(&vectors);
        std::fs::create_dir_all(std::path::Path::new(PATH).parent().unwrap()).unwrap();
        std::fs::write(PATH, render(&vectors)).unwrap();
        return;
    }

    let committed = std::fs::read_to_string(PATH)
        .unwrap_or_else(|error| panic!("cannot read {PATH} ({error}); set {WRITE_VAR}=1"));
    let parsed: Vectors = serde_json::from_str(&committed).expect("vector file does not parse");
    let expected = render(&Vectors {
        comment: COMMENT.into(),
        deterministic: deterministic(),
        generated: parsed.generated,
    });
    assert!(
        committed == expected,
        "{PATH} is out of date; set {WRITE_VAR}=1 to rewrite it and review the diff"
    );
    check(&serde_json::from_str(&committed).unwrap());
}
