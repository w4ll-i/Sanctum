# sanctum-core

The Rust core of Sanctum v2, a self-hosted, single-user password manager:
key derivation, encryption, the vault item format, device identities, pairing,
merging, and imports. It does no networking, reads no files and no clock.

**It has had no independent security audit.** The apps, server and browser
extension that would use it do not exist yet.

The design is described in [docs/security/crypto.md](../../docs/security/crypto.md).

## Modules

| Module | Content |
|---|---|
| `account` | account key, master password, recovery code, device-list root |
| `aead` | XChaCha20-Poly1305 envelope |
| `kdf` | Argon2id and HKDF-SHA-512 |
| `vault` | item model, per-item encryption, tombstones |
| `sync` | hybrid logical clock and merge |
| `identity` | hybrid device keys, signatures, key exchange |
| `devices` | the signed device list |
| `pairing` | adding a device by QR code |
| `import` | Bitwarden, KeePass, CSV exports and Sanctum v1 |
| `generator` | passwords, passphrases, strength score, HIBP helpers |
| `secret`, `error` | `SecretKey32` and `CoreError` |

## Example

```rust
use sanctum_core::account::{create_account, unlock};
use sanctum_core::identity::DeviceId;
use sanctum_core::kdf::KdfParams;
use sanctum_core::sync::hlc::HlcClock;
use sanctum_core::vault::{decrypt_item, encrypt_item, Item, ItemKind};

# fn main() -> Result<(), sanctum_core::CoreError> {
let (bundle, account) = create_account("correct horse battery staple", KdfParams::MIN)?;

let note = Item {
    id: uuid::Uuid::from_u128(1),
    kind: ItemKind::SecureNote,
    name: "Door code".into(),
    folder_id: None,
    favorite: false,
    icon: None,
    notes: "4071".into(),
    custom_fields: Vec::new(),
    password_history: Vec::new(),
    created_ms: 0,
    updated_ms: 0,
};
let mut clock = HlcClock::new(DeviceId([7; 16]));
let stored = encrypt_item(account.account_key(), &note, clock.tick(1_000), None, &[])?;

// `bundle` and `stored` hold no plaintext and can be saved anywhere.
let again = unlock("correct horse battery staple", &bundle)?;
assert_eq!(decrypt_item(again.account_key(), &stored)?, note);
# Ok(())
# }
```

## Tests

```sh
cargo test -p sanctum-core
cargo test -p sanctum-core --features test-vectors   # adds the cross-target vectors
```

To check that the WebAssembly build matches the native one:

```sh
wasm-pack build crates/wasm --target nodejs --features test-vectors
node crates/wasm/tests/parity.mjs
```

> **Warning:** the `test-vectors` feature exposes `aead::seal_with_nonce`,
> which takes a caller-chosen nonce. Never enable it in a shipped build. A
> nonce used twice under one key breaks XChaCha20-Poly1305.
