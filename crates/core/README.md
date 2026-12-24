# sanctum-core

The Rust core of Sanctum v2, a self-hosted, single-user password manager:
key derivation, encryption, the vault item format, device identities, pairing,
merging, and imports. It does no networking, reads no files and no clock.

**It has had no independent security audit.** The desktop app uses it (through
`crates/app`); the server and the browser extension do not exist yet.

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
| `backup` | encrypted and plain backup files |
| `generator` | passwords, passphrases, strength score, HIBP helpers |
| `secret`, `error` | `SecretKey32` and `CoreError` |

## Example

```rust
use sanctum_core::account::{create_account, unlock};
use sanctum_core::identity::DeviceIdentity;
use sanctum_core::kdf::KdfParams;
use sanctum_core::sync::hlc::HlcClock;
use sanctum_core::sync::merge::edit_hlc;
use sanctum_core::vault::{decrypt_item, encrypt_item, Item, ItemKind};

# fn main() -> Result<(), sanctum_core::CoreError> {
// `KdfParams::MIN` only keeps this example fast. An application uses
// `KdfParams::DESKTOP`, or parameters measured on the user's device.
let (bundle, account) = create_account("correct horse battery staple", KdfParams::MIN)?;

// Each device has its own identity, and stamps what it writes with its id.
let device = DeviceIdentity::generate();
let mut clock = HlcClock::new(device.public().id());

let mut note = Item {
    id: uuid::Uuid::from_u128(1), // a random id in an application
    kind: ItemKind::SecureNote,
    name: "Door code".into(),
    folder_id: None,
    favorite: false,
    icon: None,
    notes: "4071".into(),
    custom_fields: Vec::new(),
    password_history: Vec::new(),
    created_ms: 1_000,
    updated_ms: 1_000,
};
let stamp = edit_hlc(&mut clock, None, 1_000);
let first = encrypt_item(account.account_key(), &note, stamp, None, &[])?;

// An edit is a new version, stamped after the one it follows.
note.notes = "5182".into();
note.updated_ms = 2_000;
let stamp = edit_hlc(&mut clock, Some(&first.hlc), 2_000);
let second = encrypt_item(account.account_key(), &note, stamp, Some(first.hlc), &[])?;
assert!(second.hlc > first.hlc);

// `bundle` and the encrypted items hold no plaintext content, but they are not
// harmless: whoever has the bundle can try passwords offline, and ids, sizes,
// timestamps and device ids are readable.
let again = unlock("correct horse battery staple", &bundle)?;
assert_eq!(decrypt_item(again.account_key(), &second)?, note);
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
