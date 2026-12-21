# Étape 1 — Cœur Rust (`sanctum-core`) — Plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** une bibliothèque Rust testée qui contient toute la partie sensible de Sanctum v2 : clés, chiffrement,
identité hybride des appareils, format du coffre, moteur de synchro, liste d'appareils, appairage, import,
générateur. Elle compile en natif et en WebAssembly, avec des sorties identiques sur les deux cibles.

**Architecture:** un workspace Cargo. `crates/core` (lib pure, sans réseau ni E/S : les applis et le serveur
fournissent le transport et le stockage) et `crates/wasm` (bindings `wasm-bindgen`). Chaque module expose des
fonctions pures ou des machines à états ; l'horloge (`now_ms`) et l'aléa sont passés ou tirés via `getrandom`.

**Tech Stack:** Rust stable (édition 2021), RustCrypto (`argon2`, `hkdf`, `sha2`, `hmac`, `chacha20poly1305`,
`ml-kem`, `ml-dsa`), `x25519-dalek`, `ed25519-dalek`, `zeroize`, `subtle`, `serde`/`serde_json`, `uuid`,
`unicode-normalization`, `csv`, `quick-xml`, `aes-gcm` (import v1 uniquement), `proptest` (tests),
`wasm-bindgen` + `wasm-pack`.
Versions : la dernière stable de chaque crate au moment de `cargo add`. Avant d'utiliser une API de crate
pré-1.0 (`ml-kem`, `ml-dsa`), vérifier sa doc actuelle (Context7 ou docs.rs) : leurs API changent entre versions.

**Spec:** `docs/superpowers/specs/2026-12-21-sanctum-v2-design.md` (§6.1, 6.2, 6.4, 6.5, 6.6, 7, 8).

## Global Constraints

- Aucune primitive cryptographique écrite à la main : uniquement les crates listées ci-dessus.
- Argon2id plancher : 64 MiB (`m_kib >= 65536`), 3 itérations, parallélisme ≥ 1. Cible bureau : 256 MiB.
- HKDF-SHA-512 pour toutes les dérivations ; chaque `info` commence par `sanctum/v2/`.
- Chiffrement symétrique : XChaCha20-Poly1305, nonce aléatoire de 24 octets.
- Hybride : X25519 + ML-KEM-768 (échange de clés), Ed25519 + ML-DSA-65 (signature) ; les deux moitiés sont
  obligatoires.
- Toute clé secrète vit dans un type qui s'efface à la destruction (`Zeroizing` / `ZeroizeOnDrop`) et
  n'implémente ni `Debug` lisible ni `Clone` implicite.
- Aucune fonction publique ne panique sur une entrée externe : toujours `Result<_, CoreError>`.
- `crates/core` n'utilise ni réseau, ni système de fichiers, ni horloge système directement.
- Pas de `unsafe` dans `crates/core` (`#![forbid(unsafe_code)]`).
- Le code compile pour `wasm32-unknown-unknown` (activer le backend JS de `getrandom` dans `crates/wasm`).

## Review Focus

1. **Mot de passe accentué tapé sur deux systèmes différents** (é en NFC sur Windows, en NFD sur macOS) → même
   clé. Test : Task 2, `nfc_and_nfd_passwords_derive_same_key`.
2. **Données corrompues ou tronquées** (blob, bundle, QR code, fichier d'import) → erreur propre, jamais de panique.
   Tests proptest : Task 3 `open_never_panics`, Task 10 `parse_offer_never_panics`, Task 11 `parsers_never_panic`.
3. **Horloge d'un appareil complètement fausse** (année 2099 ou 1970) → l'élément est stocké, mais l'horloge
   locale n'est pas faussée pour toujours. Test : Task 7 `far_future_remote_does_not_poison_clock`.
4. **Même élément modifié hors-ligne sur deux appareils** → les deux versions sont gardées, le conflit est signalé,
   et le résultat est identique sur chaque appareil quel que soit l'ordre d'arrivée. Tests : Task 8
   `concurrent_edits_keep_both_and_flag_conflict`, `merge_converges_in_any_order`.
5. **Gros coffre** (5 000 éléments) → déchiffrement de tout le coffre en moins de 2 s en release sur bureau, hors
   Argon2. Test : Task 6 `decrypt_5000_items_fast` (`#[ignore]`, lancé en release dans la CI).

---

## Structure des fichiers

```
Cargo.toml                      workspace (members: crates/core, crates/wasm)
crates/core/Cargo.toml
crates/core/src/lib.rs          déclarations de modules, #![forbid(unsafe_code)]
crates/core/src/error.rs        CoreError
crates/core/src/secret.rs       SecretKey32
crates/core/src/kdf.rs          Argon2id, HKDF, normalisation NFC
crates/core/src/aead.rs         seal/open XChaCha20-Poly1305
crates/core/src/account.rs      AccountBundle, UnlockedAccount, clé de secours, rotation
crates/core/src/identity.rs     DeviceIdentity, DevicePublic, HybridSignature, KEM hybride
crates/core/src/vault/model.rs  Item, ItemKind, Folder, PasskeyData…
crates/core/src/vault/envelope.rs EncryptedItem, encrypt_item/decrypt_item
crates/core/src/sync/hlc.rs     Hlc, HlcClock
crates/core/src/sync/merge.rs   ItemStore, MemoryStore, apply_remote
crates/core/src/devices.rs      DeviceOp, SignedDeviceOp, DeviceList
crates/core/src/pairing.rs      offre QR, machines à états inviteur/arrivant
crates/core/src/import/{mod,bitwarden,csv_formats,keepass,sanctum_v1}.rs
crates/core/src/generator.rs    mots de passe, phrases de passe, score, aide HIBP
crates/core/src/wordlist/eff_large.txt  (+ ATTRIBUTION.md, CC BY 3.0)
crates/core/tests/*.rs          tests d'intégration par module
crates/core/tests/fixtures/     sanctum-v1-export.json, exemples d'import
crates/wasm/src/lib.rs          bindings
crates/wasm/tests/parity.mjs    test de parité Node
tests/vectors/core-vectors.json vecteurs générés par le natif, vérifiés par le WASM
.github/workflows/core.yml
```

---

### Task 1: Dépôt, toolchain, squelette du workspace, CI

**Files:**
- Create: `Cargo.toml`, `crates/core/Cargo.toml`, `crates/core/src/lib.rs`, `crates/core/src/error.rs`,
  `crates/core/src/secret.rs`, `.github/workflows/core.yml`
- Modify: `.gitignore` (ajouter `/target`, `crates/wasm/pkg`)

**Interfaces:**
- Produces:
  - `pub enum CoreError { WeakKdfParams, WrongPassword, Decrypt, Malformed(String), InvalidSignature, Unauthorized, PairingExpired, PairingMismatch, Import(String) }` (implémente `std::error::Error` via `thiserror`)
  - `pub struct SecretKey32` : `from_bytes([u8;32])`, `random()`, `expose(&self) -> &[u8;32]` ; `ZeroizeOnDrop`,
    `Debug` affiche `SecretKey32(***)`, égalité en temps constant (`subtle`).

- [ ] **Step 1:** Installer Rust via rustup (`winget install Rustlang.Rustup`, puis `rustup default stable`,
  `rustup target add wasm32-unknown-unknown`, `cargo install wasm-pack`). Vérifier : `cargo --version` affiche
  une version.
- [ ] **Step 2:** `git init`, puis commit du code v1 existant tel quel : `chore: baseline v1`.
- [ ] **Step 3:** Test qui échoue, `crates/core/tests/secret.rs` :
  `secret_debug_is_redacted` (`format!("{:?}", SecretKey32::from_bytes([7;32])) == "SecretKey32(***)"`) et
  `random_keys_differ`.
- [ ] **Step 4:** `cargo test -p sanctum-core` → FAIL (type absent).
- [ ] **Step 5:** Implémenter le workspace, `CoreError` et `SecretKey32`.
- [ ] **Step 6:** `cargo test -p sanctum-core` → PASS ; `cargo clippy --all-targets -- -D warnings` → aucun
  avertissement.
- [ ] **Step 7:** CI `core.yml` (sur push/PR, Ubuntu + Windows) : `cargo fmt --check`, `cargo clippy -D warnings`,
  `cargo test`, et `cargo test --release -- --ignored`. Le job WASM sera ajouté en Task 13.
- [ ] **Step 8:** Commit `feat(core): workspace skeleton, CoreError, SecretKey32, CI`.

### Task 2: Dérivation de clés (`kdf.rs`)

**Files:** Create `crates/core/src/kdf.rs` · Test `crates/core/tests/kdf.rs`

**Interfaces:**
- Consumes: `SecretKey32`, `CoreError`
- Produces:
  - `#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Debug)] pub struct KdfParams { pub m_kib: u32, pub t: u32, pub p: u32 }`
    avec `KdfParams::MIN = {65536, 3, 1}` et `KdfParams::DESKTOP = {262144, 3, 4}`
  - `pub fn derive_master_key(password: &str, salt: &[u8; 32], params: &KdfParams) -> Result<SecretKey32, CoreError>`
  - `pub(crate) struct SubKeys { pub wrap_key: SecretKey32, pub auth_key: SecretKey32 }` (interne : la `auth_key` ne s'obtient que via l'API `account`, après un déverrouillage réussi)
  - `pub(crate) fn derive_subkeys(master: &SecretKey32) -> SubKeys`
  - `pub fn hkdf32(ikm: &[u8], info: &[u8]) -> SecretKey32` (helper réutilisé partout)

- [ ] **Step 1: Tests qui échouent :**
  - `rejects_params_below_floor` : `m_kib: 65535` → `Err(WeakKdfParams)` ; `t: 2` → `Err(WeakKdfParams)`.
  - `same_input_same_key` / `different_salt_different_key`.
  - `nfc_and_nfd_passwords_derive_same_key` : `"caf\u{e9}"` et `"cafe\u{301}"` donnent la même clé.
  - `subkeys_are_distinct` : `wrap_key != auth_key`, et les deux diffèrent de la clé maître.
- [ ] **Step 2:** `cargo test -p sanctum-core --test kdf` → FAIL.
- [ ] **Step 3: Implémenter.** Le mot de passe est normalisé en NFC avant Argon2id (version 0x13, sortie 32 octets).
  `derive_subkeys` : HKDF-SHA-512 sans sel, `info = b"sanctum/v2/wrap"` et `b"sanctum/v2/auth"`.
- [ ] **Step 4:** Les tests passent.
- [ ] **Step 5:** Commit `feat(core): argon2id + hkdf key derivation`.

### Task 3: Chiffrement authentifié (`aead.rs`)

**Files:** Create `crates/core/src/aead.rs` · Test `crates/core/tests/aead.rs`

**Interfaces:**
- Produces:
  - `pub fn seal(key: &SecretKey32, plaintext: &[u8], aad: &[u8]) -> Vec<u8>`
  - `pub fn open(key: &SecretKey32, envelope: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, CoreError>`
  - Format de l'enveloppe : `[0x02 version][0x01 alg][nonce 24 octets][ciphertext + tag 16]`
  - `#[cfg(feature = "test-vectors")] pub fn seal_with_nonce(key, nonce: &[u8;24], plaintext, aad) -> Vec<u8>`

- [ ] **Step 1: Tests qui échouent :** `roundtrip` ; `tampered_ciphertext_fails` (un bit modifié →
  `Err(Decrypt)`) ; `wrong_aad_fails` ; `wrong_key_fails` ; `two_seals_differ` (nonces différents) ;
  `unknown_version_is_malformed` (premier octet `0x01` → `Err(Malformed)`) ; proptest `open_never_panics`
  (octets quelconques de 0 à 200 → `Err`, sans panique).
- [ ] **Step 2:** FAIL.
- [ ] **Step 3:** Implémenter avec `chacha20poly1305::XChaCha20Poly1305`. Une enveloppe de moins de 42 octets donne
  `Malformed`.
- [ ] **Step 4:** PASS.
- [ ] **Step 5:** Commit `feat(core): xchacha20-poly1305 envelope`.

### Task 4: Compte : création, déverrouillage, clé de secours, rotation (`account.rs`)

**Files:** Create `crates/core/src/account.rs` · Test `crates/core/tests/account.rs`

**Interfaces:**
- Consumes: `derive_master_key`, `derive_subkeys`, `seal`, `open`, `KdfParams`
- Produces:
  - `#[derive(Serialize, Deserialize, Clone)] pub struct AccountBundle { pub version: u8 /*=2*/, pub account_id: Uuid, pub salt: [u8;32], pub kdf: KdfParams, pub wrapped_account_key: Vec<u8>, pub recovery_wrapped_account_key: Option<Vec<u8>> }`
  - `pub struct UnlockedAccount { pub account_id: Uuid, account_key: SecretKey32, pub auth_key: SecretKey32 }`, avec `account_key(&self) -> &SecretKey32`
  - `pub fn create_account(password: &str, kdf: KdfParams) -> Result<(AccountBundle, UnlockedAccount), CoreError>`
  - `pub fn unlock(password: &str, bundle: &AccountBundle) -> Result<UnlockedAccount, CoreError>`
  - `pub fn change_password(acc: &UnlockedAccount, bundle: &AccountBundle, new_password: &str, kdf: KdfParams) -> Result<(AccountBundle, UnlockedAccount), CoreError>` (garde `account_key`, nouveau sel)
  - `pub fn add_recovery_key(acc: &UnlockedAccount, bundle: &mut AccountBundle) -> String`
  - `pub fn recover(code: &str, bundle: &AccountBundle, new_password: &str, kdf: KdfParams) -> Result<(AccountBundle, UnlockedAccount), CoreError>`
  - `pub fn rotate_account_key(acc: &UnlockedAccount, bundle: &AccountBundle, password: &str) -> Result<(AccountBundle, UnlockedAccount, SecretKey32 /*ancienne clé*/), CoreError>`
  - AAD de `wrapped_account_key` : `b"sanctum/v2/account" || account_id`

- [ ] **Step 1: Tests qui échouent** (avec `KdfParams::MIN` pour la vitesse) :
  - `create_then_unlock` : même `account_key`, même `auth_key`.
  - `wrong_password_is_wrong_password` : renvoie `Err(WrongPassword)` et non `Decrypt`.
  - `change_password_keeps_account_key_and_old_password_fails`.
  - `recovery_code_format` : regex `^[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){12}$` (32 octets en base32
    Crockford, 52 caractères en 13 groupes).
  - `recovery_accepts_lowercase_and_missing_dashes`, puis `recover_sets_new_password`.
  - `rotate_changes_account_key_and_returns_old_one`.
  - `bundle_bound_to_account_id` : modifier `account_id` → `unlock` échoue.
- [ ] **Step 2:** FAIL.
- [ ] **Step 3:** Implémenter. La clé de secours chiffre `account_key` avec
  `hkdf32(code_bytes, b"sanctum/v2/recovery")`.
- [ ] **Step 4:** PASS.
- [ ] **Step 5:** Commit `feat(core): account bundle, unlock, recovery, rotation`.

### Task 5: Identité hybride des appareils (`identity.rs`)

**Files:** Create `crates/core/src/identity.rs` · Test `crates/core/tests/identity.rs`

**Interfaces:**
- Produces:
  - `#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)] pub struct DeviceId(pub [u8; 16])`
  - `#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)] pub struct DevicePublic { pub x25519: [u8;32], pub mlkem768_ek: Vec<u8>, pub ed25519: [u8;32], pub mldsa65_vk: Vec<u8> }`
    avec `id(&self) -> DeviceId` (16 premiers octets du SHA-256 de l'encodage canonique), `fingerprint(&self) -> [u8;32]`, `fingerprint_text(&self) -> String` (hex en groupes de 4)
  - `pub struct DeviceIdentity` (secret = une graine de 32 octets ; les 4 clés en dérivent via
    `hkdf32(seed, b"sanctum/v2/dev/<x25519|mlkem|ed25519|mldsa>")`, l'ML-KEM utilisant une graine de 64 octets
    formée de deux dérivations)
    : `generate()`, `from_seed(Zeroizing<[u8;32]>)`, `seed(&self) -> Zeroizing<[u8;32]>`, `public(&self) -> DevicePublic`,
    `sign(&self, msg: &[u8]) -> HybridSignature`, `decapsulate(&self, ct: &HybridCiphertext, context: &[u8]) -> Result<SecretKey32, CoreError>`
  - `#[derive(Serialize, Deserialize, Clone)] pub struct HybridSignature { pub ed25519: Vec<u8>, pub mldsa65: Vec<u8> }`
  - `impl DevicePublic { pub fn verify(&self, msg: &[u8], sig: &HybridSignature) -> Result<(), CoreError> }`
  - `#[derive(Serialize, Deserialize, Clone)] pub struct HybridCiphertext { pub x25519_eph: [u8;32], pub mlkem768_ct: Vec<u8> }`
  - `pub fn hybrid_encapsulate(to: &DevicePublic, context: &[u8]) -> Result<(HybridCiphertext, SecretKey32), CoreError>`

- [ ] **Step 1: Tests qui échouent :**
  - `from_seed_is_deterministic`.
  - `sign_verify_roundtrip`.
  - `tampered_ed25519_half_fails` / `tampered_mldsa_half_fails` / `signature_of_other_device_fails`.
  - `kem_roundtrip` : la clé d'encapsulation est égale à celle de décapsulation.
  - `kem_context_mismatch_gives_different_key`.
  - `tampered_kem_ciphertext_gives_different_key_or_error`.
- [ ] **Step 2:** FAIL.
- [ ] **Step 3: Implémenter.**
  - Signature : chaque algorithme signe `b"sanctum/v2/sig" || msg`.
  - Combinateur KEM (dans l'esprit d'X-Wing) : `hkdf32(ss_mlkem || ss_x25519, b"sanctum/v2/kem" || mlkem_ct || x25519_eph || to.x25519 || context)`.
  - Rejeter un secret X25519 nul (point de faible ordre) → `Err(Malformed)`.
- [ ] **Step 4:** PASS.
- [ ] **Step 5:** Commit `feat(core): hybrid PQ device identity (x25519+ml-kem-768, ed25519+ml-dsa-65)`.

### Task 6: Modèle du coffre et enveloppe d'élément (`vault/`)

**Files:** Create `crates/core/src/vault/{mod,model,envelope}.rs` · Test `crates/core/tests/vault.rs`

**Interfaces:**
- Consumes: `seal`, `open`, `UnlockedAccount`, `Hlc` + `DeviceId` (Task 7 définit `Hlc` : dans cette task, créer
  `sync/hlc.rs` avec seulement la struct `Hlc` et son ordre, puis la Task 7 ajoute `HlcClock`)
- Produces:
  - `#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)] pub struct Hlc { pub wall_ms: u64, pub counter: u32, pub device: DeviceId }`
    (ordre lexicographique dans cet ordre de champs)
  - `pub struct Item { pub id: Uuid, pub kind: ItemKind, pub name: String, pub folder_id: Option<Uuid>, pub favorite: bool, pub icon: Option<Icon>, pub notes: String, pub custom_fields: Vec<CustomField>, pub password_history: Vec<PasswordHistoryEntry>, pub created_ms: u64, pub updated_ms: u64 }`
  - `pub enum ItemKind { Login(LoginData), Passkey(PasskeyData), Card(CardData), SecureNote, Identity(IdentityData), Folder(FolderData) }`
    avec `#[serde(tag = "type", rename_all = "snake_case")]`. Les dossiers sont des éléments : un renommage se
    synchronise comme le reste.
  - `LoginData { username, password, uris: Vec<String>, totp: Option<String> }` ;
    `PasskeyData { rp_id, rp_name, user_handle: Vec<u8>, user_name, credential_id: Vec<u8>, private_key_pkcs8: Vec<u8>, alg: i32, sign_count: u32 }` ;
    `CardData { holder, number, exp_month, exp_year, cvv, brand }` ;
    `IdentityData { title, first_name, last_name, email, phone, address }` ;
    `FolderData { parent_id: Option<Uuid> }` ;
    `Icon { Builtin(String) | Custom { mime: String, data: Vec<u8> } }` (image personnalisée ≤ 64 Ko, sinon
    `Err(Malformed)` à l'encodage) ;
    `CustomField { name, value, hidden: bool }` ; `PasswordHistoryEntry { password, changed_ms }`.
    Les champs secrets sont des `String` qu'on efface au `Drop` (`Zeroize`).
  - `#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)] pub struct EncryptedItem { pub id: Uuid, pub hlc: Hlc, pub prev_hlc: Option<Hlc>, pub deleted: bool, pub wrapped_item_key: Vec<u8>, pub blob: Vec<u8> }`
  - `pub fn encrypt_item(account_key: &SecretKey32, item: &Item, hlc: Hlc, prev_hlc: Option<Hlc>) -> Result<EncryptedItem, CoreError>`
  - `pub fn tombstone(id: Uuid, hlc: Hlc, prev_hlc: Option<Hlc>) -> EncryptedItem` (`blob` et `wrapped_item_key` vides, `deleted = true`)
  - `pub fn decrypt_item(account_key: &SecretKey32, e: &EncryptedItem) -> Result<Item, CoreError>`
  - `pub fn reencrypt_item(old: &SecretKey32, new: &SecretKey32, e: &EncryptedItem, new_hlc: Hlc) -> Result<EncryptedItem, CoreError>` (révisé en Task 8 : une rotation produit une nouvelle version, nouvelle clé d'élément, `prev_hlc = Some(e.hlc)` ; `rewrap_item_key` supprimé)
  - AAD : `b"sanctum/v2/item" || id || hlc_encodé` pour le blob, `b"sanctum/v2/itemkey" || id` pour la clé.
    Lier le blob au `hlc` empêche de rejouer une ancienne version sous un nouvel horodatage.

- [ ] **Step 1: Tests qui échouent :**
  - `roundtrip_each_kind` : un élément de chaque `ItemKind`.
  - `blob_swapped_between_items_fails` / `blob_replayed_with_new_hlc_fails`.
  - `reencrypt_then_decrypt_with_new_key`.
  - `tombstone_has_no_content`.
  - `oversized_custom_icon_rejected`.
  - `decrypt_5000_items_fast` (`#[ignore]`) : 5 000 logins chiffrés, déchiffrement total en moins de 2 s
    (`Instant`).
- [ ] **Step 2:** FAIL.
- [ ] **Step 3:** Implémenter. Le contenu de l'élément est sérialisé en JSON (`serde_json`) avant `seal`.
- [ ] **Step 4:** PASS, y compris `cargo test --release -- --ignored decrypt_5000_items_fast`.
- [ ] **Step 5:** Commit `feat(core): vault item model and per-item envelope`.

### Task 7: Horloge HLC (`sync/hlc.rs`)

**Files:** Modify `crates/core/src/sync/hlc.rs` · Test `crates/core/tests/hlc.rs`

**Interfaces:**
- Produces:
  - `pub const MAX_DRIFT_MS: u64 = 86_400_000;`
  - `pub struct HlcClock` : `new(device: DeviceId)`, `restore(device, last: Hlc)`, `last(&self) -> Hlc`,
    `tick(&mut self, now_ms: u64) -> Hlc`,
    `observe(&mut self, remote: &Hlc, now_ms: u64) -> Result<(), CoreError::Malformed>` : renvoie une erreur
    « clock skew » sans avancer l'horloge si `remote.wall_ms > now_ms + MAX_DRIFT_MS`.

- [ ] **Step 1: Tests qui échouent :**
  - `tick_is_strictly_monotonic` (y compris quand `now_ms` recule de 10 s).
  - `observe_then_tick_is_after_remote`.
  - `equal_wall_ordered_by_counter_then_device`.
  - `far_future_remote_does_not_poison_clock` : `observe` d'une date en 2099 → `Err`, et le `tick` suivant
    garde `wall_ms ≈ now`.
- [ ] **Step 2:** FAIL.
- [ ] **Step 3:** Algorithme HLC standard (Kulkarni et al.) : `wall = max(last.wall, now)` ; le compteur
  s'incrémente si `wall` n'a pas changé, sinon il repart à 0.
- [ ] **Step 4:** PASS.
- [ ] **Step 5:** Commit `feat(core): hybrid logical clock`.

### Task 8: Fusion des modifications (`sync/merge.rs`)

**Files:** Create `crates/core/src/sync/{mod,merge}.rs` · Test `crates/core/tests/merge.rs`

**Interfaces:**
- Consumes: `EncryptedItem`, `Hlc`, `HlcClock`
- Produces:
  - `pub const HISTORY_CAP: usize = 20;`
  - `#[derive(Clone, PartialEq, Debug)] pub struct StoredItem { pub current: EncryptedItem, pub history: Vec<EncryptedItem> /*triée par hlc croissant*/, pub conflict: bool, pub local_seq: u64 }`
  - `pub trait ItemStore { fn get(&self, id: &Uuid) -> Option<StoredItem>; fn put(&mut self, item: StoredItem); fn next_seq(&mut self) -> u64; fn changed_since(&self, seq: u64) -> Vec<EncryptedItem>; }`
  - `pub struct MemoryStore` (implémentation de référence, `BTreeMap`)
  - `pub struct MergeReport { pub applied: Vec<Uuid>, pub ignored: Vec<Uuid>, pub conflicts: Vec<Uuid>, pub skewed: Vec<Uuid> }`
  - `pub fn apply_local(store: &mut impl ItemStore, e: EncryptedItem)`
  - `pub fn apply_remote(store: &mut impl ItemStore, clock: &mut HlcClock, incoming: Vec<EncryptedItem>, now_ms: u64) -> MergeReport`

- [ ] **Step 1: Tests qui échouent :**
  - `new_item_inserted` / `same_version_twice_is_ignored` (idempotence).
  - `newer_wins_older_goes_to_history`.
  - `older_remote_goes_to_history_not_current`.
  - `sequential_edit_is_not_conflict` : `remote.prev_hlc == local.hlc` → `conflict == false`.
  - `concurrent_edits_keep_both_and_flag_conflict` : deux éditions avec le même `prev_hlc` → le gagnant (`hlc` le
    plus grand) est l'élément courant, le perdant est dans l'historique, `conflict == true`.
  - `tombstone_newer_deletes` / `edit_newer_than_tombstone_resurrects`.
  - `history_capped_at_20_keeps_most_recent`.
  - `skewed_remote_is_stored_and_reported`.
  - proptest `merge_converges_in_any_order` : pour un ensemble de versions générées et deux permutations
    quelconques, les deux magasins ont les mêmes `(current, history, conflict)` pour chaque id (`local_seq` est
    ignoré).
- [ ] **Step 2:** FAIL.
- [ ] **Step 3: Implémenter.** Ensemble des versions connues d'un id = `{current} ∪ history ∪ {incoming}`,
  dédupliqué par `hlc`.
  - `current` = la version au `hlc` maximal ; `history` = les `HISTORY_CAP` suivantes, triées.
  - `conflict` = `current.prev_hlc != Some(hlc max de l'historique)` quand l'historique n'est pas vide.
  - Cette définition ne dépend que de l'ensemble des versions, d'où la convergence.
  - `local_seq` = `next_seq()` à chaque changement de `current`.
- [ ] **Step 4:** PASS.
- [ ] **Step 5:** Commit `feat(core): deterministic per-item merge with history and conflicts`.

### Task 9: Liste signée des appareils (`devices.rs`)

**Files:** Create `crates/core/src/devices.rs` · Test `crates/core/tests/devices.rs`

**Interfaces:**
- Consumes: `DeviceIdentity`, `DevicePublic`, `HybridSignature`, `Hlc`
- Produces:
  - `#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)] pub enum DeviceOp { Add { device: DevicePublic, name: String }, Revoke { device: DeviceId } }`
  - `#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)] pub struct SignedDeviceOp { pub account_id: Uuid, pub op: DeviceOp, pub hlc: Hlc, pub signer: DeviceId, pub sig: HybridSignature }`
  - `pub fn sign_op(identity: &DeviceIdentity, account_id: Uuid, op: DeviceOp, hlc: Hlc) -> SignedDeviceOp`
  - `pub struct DeviceList` :
    - `genesis(identity, account_id, name, hlc) -> (DeviceList, SignedDeviceOp)` : un `Add` auto-signé ;
      la genèse est fixée à la création.
    - `from_ops(account_id, genesis: DeviceId, ops: Vec<SignedDeviceOp>) -> DeviceList`
    - `insert(&mut self, op: SignedDeviceOp) -> Result<(), CoreError>` : vérifie la signature, le format et le
      `account_id`, puis stocke.
    - `is_authorized(&self, id: &DeviceId) -> bool`, `active(&self) -> Vec<(DevicePublic, String)>`,
      `ops(&self) -> &[SignedDeviceOp]`
  - Sémantique : les opérations valides sont rejouées par `hlc` croissant à partir de la genèse. Une opération
    compte seulement si son signataire est ajouté et non révoqué à ce moment-là. La révocation est définitive :
    un `Add` ultérieur du même `DeviceId` est ignoré (il faut une nouvelle identité). Le résultat ne dépend
    que de l'ensemble des opérations.

- [ ] **Step 1: Tests qui échouent :**
  - `genesis_device_authorized`.
  - `added_device_authorized` / `op_from_unknown_signer_ignored`.
  - `revoked_device_unauthorized_and_cannot_readd`.
  - `ops_signed_by_revoked_device_after_revocation_ignored`.
  - `mutual_revocation_is_deterministic` : A révoque B en h1, B révoque A en h2 > h1 → seul B est révoqué, quel que
    soit l'ordre d'insertion.
  - `wrong_account_id_rejected` / `bad_signature_rejected`.
  - proptest `insertion_order_irrelevant`.
- [ ] **Step 2:** FAIL.
- [ ] **Step 3:** Implémenter. Message signé = JSON canonique de `(account_id, op, hlc, signer)`.
- [ ] **Step 4:** PASS.
- [ ] **Step 5:** Commit `feat(core): signed device list with permanent revocation`.

### Task 10: Appairage par QR code (`pairing.rs`)

**Files:** Create `crates/core/src/pairing.rs` · Test `crates/core/tests/pairing.rs`

**Interfaces:**
- Consumes: `DeviceIdentity`, `hybrid_encapsulate`, `seal`/`open`, `UnlockedAccount`, `AccountBundle`,
  `DeviceList`, `sign_op`, `HlcClock`
- Produces:
  - `pub const OFFER_TTL_MS: u64 = 300_000;`
  - `#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)] pub struct PairingOffer { pub v: u8 /*=2*/, pub addr: String, pub inviter_fp: [u8;32], pub token: [u8;16], pub account_id: Uuid, pub expires_ms: u64 }`
    avec `to_uri(&self) -> String` (`sanctum://pair?d=<base64url(JSON)>`) et
    `pub fn parse_offer(uri: &str) -> Result<PairingOffer, CoreError>`
  - Messages : `JoinRequest { joiner: DevicePublic, joiner_name: String, mac: [u8;32] }`,
    `PairingChallenge { inviter: DevicePublic, ct: HybridCiphertext }`, `Welcome { sealed: Vec<u8> }` (tous
    `Serialize`/`Deserialize`).
  - Inviteur : `pub fn create_offer(id: &DeviceIdentity, addr: &str, account_id: Uuid, now_ms: u64) -> (PairingOffer, InviterState)` ;
    `InviterState::on_join(self, req: &JoinRequest, now_ms: u64) -> Result<(PairingChallenge, InviterAwaitingConfirm), CoreError>` ;
    `InviterAwaitingConfirm::sas(&self) -> String` (6 chiffres) ;
    `InviterAwaitingConfirm::confirm(self, inviter: &DeviceIdentity, acc: &UnlockedAccount, bundle: &AccountBundle, devices: &DeviceList, clock: &mut HlcClock, now_ms: u64) -> (Welcome, SignedDeviceOp)`
  - Arrivant : `pub fn join(id: &DeviceIdentity, name: &str, offer: &PairingOffer, now_ms: u64) -> Result<(JoinRequest, JoinerState), CoreError>` ;
    `JoinerState::on_challenge(self, ch: &PairingChallenge) -> Result<JoinerAwaitingWelcome, CoreError>` ;
    `JoinerAwaitingWelcome::sas(&self) -> String` ;
    `JoinerAwaitingWelcome::on_welcome(self, w: &Welcome) -> Result<JoinedAccount, CoreError>`
  - `pub struct JoinedAccount { pub bundle: AccountBundle, pub account_key: SecretKey32, pub device_ops: Vec<SignedDeviceOp> }`
  - Détails :
    - `transcript = SHA-256(offer || joiner_public || inviter_public)` ;
      `mac = HMAC-SHA-256(token, b"sanctum/v2/pair/join" || joiner_public)`.
    - Clé de session `k = hybrid_encapsulate(joiner, context = transcript)`.
    - `sas = u32 de hkdf32(k, b"sanctum/v2/pair/sas") mod 1_000_000`, sur 6 chiffres avec les zéros en tête.
    - `Welcome.sealed = seal(hkdf32(k, b"sanctum/v2/pair/welcome"), JSON(bundle, account_key, device_ops + nouvel Add), aad = transcript)`.

- [ ] **Step 1: Tests qui échouent :**
  - `full_pairing_happy_path` : les deux SAS sont égaux, l'arrivant obtient la même `account_key`, et la
    `DeviceList` reconstruite autorise l'arrivant.
  - `offer_uri_roundtrip`.
  - `expired_offer_rejected` (`PairingExpired`).
  - `wrong_token_mac_rejected` (`PairingMismatch`).
  - `substituted_inviter_rejected` : un `inviter` dont l'empreinte ≠ `inviter_fp` → `PairingMismatch`.
  - `offer_is_single_use` : un second `on_join` est impossible (l'état est consommé par `self`).
  - proptest `parse_offer_never_panics`.
- [ ] **Step 2:** FAIL.
- [ ] **Step 3:** Implémenter les machines à états. Chaque transition consomme `self`, ce qui rend l'offre à usage
  unique.
- [ ] **Step 4:** PASS.
- [ ] **Step 5:** Commit `feat(core): PQ-hybrid QR pairing with SAS`.

### Task 11: Import (`import/`)

**Files:** Create `crates/core/src/import/{mod,bitwarden,csv_formats,keepass,sanctum_v1}.rs`,
`crates/core/tests/fixtures/import/*` · Test `crates/core/tests/import.rs`

**Interfaces:**
- Produces:
  - `pub enum ImportFormat { BitwardenJson, BitwardenCsv, ChromeCsv /*Chrome et Edge*/, FirefoxCsv, OnePasswordCsv, KeePassXml, KeePassCsv }`
  - `pub struct ImportResult { pub items: Vec<Item> /*dossiers inclus, comme éléments Folder*/, pub warnings: Vec<String> }`
  - `pub fn import(format: ImportFormat, data: &[u8], now_ms: u64) -> Result<ImportResult, CoreError>`
  - `pub fn import_sanctum_v1(export_json: &[u8], password: &str, now_ms: u64) -> Result<ImportResult, CoreError>`

- [ ] **Step 1: Fixtures.** Un petit fichier réaliste par format (3 éléments, dont un avec virgule, guillemets,
  saut de ligne et accents, et un dans un sous-dossier pour les formats qui en ont). Ajouter un CSV avec BOM UTF-8
  et un avec fins de ligne CRLF.
  - Fixture v1 : un script Node `crates/core/tests/fixtures/gen-v1-export.mjs` importe
    `frontend/src/crypto/vault.js` (après `npm ci` dans `frontend/`) avec le mot de passe `correct horse v1`.
  - Le script produit `sanctum-v1-export.json` au format de `backend/src/routes/vault.js` (`GET /export` :
    `{version:1, user, kdfParams, protectedSymmetricKey, items}`).
  - Lire `prepareLogin`/`prepareRegistration` dans `vault.js` pour reprendre exactement le sel, le HKDF-SHA-256 aux
    sels `sanctum-v1-vault-key`/`sanctum-v1-auth-key` et le format `iv(12)||ciphertext` en base64 d'AES-256-GCM.
- [ ] **Step 2: Tests qui échouent :**
  - `each_format_imports_expected_items` : nom, identifiant, mot de passe, URI, notes, dossier.
  - `csv_with_bom_and_crlf`.
  - `bitwarden_folders_become_folder_items`.
  - `keepass_nested_groups`.
  - `sanctum_v1_roundtrip` / `sanctum_v1_wrong_password` (`WrongPassword`).
  - `unknown_columns_produce_warning_not_error`.
  - proptest `parsers_never_panic` : octets quelconques donnés à chaque format → `Ok` ou `Err`, sans panique.
- [ ] **Step 3:** FAIL, puis implémenter (`csv` pour les CSV, `quick-xml` pour KeePass, `aes-gcm` pour la v1).
  Les en-têtes de colonnes sont repérés par nom, pas par position.
- [ ] **Step 4:** PASS.
- [ ] **Step 5:** Commit `feat(core): importers (bitwarden, chrome, firefox, 1password, keepass, sanctum v1)`.

### Task 12: Générateur, score, aide HIBP (`generator.rs`)

**Files:** Create `crates/core/src/generator.rs`, `crates/core/src/wordlist/eff_large.txt` (7 776 mots, liste
large de l'EFF), `crates/core/src/wordlist/ATTRIBUTION.md` · Test `crates/core/tests/generator.rs`

**Interfaces:**
- Produces:
  - `pub struct PasswordOptions { pub length: usize /*8..=128*/, pub lower: bool, pub upper: bool, pub digits: bool, pub symbols: bool, pub avoid_ambiguous: bool }`
  - `pub fn generate_password(o: &PasswordOptions) -> Result<String, CoreError>` : au moins un caractère de chaque
    classe cochée ; tirage sans biais (rejet).
  - `pub struct PassphraseOptions { pub words: usize /*3..=20*/, pub separator: String, pub capitalize: bool, pub include_number: bool }`
  - `pub fn generate_passphrase(o: &PassphraseOptions) -> Result<String, CoreError>`
  - `pub fn score_password(p: &str) -> u8` (0 à 4, mêmes seuils que `scorePassword` de `frontend/src/crypto/vault.js`)
  - `pub fn hibp_prefix_suffix(password: &str) -> (String, String)` : SHA-1 en hexadécimal majuscule, découpé en
    5 + 35 caractères.
  - `pub fn hibp_count(response_body: &str, suffix: &str) -> u64` (analyse la réponse `SUFFIX:COUNT`).

- [ ] **Step 1: Tests qui échouent :**
  - `length_and_classes_respected` (sur 1 000 tirages).
  - `no_class_selected_is_error`.
  - `ambiguous_excluded` (`0 O o 1 l I |`).
  - `passphrase_word_count_and_separator`.
  - `hibp_prefix_of_password_is_5BAA6` (`"password"` donne le préfixe `"5BAA6"`).
  - `hibp_count_parses_and_ignores_padding_zero_rows`.
  - `score_matches_v1_examples` : tableau de cas repris du comportement v1.
- [ ] **Step 2:** FAIL, puis implémenter.
- [ ] **Step 3:** PASS.
- [ ] **Step 4:** Commit `feat(core): password/passphrase generator, strength, hibp helpers`.

### Task 13: Bindings WASM et test de parité (`crates/wasm`)

**Files:** Create `crates/wasm/Cargo.toml`, `crates/wasm/src/lib.rs`, `crates/wasm/tests/parity.mjs`,
`crates/core/tests/vectors.rs`, `tests/vectors/core-vectors.json` · Modify `.github/workflows/core.yml`

**Interfaces:**
- Consumes: toute l'API publique ci-dessus.
- Produces (JS, via `wasm-bindgen`) : une classe `Vault` qui garde les clés côté WASM (jamais exportées en clair
  vers JS) :
  - `Vault.create(password, kdfJson) -> Vault`, `Vault.unlock(password, bundleJson) -> Vault`, `bundle() -> string`
  - `encryptItem(itemJson, hlcJson, prevHlcJson?) -> string`, `decryptItem(encryptedJson) -> string`, `lock()`
  - Fonctions libres : `generatePassword(optsJson)`, `generatePassphrase(optsJson)`, `scorePassword(p)`,
    `hibpPrefixSuffix(p)`, `importData(format, bytes, nowMs)`, `importSanctumV1(bytes, password, nowMs)`,
    `parseOffer(uri)`.
  - Les erreurs JS sont `{ code: "WrongPassword" | ..., message }`.
  - L'appairage et la liste d'appareils sont exposés plus tard (étape 4, extension), seulement si nécessaire.

- [ ] **Step 1:** Test natif `vectors.rs` (feature `test-vectors`). Il écrit `tests/vectors/core-vectors.json` :
  Argon2id `KdfParams::MIN` avec sel fixe, `hkdf32`, `seal_with_nonce` avec nonce fixe, `DeviceIdentity::from_seed`
  → `public()` et `fingerprint_text()`, `hibp_prefix_suffix`. En CI, il vérifie que le fichier versionné est à jour
  (il échoue s'il diffère).
- [ ] **Step 2:** `parity.mjs` : charge le paquet `wasm-pack build crates/wasm --target nodejs`, recalcule chaque
  vecteur via des exports `#[cfg(feature = "test-vectors")]` et compare octet par octet. Il échoue tant que les
  bindings n'existent pas.
- [ ] **Step 3:** Implémenter les bindings et activer le backend JS de `getrandom` pour `wasm32`.
- [ ] **Step 4:** `wasm-pack build crates/wasm --target nodejs --features test-vectors && node crates/wasm/tests/parity.mjs`
  → `all vectors match`.
- [ ] **Step 5:** Ajouter le job `wasm` à la CI (build et parité) ; vérifier que la CI complète passe en local
  (`cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`).
- [ ] **Step 6:** Commit `feat(wasm): bindings and native/wasm parity vectors`.

### Task 14: Documentation du cœur

**Files:** Create `docs/security/crypto.md`, `crates/core/README.md`

- [ ] **Step 1:** `crypto.md` décrit la hiérarchie de clés, les formats d'enveloppe, chaque chaîne `info`/AAD, le
  combinateur KEM, le protocole d'appairage et la sémantique de fusion et de révocation. Les valeurs sont copiées
  depuis le code, et chaque section renvoie au test qui la vérifie.
- [ ] **Step 2:** Vérifier que chaque constante `sanctum/v2/...` du code apparaît dans `crypto.md`
  (`git grep -o 'sanctum/v2/[a-z/]*' crates/core/src | sort -u`, puis comparer).
- [ ] **Step 3:** Commit `docs: core cryptography specification`.

---

Hors de ce plan (plans suivants) : transport réseau et stockage SQLite (étape 2, serveur), mDNS et canal entre
pairs (étape 3), extension et passkeys WebAuthn (étape 4), Android (étape 5), publication (étape 6).
