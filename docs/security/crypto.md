# Sanctum v2 core cryptography

This document describes what `sanctum-core` (the Rust crate in `crates/core`)
and its JavaScript bindings (`crates/wasm`) do. It is written from the code. If
the two disagree, the code is right and this document has a bug.

**This code has had no independent security audit.** It uses published
primitives from third-party crates, some of them pre-1.0. The way they are put
together is this project's own design, and nobody outside the project has
reviewed it.

Besides the core library and the bindings there is one application, the
standalone desktop app (`crates/app`). There is no server, extension or sync
transport yet. Where this document says "the caller" or "the application", that
code carries obligations.

## Reading this document

Each section ends with the tests that check it, as `file::test_name`, relative
to `crates/core`. `tests/docs.rs` fails if a cited test or a `sanctum/v2/`
label stops existing. It cannot check the prose.

```text
cargo test -p sanctum-core
cargo test -p sanctum-core --features test-vectors   # also the cross-target vectors
```

Notation: `||` is concatenation. `uuid` is the 16 bytes of a UUID. `JSON(x)` is
compact `serde_json` output, fields in declaration order, binary fields as
URL-safe base64 without padding. HKDF is HKDF-SHA-512 (RFC 5869) with no salt
and a 32-byte output.

Everything here is about the v2 formats, which are the only ones the core
writes. It can also read exports of Sanctum v1, whose cryptography is different
and has a [section of its own](#sanctum-v1-import-read-only).

## Threat model

The assets are the vault contents and the keys that open them.

| Adversary | What the design intends | What it does not cover |
|---|---|---|
| A thief of the stored data, or a curious server | Item contents, names, URLs and folders are encrypted. Opening them needs the master password or the recovery code. | Password guessing offline, at the cost of one Argon2id run per guess. Metadata (see [Known limits](#known-limits)). |
| A malicious relay or server | It cannot forge, alter or delete items or device operations without the keys. Clients authenticate every record. | It can withhold, delay and replay. It can serve an old account bundle. |
| A thief of a locked or unlocked device, without the master password | Cannot change the device list. | An unlocked device gives the thief the vault, and the account key lets them forge items. |
| An attacker who saw the pairing QR code | Cannot make the new device accept their own key exchange. | If the user confirms without comparing the six digits, the attacker can receive the account key. |
| A phishing pairing offer | The new device rejects a vault that its owner's password does not open. | The attempt still costs the user a pairing. |
| Somebody who learned the master password | The user can rotate the device-list root, the password and the account key. | Everything the password opened until then, and any copy they kept. |
| A later quantum computer, on recorded pairing traffic | The key exchange also uses ML-KEM-768, and signatures also use ML-DSA-65. | Weaknesses in those schemes or in their implementations that are not known today. |

Out of scope: malware on a device while the vault is open, key loggers, a
hostile build of the application, side channels, and a weak master password.
The core has no password policy.

`crates/core` has `#![forbid(unsafe_code)]`, opens no network connection or
file, and reads no clock. Times are passed in by the caller. Public functions
return `CoreError` on bad input instead of panicking. The documented
exceptions are failures of the operating-system random generator and limits that
no realistic input reaches.

Tests: `tests/vault.rs::forged_tombstone_without_key_fails_verify`,
`tests/devices.rs::stolen_device_cannot_add_or_revoke`,
`tests/pairing.rs::forged_challenge_by_qr_holder_rejected`,
`tests/pairing.rs::phishing_offer_vault_rejected_by_password_check`.

## Key hierarchy

```mermaid
flowchart TD
    PW[master password] -->|Argon2id with salt| MK[master key]
    MK -->|HKDF wrap| WK[wrap key]
    MK -->|HKDF auth| AK[auth key]
    MK -->|HKDF devlist-root| RS[device-list root seed]
    RC[recovery code] -->|HKDF recovery| RWK[recovery wrap key]
    WK -->|seals| ACC[account key]
    RWK -->|seals| ACC
    ACC -->|seals| IK[item key, one per item version]
    IK -->|seals| BLOB[item blob]
    ACC -->|HKDF tombstone| TK[tombstone key]
    ACC -->|HKDF account-key-id| KID[account key id, public]
    TK -->|seals| TOMB[tombstone]
    RS --> ROOT[root identity: signs device operations]
    DS[device seed, random per device] --> DK[X25519, ML-KEM-768, Ed25519, ML-DSA-65]
```

| Key | How it is made | What it protects | Where it lives |
|---|---|---|---|
| Master password | chosen by the user | everything below it | the user's head; in memory while deriving |
| Master key | Argon2id(NFC(password), salt, params) | source of the three sub-keys | memory, only during a derivation |
| Wrap key | HKDF(master key, `sanctum/v2/wrap`) | the account key | memory, only during a call |
| Auth key | HKDF(master key, `sanctum/v2/auth`) | proves the password to a server | memory of an unlocked account; meant to be sent to the server |
| Device-list root seed | HKDF(master key, `sanctum/v2/devlist-root`) | membership of the device list | memory, only while signing; never stored |
| Recovery code | 32 random bytes | the account key (second wrap) | shown once; kept offline by the user |
| Recovery wrap key | HKDF(code bytes, `sanctum/v2/recovery`) | the account key | memory, only during a call |
| Account key | 32 random bytes | item keys and tombstones | wrapped in the account bundle; in memory when unlocked; given to a paired device |
| Item key | 32 random bytes, new at every encryption | one item blob | wrapped beside the blob |
| Tombstone key | HKDF(account key, `sanctum/v2/tombstone`) | authenticity of deletions | memory, derived when needed |
| Device seed | 32 random bytes | the four device key pairs | stored by the application, sealed under the account key |
| Backup key | HKDF(Argon2id(NFC(backup password), salt, params), `sanctum/v2/backup`) | one backup file | memory, only while writing or reading it |
| Pairing session key | hybrid key exchange | SAS and Welcome | memory, one pairing |

The **account bundle** is the stored, non-secret record: version (2),
`account_id`, `generation`, `account_key_id`, salt, KDF parameters, the wrapped
account key and, optionally, the recovery wrap. It is not signed. What is
authenticated, and by which wrap:

| Field | Password wrap | Recovery wrap |
|---|---|---|
| `account_id`, `account_key_id` | yes | yes |
| `generation` | yes | **no** |
| salt, KDF parameters | yes: another value derives another key | no |
| the recovery wrap itself, or its absence | no | - |

**`account_key_id`** is the first 16 bytes of HKDF(account key,
`sanctum/v2/account-key-id`). It is public. Opening either wrap checks that the
key inside has this identifier. Every operation on an unlocked account and a
bundle refuses the pair (`Malformed`) when the key in memory is not the one the
bundle names, so a device that missed a rotation cannot seal the old key again.

**`generation`** starts at 1. Every operation that makes a new bundle raises it
by one: `change_password`, `rotate_account_key`,
`change_password_and_rotate_key`, `add_recovery_key` and `recover`. Its greatest
value is 2^53 - 1, which a JavaScript number holds exactly. A value outside 1 to
2^53 - 1 is `Malformed`, and so is an operation on a bundle that is at the
maximum. Each of these operations except `recover` takes the current password
and opens the password wrap **before** it reads the generation, so a bundle whose
authenticated fields were altered never leads to a new bundle: an altered
`account_key_id` gives `Malformed`, because it no longer matches the unlocked
account, and any other altered field gives `WrongPassword`.
`add_recovery_key` needs the password for a second reason: a new generation means
that the password wrap has to be sealed again. For `recover`, see
[Recovery](#recovery).

**Rollback.** A client that keeps the last bundle it accepted compares each
received one with it (`compare_bundles`): older, same, newer, or a **fork**,
which is a different bundle of the same generation. It should refuse an older
bundle, ask the user about a fork, and adopt a newer one only after unlocking
it. A fork is not always an attack: two devices that change the account at the
same time make one. **A browser without saved state cannot detect a rollback.**
Whoever knows the master password can make a bundle of any generation.

The `auth_key` is only returned by the account functions, after the account
key has been unwrapped or created. That is an API convention: `derive_master_key`
and `hkdf32` are public.

The three sub-keys are independent HKDF outputs. A server that learns the
auth key cannot compute the wrap key from it, but it can use it to test
password guesses offline.

| Operation | Password | Salt | Account key | Recovery wrap |
|---|---|---|---|---|
| `change_password` | new | new | kept | kept |
| `rotate_account_key` | kept | kept | new | removed |
| `change_password_and_rotate_key` | new | new | new | removed |
| `add_recovery_key` | kept | kept | kept | new |
| `recover` | new | new | kept | kept |

### After a theft

Use `change_password_and_rotate_key`. It returns only the final bundle.
**Never replace it by `change_password` and `rotate_account_key` one after the
other, and never publish an intermediate bundle**: that bundle opens with the
new password to the old account key, or with the old password to the new one.
Whoever keeps a copy of it can serve it later.

After `rotate_account_key` alone, the current password still opens the bundles
from before the rotation, to the old account key. A server that kept one can
serve it to a client without saved state, which then works under the old key.

Tests: `src/kdf.rs::subkeys_use_the_documented_info_labels`,
`src/kdf.rs::full_derivation_chain_known_answer`,
`tests/account.rs::create_then_unlock`,
`tests/account.rs::wrapped_key_uses_documented_aad`,
`tests/account.rs::recovery_wrap_uses_documented_aad`,
`tests/account.rs::bundle_bound_to_account_id`,
`src/account.rs::account_key_id_known_answer`,
`tests/account.rs::a_changed_account_key_id_is_not_authentic`,
`tests/account.rs::a_stale_account_key_is_never_sealed_again`,
`tests/account.rs::every_operation_raises_the_generation_by_one`,
`tests/account.rs::a_changed_generation_is_not_authentic`,
`tests/account.rs::no_operation_builds_on_a_tampered_bundle`,
`tests/account.rs::a_generation_out_of_range_is_malformed_everywhere`,
`tests/account.rs::the_last_generation_unlocks_but_cannot_be_followed`,
`tests/account.rs::compare_bundles_tells_older_same_newer_and_fork`,
`tests/account.rs::change_password_and_rotate_key_changes_both_at_once`,
`tests/account.rs::change_password_keeps_account_key_and_old_password_fails`,
`tests/account.rs::rotate_clears_recovery_key`,
`tests/account.rs::devlist_root_follows_the_documented_derivation`.

## Password derivation (Argon2id)

The password is normalized to Unicode NFC, then Argon2id version 0x13 runs
with a 32-byte random salt and a 32-byte output.

| | memory (`m_kib`) | passes (`t`) | lanes (`p`) |
|---|---|---|---|
| Floor (`KdfParams::MIN`) | 65536 (64 MiB) | 3 | 1 |
| Desktop default (`KdfParams::DESKTOP`) | 262144 (256 MiB) | 3 | 4 |
| Ceiling (`KdfParams::MAX`) | 1048576 (1 GiB) | 10 | 16 |

For a v2 account, parameters outside the floor and ceiling are refused (`WeakKdfParams`) before
anything is derived. They come from stored data, so the floor stops a
downgrade and the ceiling stops a hostile header from exhausting a device. The
core does not calibrate parameters; the caller chooses them.

Tests: `tests/kdf.rs::floor_and_desktop_presets_have_the_documented_values`,
`tests/kdf.rs::rejects_params_below_floor`,
`tests/kdf.rs::rejects_params_above_ceiling`,
`tests/kdf.rs::nfc_and_nfd_passwords_derive_same_key`,
`tests/kdf.rs::argon2id_known_answer`,
`tests/kdf.rs::argon2id_known_answer_with_several_lanes`.

## Encryption envelope (AEAD)

Every encrypted blob in the v2 formats is XChaCha20-Poly1305 in this layout:

| Offset | Length | Content |
|---|---|---|
| 0 | 1 | format version, `0x02` |
| 1 | 1 | algorithm, `0x01` (XChaCha20-Poly1305) |
| 2 | 24 | nonce, random for every call |
| 26 | n | ciphertext, same length as the plaintext |
| 26 + n | 16 | Poly1305 tag |

The data the cipher authenticates is `0x02 || 0x01 || aad`. The caller's `aad`
is not stored: the reader must rebuild it. So the envelope cannot be moved to
another context, and its header cannot be changed.

A blob shorter than 42 bytes, or with another version or algorithm, is
`Malformed`. Any authentication failure is `Decrypt`, without saying why.
Nonces are 192 bits and random, so no counter is kept.

`aead::seal_with_nonce` exists only with the `test-vectors` Cargo feature.
**Never enable that feature in a shipped build**: a repeated nonce under one
key destroys both confidentiality and authenticity.

Tests: `tests/aead.rs::envelope_layout`,
`tests/aead.rs::header_is_authenticated`,
`tests/aead.rs::seal_with_nonce_matches_independent_vector`,
`tests/aead.rs::any_single_bit_flip_is_rejected`,
`tests/aead.rs::minimum_length_with_bad_tag_is_decrypt_not_malformed`,
`tests/aead.rs::two_seals_differ`.

## Labels and input layouts

Every domain-separation string of the v2 formats, with the exact input it is part of.
`sig_message(m)` means the signature prefix applied to `m` (first row of the
signature group).

### HKDF `info`

| Label | Input key material | `info` |
|---|---|---|
| `sanctum/v2/wrap` | master key | the label |
| `sanctum/v2/auth` | master key | the label |
| `sanctum/v2/devlist-root` | master key | the label |
| `sanctum/v2/recovery` | 32 recovery code bytes | the label |
| `sanctum/v2/tombstone` | account key | the label |
| `sanctum/v2/account-key-id` | account key | the label; the first 16 bytes are used, and public |
| `sanctum/v2/backup` | Argon2id output for the backup password | the label |
| `sanctum/v2/dev/x25519` | device (or root) seed | the label |
| `sanctum/v2/dev/mlkem-d` | device (or root) seed | the label |
| `sanctum/v2/dev/mlkem-z` | device (or root) seed | the label |
| `sanctum/v2/dev/ed25519` | device (or root) seed | the label |
| `sanctum/v2/dev/mldsa` | device (or root) seed | the label |
| `sanctum/v2/kem` | `ss_mlkem (32) \|\| ss_x25519 (32)` | `label \|\| mlkem_ct (1088) \|\| x25519_eph (32) \|\| recipient_x25519 (32) \|\| context` |
| `sanctum/v2/pair/sas` | pairing session key | the label |
| `sanctum/v2/pair/welcome` | pairing session key | the label |

### AEAD associated data

This is the caller's `aad`. What the cipher authenticates is `0x02 || 0x01 || aad`:
the two header bytes come first.

| Label | Used for | `aad` |
|---|---|---|
| `sanctum/v2/account` | password wrap of the account key | `label \|\| account_id (16) \|\| account_key_id (16) \|\| generation (u64 BE)` (58 bytes) |
| `sanctum/v2/account-recovery` | recovery wrap of the account key | `label \|\| account_id (16) \|\| account_key_id (16)` (59 bytes) |
| `sanctum/v2/itemkey` | wrapped item key | `label \|\| item_id` (34 bytes) |
| `sanctum/v2/item` | item blob and tombstone | `label \|\| item_id \|\| hlc (28) \|\| prev \|\| merged \|\| deleted` |
| `sanctum/v2/device-seed` | device seed at rest | `label \|\| account_id (16) \|\| device_id (16)` (54 bytes) |

`prev` is `0x00`, or `0x01 || prev_hlc (28)`. `merged` is a count byte (0 to 20)
followed by that many 28-byte `hlc`s. `deleted` is `0x00` or `0x01`. The total
is 62 bytes, or 90 with a previous version, plus 28 per merged entry. The
Welcome of a pairing uses the 32-byte transcript as its `aad`, with no label. A
[backup](#backup-files) uses its header, with no label either.

An `hlc` in binary is `wall_ms` (u64 big-endian) `|| counter` (u32 big-endian)
`|| device_id` (16).

### MAC, signature and hash prefixes

| Label | Kind | Input |
|---|---|---|
| `sanctum/v2/sig` | signature prefix, on **every** signature | `sig_message(m) = label \|\| m`, signed by Ed25519 and by ML-DSA-65 |
| `sanctum/v2/devop` | device operation | `sig_message(label \|\| JSON([account_id, list_id, op, hlc, signer]))` |
| `sanctum/v2/pair/challenge` | pairing challenge | `sig_message(label \|\| transcript (32) \|\| x25519_eph (32) \|\| mlkem_ct (1088))` |
| `sanctum/v2/pair/root` | device-list root, for one pairing | `sig_message(label \|\| transcript (32) \|\| list_id (16) \|\| fingerprint(pinned_root) (32))` |
| `sanctum/v2/pair/join` | HMAC-SHA-256 keyed with the 16-byte token | `label \|\| JSON(joiner_public) \|\| name_len (u32 BE) \|\| name` |
| `sanctum/v2/devpub` | SHA-256, device fingerprint | `label \|\| x25519 (32) \|\| mlkem768_ek (1184) \|\| ed25519 (32) \|\| mldsa65_vk (1952)` |

In `JSON([...])`, `list_id` is base64url text; in `sanctum/v2/pair/root` it is
its 16 bytes.

The rows are pinned by the tests below and by those in the sections that follow.

Tests: `src/account.rs::recovery_wrap_key_known_answer`,
`tests/identity.rs::public_keys_follow_the_documented_derivation`,
`tests/identity.rs::id_and_fingerprint_come_from_the_canonical_encoding`,
`tests/identity.rs::kem_combiner_matches_the_documented_construction`,
`tests/vault.rs::envelope_follows_the_documented_aad_layout`,
`tests/vault.rs::tombstone_follows_the_documented_layout`,
`tests/vault.rs::hlc_bytes_are_big_endian_wall_counter_device`,
`src/devices.rs::signed_message_layout_is_pinned`,
`tests/pairing.rs::join_request_carries_the_documented_mac`,
`tests/vectors.rs::committed_vectors_are_up_to_date`.

## Device identity, hybrid signatures and key exchange

A device holds one random 32-byte seed. Four key pairs are derived from it on
demand, with the five device labels above: X25519 and ML-KEM-768 for key
exchange, Ed25519 and ML-DSA-65 for signatures. The ML-KEM seed is `d || z`.

The device identifier is the first 16 bytes of the fingerprint.

**At rest**, `seal_device_seed` seals the seed under the account key, bound to the
account and to the device identifier, which the application stores beside it.
Opening it checks that the seed gives that identifier. The account key survives a
password change and a recovery, so the sealed seed does too. After an account-key
rotation it has to be sealed again.

**Signatures.** A `HybridSignature` holds an Ed25519 signature (64 bytes) and
an ML-DSA-65 signature (3309 bytes) of the same `sig_message`. ML-DSA uses the
deterministic variant with an empty context string. Ed25519 is verified with
`verify_strict`. Verification succeeds only if both succeed.

**Key exchange.** The sender draws an ephemeral X25519 key and runs ML-KEM-768
encapsulation. Both shared secrets go through HKDF with the `sanctum/v2/kem`
layout above, which binds both ciphertexts, the recipient's X25519 key and a
caller context. The construction is in the spirit of X-Wing, but it is **not**
X-Wing and has no security proof of its own here.

An all-zero X25519 shared secret (a small-order point) is refused on both
sides. ML-KEM uses implicit rejection: a tampered ML-KEM ciphertext gives an
unrelated key, not an error. The AEAD that uses the key detects it.

A public key record from outside is untrusted. `DevicePublic::validate` checks
lengths, the FIPS 203 encapsulation-key check, and that the Ed25519 key is a
curve point.

Tests: `tests/identity.rs::both_halves_are_required`,
`tests/identity.rs::tampered_ed25519_half_fails`,
`tests/identity.rs::tampered_mldsa_half_fails`,
`tests/identity.rs::encapsulate_rejects_a_low_order_x25519_key`,
`tests/identity.rs::decapsulate_rejects_a_low_order_ephemeral_key`,
`tests/identity.rs::tampered_kem_ciphertext_gives_different_key_or_error`,
`tests/identity.rs::validate_rejects_an_invalid_mlkem_key`,
`tests/account.rs::device_seed_follows_the_documented_layout`,
`tests/account.rs::device_seed_is_bound_to_its_account_and_device`.

## Items, tombstones and rotation

Each encryption of an item draws a fresh item key:

```text
wrapped_item_key = seal(account_key, item_key, aad = "sanctum/v2/itemkey" || id)
blob             = seal(item_key, JSON(item), aad = "sanctum/v2/item" || id || hlc || prev || merged || deleted)
```

The stored record is
`{id, hlc, prev_hlc, merged, deleted, wrapped_item_key, blob}`. The bindings
mean that a blob or key cannot be moved to another item, an old version cannot
be relabelled with a new timestamp, the lineage (`prev_hlc` and `merged`)
cannot be rewritten, and the `deleted` flag cannot be flipped. The item's own
`id` inside the plaintext must match the envelope.

A folder is an item with a name and no data of its own. `folder_id` is the only
parent link, for folders as for every other item.

**Size.** `JSON(item)` is at most 16 MiB. `encrypt_item` refuses a larger item,
and `decrypt_item` and `verify_item` refuse a blob over 16 MiB + 42 bytes before
opening it. An importer that meets a larger item skips it with a warning, and
moves what a skipped folder holds to that folder's parent.

The records are authenticated with the account key, **not signed by a
device**. Anyone who holds the account key can write any item or deletion.

**Lineage.** `prev_hlc` is the version this one was made from. It must be older
than the version itself; if not, writing is refused as `Malformed`, and so is
reading, once the record has authenticated (a forgery is still `Decrypt`).
`merged` lists the
other versions it knowingly resolves (see
[Merge](#merge-conflicts-and-clock-skew)); it is empty for an ordinary edit. It
must be strictly ascending, hold at most 20 entries, and each entry must be
older than the version itself and differ from `prev_hlc`. Any other list is
`Malformed`, when writing and when reading, before authentication. The field is
always present in JSON.

**Tombstones.** A deletion is a record with `deleted = true`, an empty
`wrapped_item_key`, and a blob that seals an empty plaintext under
HKDF(account key, `sanctum/v2/tombstone`). A server without the account key
cannot delete items.

**Unknown fields.** Reading an item refuses any field the model does not have,
so an older version of the software cannot silently drop newer data. It refuses
the whole item instead.

**Rotation.** `reencrypt_item` writes a *new version* under the new account
key: new item key, new blob, a newer `hlc`, `prev_hlc` set to the old one.
Tombstones are replaced the same way. Old item keys are not carried over. The
new version has an empty `merged` list, so a pending conflict stays visible
wherever the losing version is stored. Stored history versions are not
rewritten, and rotating is the caller's loop over the items: the core has no
"rotate the whole vault" function.

**Before rotating, a device should synchronize fully and settle every
conflict.** Versions sealed under the old key no longer verify under the new one.
A device that had not received some of them never will: either it does not learn
that an edit was lost, or it sees a gap and shows a conflict that no delivery can
clear. The core does not check this; the application has to. If a device was
stolen, do not let this delay the rotation for long: until it is done, the stolen
key still works.

**An item may be impossible to rotate** (see the maximum timestamp in
[Merge](#merge-conflicts-and-clock-skew)). `reencrypt_item` then returns
`Malformed`. The caller's loop has to handle errors item by item instead of
stopping, or one such item blocks the rotation of the whole vault.

Tests: `tests/vault.rs::a_folder_has_one_parent_link`,
`tests/vault.rs::the_largest_item_is_16_mib_of_json`,
`tests/vault.rs::a_blob_over_the_limit_is_refused_before_it_is_opened`,
`tests/import.rs::an_item_too_large_to_be_saved_is_skipped_with_a_warning`,
`tests/import.rs::what_a_skipped_folder_holds_moves_to_its_parent`,
`tests/vault.rs::blob_swapped_between_items_fails`,
`tests/vault.rs::blob_replayed_with_new_hlc_fails`,
`tests/vault.rs::tampered_prev_hlc_fails_decrypt`,
`tests/vault.rs::tampered_merged_fails_decrypt`,
`tests/vault.rs::an_invalid_merged_list_is_malformed`,
`tests/vault.rs::a_version_must_be_newer_than_the_one_it_follows`,
`tests/vault.rs::merged_is_always_written_and_required_in_json`,
`tests/vault.rs::flipped_deleted_flag_fails`,
`tests/vault.rs::envelope_id_must_match_inner_item_id`,
`tests/vault.rs::every_encryption_uses_a_fresh_item_key_and_nonce`,
`tests/vault.rs::genuine_tombstone_cannot_be_moved_or_replayed`,
`tests/vault.rs::reencrypt_must_produce_a_newer_version`,
`tests/vault.rs::reencrypting_a_forged_tombstone_fails`,
`tests/merge.rs::rotation_keeps_a_pending_conflict_visible`,
`tests/vault.rs::unknown_item_fields_are_refused`.

## Merge, conflicts and clock skew

Items merge one by one. The result depends only on the **set** of versions
seen, not on their order.

- A version is identified by its `hlc`. Seeing it twice changes nothing.
- The greatest `hlc` is the current version. `hlc` orders by wall time, then
  counter, then device id.
- The 20 versions before it are kept as history. Older ones are dropped.
- A deletion is a version like any other. A later edit brings the item back.
- `conflict` is set when some version of the history cannot be reached from the
  current one by following `prev_hlc` and `merged` through the stored versions.
- Two different records with one `hlc` should not occur. If they do, the one
  with the greater JSON serialization wins on every device.

A client must use `apply_remote_verified`, which authenticates each record and
rejects the rest. `apply_remote` is meant for a relay that has no key. It only
refuses, as `MergeReport::rejected`, a record whose `merged` list has more than
20 entries. **The relay must also bound the size of a record and the number of
records in a batch**, before it parses them: the core does not.

**Clocks.** Each device keeps a hybrid logical clock. It does not move for a
received timestamp more than one day (86,400,000 ms) ahead of local time. Such
a record is still merged and reported in `MergeReport::skewed`. `edit_hlc`
stamps an edit above the version it replaces, even a skewed one, with one
exception.

**The maximum timestamp.** Nothing is above the wall time and counter
`(2^64 - 1, 2^32 - 1)` except the same with a greater device id. If a version
carries it, a device whose id is not greater can no longer edit, delete, resolve
or rotate the item: writing is refused as `Malformed`. Only a holder of the
account key can make such a version, so this takes a broken or hostile device.
There is no cap against it. The content can still be decrypted: the caller has to
copy it to an item with a new id and hide the old one, which it cannot delete.

**Conflicts.** The flag means that the author of the current version never saw
one of the versions in the history, however many edits came after it.

- **Resolving.** An ordinary edit does not clear the flag. Resolving means writing
  a version (or a deletion) with `prev_hlc` set to the current version and
  `merged` set to `unresolved_heads`: the last edit of each unseen line. The
  application has to show those versions to the user first.
- **Gaps.** A link to a version that is not stored leads nowhere. A missing
  version therefore reads as a conflict until it arrives. This errs on the side
  of telling the user, and it means that the sync layer has to send the versions
  a device missed, not only the current one. After an account-key rotation the
  missing versions no longer verify, so such a flag stays until it is resolved
  or the versions behind the gap leave the history.
- **The 20-version cap.** Dropping old versions never creates a conflict, because
  every version is newer than those it follows: whatever links the current
  version to a kept one is kept too. `edit_hlc` stamps edits in that order, even
  over a skewed version, and a record that breaks it is `Malformed`, so a client
  rejects it.
- **What is still missed.** Once 20 newer versions have pushed an unseen edit out
  of the history, it is gone and the flag no longer reports it. An edit that
  arrives when it is already older than a full history is not kept, and is
  listed in `MergeReport::dropped`, so that the application can tell the user.
  The same list also holds harmless records: ancestors of kept versions, and
  versions that were stored once, left the history and are delivered again. The
  store does not remember those, so it cannot tell the cases apart.

The stored state does not depend on the order of delivery, but **the report
does**. An old edit that arrives first is `applied`, and nothing is reported when
later versions push it out.

On the unverified relay path links can be forged, to newer versions or into
cycles. The search still ends, the result is still the same in any order, and
only the relay's own flag is affected.

Authentication does not prove freshness. A relay can replay an old genuine
record; it goes to the history of a device that already has newer ones, but a
device that has none takes it as current.

Tests: `tests/merge.rs::merge_converges_in_any_order`,
`tests/merge.rs::concurrent_edits_keep_both_and_flag_conflict`,
`tests/merge.rs::an_edit_outrun_by_two_sequential_edits_is_a_conflict`,
`tests/merge.rs::an_ordinary_edit_does_not_clear_a_conflict`,
`tests/merge.rs::naming_the_unresolved_heads_always_clears_the_conflict`,
`tests/merge.rs::unresolved_heads_match_their_definition`,
`tests/merge.rs::forged_cycles_terminate_and_can_be_resolved`,
`tests/merge.rs::dropping_old_versions_never_creates_a_conflict`,
`tests/merge.rs::edits_over_a_skewed_version_overflow_the_history_without_a_conflict`,
`tests/merge.rs::a_version_older_than_the_one_it_follows_never_reaches_a_client`,
`tests/merge.rs::the_relay_merges_versions_that_follow_newer_ones_in_any_order`,
`tests/merge.rs::an_unseen_edit_pushed_out_of_the_history_is_no_longer_reported`,
`tests/merge.rs::an_edit_older_than_the_whole_history_is_reported_as_dropped`,
`tests/merge.rs::a_version_delivered_again_after_leaving_the_history_is_dropped_too`,
`tests/merge.rs::the_relay_refuses_a_merged_list_over_the_cap`,
`tests/merge.rs::an_item_at_the_maximum_timestamp_can_only_be_copied`,
`tests/merge.rs::late_arrival_of_the_missing_version_clears_the_conflict`,
`tests/merge.rs::history_cap_is_twenty`,
`tests/merge.rs::same_hlc_different_content_converges`,
`tests/merge.rs::forged_tombstone_is_rejected_by_verified_merge`,
`tests/merge.rs::skewed_remote_is_stored_and_reported`,
`tests/merge.rs::edit_on_top_of_skewed_version_wins`,
`tests/hlc.rs::far_future_remote_does_not_poison_clock`.

## Device list

The device list is an append-only set of operations: `Add` a device, `Revoke`
an id, `RotateRoot`. Only a **root identity** can sign them. The root is derived
from the master password (and salt), with the same hybrid key types as a
device. Unlocking the vault does not give it: the user types the password
again, the operation is signed, and the root is dropped.

**The pinned root.** A list starts from a root public key that the device
already trusts: from creating the account, or from inside a pairing Welcome.
It must never be taken from a relay alone.

**`list_id`.** 16 random bytes drawn at genesis and signed into every
operation. A list that is started again, even under the same root, refuses the
old operations. `account_id` is signed too.

**The root chain.** The chain is the pinned root followed by each
`RotateRoot`'s `new_root`. Its tip is the current root. A rotation that would
bring back an earlier root is refused.

**Forks.** A root signs at most one `RotateRoot`. Two different ones mean two
holders of that root. The list becomes `Compromised`: nobody is authorized and
nothing can change. The user starts a new list. Two devices rotating at the
same time also cause this.

**Membership.** A `RotateRoot` carries a snapshot of members and revoked ids.

```text
revoked = every Revoke signed by any root of the chain
        ∪ the revoked ids of every snapshot of the chain
members = (snapshot of the latest rotation ∪ Adds by the current root) − revoked
```

So authorizing is limited to the current root's epoch, and **revocation is
permanent**: a revoked id never returns, and a revoke signed by a retired root
still counts. Whoever holds an old root can only remove devices or force the
`Compromised` state. Timestamps decide nothing about authority.

**Order of checks** on insertion: account and list, then whether the signer is
in the chain (else `Unauthorized`, nothing else is examined), then exact
duplicate, signature, format, cycle and capacity. `DeviceList::from_ops`
applies a batch until nothing more applies, so order does not matter.

**Capacity.** The limits fail closed.

| Limit | Value | Beyond it |
|---|---|---|
| Stored operations | 4096 | `add` is refused and the list stays usable; `revoke`, `rotate_root` and `insert` store one more, and the list becomes `Compromised` |
| Members, and revoked ids, per snapshot | 1024 each | `RotateRoot` is refused; start a new list |
| Device name | 1 to 64 characters, with the characters that [pairing](#pairing) refuses excluded | refused, by the author (`genesis`, `add`) and by every reader |

Revoked ids accumulate for the life of a list. The core does not limit the
byte size of an operation or of a batch: the sync layer has to.

**Password change.** It changes the salt, so it changes the root. The caller
must then call `rotate_root` with the old and new roots, on one device. The
core does not do this for you.

**What revocation does not do.** The merge does not check item records against
the device list. A revoked device keeps its copy of the account key, so until
that key is rotated it can still produce records that verify. Two things
outside the merge keep its later edits out:

- the account-key rotation that **must** follow every revocation: records sealed
  under the old key are then rejected;
- the server, which must refuse the revoked device.

The core enforces neither: the application and the server have to. After a
theft: revoke, call `change_password_and_rotate_key`, rotate the root with the
roots of the old and the new password, and re-encrypt the items.

Tests: `tests/devices.rs::bad_names_are_refused_by_every_way_in`,
`tests/devices.rs::a_list_its_author_accepts_is_accepted_by_every_reader`,
`tests/devices.rs::op_signed_by_device_key_is_unauthorized`,
`tests/devices.rs::hlc_decides_nothing_about_authority`,
`tests/devices.rs::operations_of_another_list_are_refused`,
`tests/devices.rs::forked_root_marks_compromised`,
`tests/devices.rs::adds_by_a_retired_root_are_ignored_after_rotation`,
`tests/devices.rs::a_retired_root_can_still_revoke_and_only_revoke`,
`tests/devices.rs::revocations_survive_every_rotation_of_a_long_chain`,
`tests/devices.rs::device_list_over_the_real_limit_is_compromised`,
`src/devices.rs::the_limits_have_their_documented_values`,
`src/devices.rs::the_helpers_at_the_limit_never_freeze_a_revocation`,
`src/devices.rs::the_checks_run_in_order_account_list_chain_signature_format`,
`tests/devices.rs::insertion_order_irrelevant`,
`tests/devices.rs::changing_the_master_password_rotates_the_root`,
`tests/merge.rs::a_record_sealed_under_the_old_key_is_rejected_after_rotation`.

## Pairing

An existing device (the inviter) shows a QR code. The new device (the joiner)
scans it. All other messages may cross a hostile network.

```mermaid
sequenceDiagram
    participant U as User
    participant I as Inviter
    participant J as Joiner
    I->>J: QR code: offer (address, inviter fingerprint, token, account id, expiry)
    J->>I: JoinRequest (joiner public keys, name, HMAC with token)
    Note over I: check expiry, name, keys, MAC, then encapsulate and sign
    I->>J: PairingChallenge (inviter public keys, KEM ciphertext, signature)
    Note over J: check fingerprint and signature, then decapsulate
    I-->>U: shows six digits and the device name
    J-->>U: shows six digits
    U->>I: compares, confirms, types the master password
    Note over I: derive the root, sign the Add with it
    Note over I: sign transcript, list id and pinned root with the root
    Note over I: seal the Welcome
    U->>J: confirms the code
    I->>J: Welcome (bundle, account key, list id, pinned root, device operations, root signature)
    U->>J: types the master password
    Note over J: open, rebuild the list, check that both devices are in it
    Note over J: unlock the bundle, compare the account key
    Note over J: derive the root, compare it with the current root of the list
    Note over J: verify the root signature, then accept
```

The offer is `sanctum://pair?d=<base64url(JSON)>`, format version 2, at most
4096 bytes, valid for 300,000 ms (5 minutes), expiry included.

```text
transcript = SHA-256(JSON(offer) || JSON(joiner_public) || name_len || name || JSON(inviter_public))
k          = hybrid key exchange to the joiner, context = transcript
signature  = inviter signs "sanctum/v2/pair/challenge" || transcript || x25519_eph || mlkem_ct
root_sig   = root signs "sanctum/v2/pair/root" || transcript || list_id || fingerprint(pinned_root)
sas        = u32be(first 4 bytes of HKDF(k, "sanctum/v2/pair/sas")) mod 1000000, six digits
welcome    = seal(HKDF(k, "sanctum/v2/pair/welcome"), JSON(content), aad = transcript)
```

What each side relies on:

- The inviter accepts a request because its MAC shows the sender saw the QR
  code. Other people may have seen it too.
- The joiner accepts a challenge because the inviter's keys match the
  fingerprint in the QR code and the signature covers this exact request.
- The joiner accepts the Welcome only if all of this holds: the rebuilt device
  list authorizes the inviter and the joiner, with the very keys it sent; the
  master password typed on it unlocks the delivered bundle to the delivered
  account key; that password derives the list's **current** root; and that root
  signed this transcript, the list id and the pinned root. The bundle's KDF
  parameters are bounds-checked first.

**Why the root signs.** After a password change the current root is no longer the
pinned one, so the joiner cannot derive the pinned root. Checking only that the
current root is the user's would not be safe: a stolen device that is still
trusted could pin a root of its own, sign a `RotateRoot` from it to the user's
public root, and put an extra device in the snapshot. It does not have the
master password, so it cannot make `root_sig`. A signature it saw in an earlier
pairing covers another transcript.

After a password change, the list's root has to be rotated before a device can
be paired. `confirm` refuses an unlocked account whose key is not the one of the
bundle.

The joiner's device name is 1 to 64 characters. Control characters,
bidirectional controls, most invisible characters and line separators are
refused. The device list applies the same rule to every name.

Each state is consumed by its next step, so an offer is used once, even by a
request that fails. A mistyped password on the joiner also ends the pairing.

### What the user has to do

1. **Show the QR code only to the new device.** Anyone who reads it can send a
   request until it is used or expires.
2. **Confirm on the inviter only when the new device in your hands shows the
   same six digits.** If it shows nothing or other digits, do not confirm. This
   is what stops somebody who saw the QR code and raced you. The core cannot
   do the comparison, and the application must not skip it or blur it.
3. Check the device name shown by the inviter.
4. Type the master password on the new device only during a pairing you
   started yourself.

The six digits are not a secret and not an authenticator on their own. They
only tell two sessions apart.

The messages other than the Welcome are not encrypted: device public keys and
names are visible on the network. The join request and challenge do not reveal
the token or any secret.

Tests: `tests/pairing.rs::full_pairing_happy_path`,
`tests/pairing.rs::every_field_of_the_offer_is_in_the_transcript`,
`tests/pairing.rs::substituted_inviter_rejected`,
`tests/pairing.rs::a_challenge_for_another_request_is_rejected`,
`tests/pairing.rs::a_tampered_key_exchange_is_rejected_before_any_code_is_shown`,
`tests/pairing.rs::offer_is_single_use`,
`tests/pairing.rs::expired_offer_rejected`,
`tests/pairing.rs::renamed_joiner_detected`,
`tests/pairing.rs::bad_names_are_refused_on_both_sides`,
`src/devices.rs::the_name_check_lists_what_it_refuses`,
`tests/pairing.rs::the_sas_is_the_documented_one_for_many_sessions`,
`tests/pairing.rs::a_welcome_in_the_documented_format_is_accepted`,
`tests/pairing.rs::a_wrong_password_is_wrong_password`,
`tests/pairing.rs::a_welcome_with_the_users_bundle_but_another_key_or_root_is_a_mismatch`,
`tests/pairing.rs::pairing_works_after_password_changes`,
`tests/pairing.rs::pairing_works_after_an_account_key_rotation`,
`tests/pairing.rs::pairing_works_after_password_and_key_changes_together`,
`tests/pairing.rs::a_forged_pin_that_hands_over_to_the_users_root_is_rejected`,
`tests/pairing.rs::a_root_signature_from_another_pairing_does_not_verify`,
`tests/pairing.rs::the_root_signature_covers_the_transcript_the_list_and_the_pin`,
`tests/pairing.rs::a_joiner_revoked_in_the_list_is_a_mismatch`,
`tests/pairing.rs::confirm_refuses_an_account_that_is_out_of_date`,
`tests/pairing.rs::the_bundles_kdf_parameters_are_checked_before_deriving_anything`.

## Recovery

`add_recovery_key` takes the current master password, draws 32 random bytes and
returns them once, as 52 Crockford
base32 characters in 13 groups of 4. The account key is sealed a second time
under HKDF(code bytes, `sanctum/v2/recovery`). The code has 256 bits of
entropy, so no Argon2id is applied to it.

`recover` takes the code and a new password. It keeps the account key and the
recovery code, and draws a new salt. Because the salt changes, the device-list
root changes, and no old root can sign the hand-over: **the device list is not
carried over**. Start a new one and pair the devices again.

**The generation is not authenticated during a recovery.** The recovery wrap can
only be sealed with the recovery code, which nobody keeps, so it cannot follow
the generation. Whoever stores the bundle can choose the number that `recover`
reads, and so the generation of the recovered bundle (one more). `account_id` and
`account_key_id` are authenticated.

Without a limit, a hostile server could push that number to the maximum, and
every later password change or key rotation would be refused for good. So
`recover` takes `known_generation`, the last generation the client trusts (0 when
it has none), and accepts only

```text
known_generation <= generation <= known_generation + 2^32
```

Anything else is `UntrustedGeneration`, which is not the error of a wrong code: it
means a rollback, or a number the server made up. It is checked before the code.
At least two million jumps of that size fit below 2^53 - 1. An account whose
generation really is that high can still be recovered: the caller passes a
generation that the user or another device vouches for. Without a known
generation, a rollback cannot be noticed here either.

Calling `add_recovery_key` again replaces the code in the bundle. An older
bundle still opens with the older code. `change_password` keeps the code valid.
`rotate_account_key` and `change_password_and_rotate_key` remove it; issue a new
one.

Whoever has the code and the bundle has the account key.

Tests: `src/account.rs::code_known_answers`,
`src/account.rs::code_decoding_is_strict`,
`src/account.rs::recovery_wrap_key_known_answer`,
`tests/account.rs::recover_sets_new_password`,
`tests/account.rs::recovery_wrap_is_bound_to_account_id`,
`tests/account.rs::recovery_reads_an_unauthenticated_generation`,
`tests/account.rs::recovery_refuses_a_generation_that_jumps_too_far`,
`tests/account.rs::recovery_refuses_a_rollback`,
`tests/account.rs::the_account_stays_usable_after_the_highest_accepted_recovery`,
`tests/account.rs::add_recovery_key_needs_the_password`,
`tests/account.rs::change_password_keeps_recovery_key_valid`,
`tests/account.rs::rotate_clears_recovery_key`,
`tests/devices.rs::recovery_starts_a_new_device_list`.

## Backup files

A backup holds every item of a vault in one JSON file. Its password is its own,
not the master password, and nothing else is needed to read it.

```text
encrypted = {"format": "sanctum-backup", "version": 1, "encrypted": true, "salt", "kdf", "data"}
plain     = {"format": "sanctum-backup", "version": 1, "encrypted": false, "items": [item, ...]}

key  = HKDF(Argon2id(NFC(password), salt, kdf), "sanctum/v2/backup")
data = seal(key, JSON(plain), aad)
aad  = "sanctum-backup" || version (u32 BE) || salt (32) || m_kib || t || p     (u32 BE each)
```

The salt is new for every file. The KDF parameters have the floor and the ceiling
of an account, checked before anything is derived. A wrong password and an altered
file both give `WrongPassword`.

**The plain form protects nothing**: whoever has the file reads every secret, and
can change it unnoticed.

The limits of the imports apply when writing and when reading: 64 MiB for the
file, 100,000 items, 256 URLs, custom fields or old passwords in one item, 16 MiB
for an item. Writing fails rather than make a file that could not be read. Item ids
are kept, and must be present and different. A backup is read whole or not at all.
Another `version` is refused, with an error that names it. Before parsing, the
reader counts the values and the nesting (at most 5 levels), because a small file
could otherwise take gigabytes of memory.

A backup does not hold deleted items, the history of the items, the device list,
the device seed or any key of the account. It does not prove when it was made: an
old one is as valid as a new one.

Tests: `tests/backup.rs::both_forms_keep_every_item_and_id`,
`tests/backup.rs::an_encrypted_backup_follows_the_documented_layout`,
`tests/backup.rs::every_field_of_the_header_is_authenticated`,
`tests/backup.rs::an_encrypted_backup_asks_for_its_password`,
`tests/backup.rs::kdf_parameters_are_checked_before_anything_is_derived`,
`tests/backup.rs::the_import_limits_apply_to_reading_and_writing`,
`tests/backup.rs::too_many_items_or_values_are_refused`,
`tests/backup.rs::nested_lists_are_refused_before_they_are_parsed`,
`tests/backup.rs::an_unknown_version_is_named`,
`tests/backup.rs::altered_files_never_panic`.

## Sanctum v1 import (read only)

`import_sanctum_v1` decrypts an export of Sanctum v1. That format was fixed by
the v1 web client and follows none of the v2 rules above. Nothing is ever written
in it: the imported items are plaintext in memory, and the caller encrypts them
as v2 items.

```text
master    = Argon2id(password, salt, params from the file)            32 bytes
vault_key = HKDF-SHA-256(master, salt = "sanctum-v1-vault-key", info = "vault")
key       = AES-256-GCM-open(vault_key, protectedSymmetricKey)        32 bytes
item      = AES-256-GCM-open(key, encrypted_data)                     JSON
```

| Element | Value |
|---|---|
| Password | its UTF-8 bytes as typed: **no NFC normalization**, as in v1 |
| Argon2id version | 0x13 |
| Memory | at most 262144 KiB (256 MiB), at least 8 KiB per lane |
| Passes | 1 to 12 |
| Lanes | 1 to 16 |
| Argon2id salt | 16 to 64 bytes, in hexadecimal |
| HKDF | SHA-256, salt `sanctum-v1-vault-key`, info `vault` |
| Cipher | AES-256-GCM with an **empty AAD** |
| Blob | `iv (12) \|\| ciphertext \|\| tag (16)`, in standard base64 |

The ceilings are four times what v1 used (64 MiB, 3 passes, 4 lanes); beyond them
the file is refused as `Malformed` before anything is derived. **The v2 floor does
not apply:** the parameters were chosen when the export was made, and refusing
weak ones would only lock the user out of their own data. An export is as easy to
guess offline as its own parameters make it, so it should be deleted after the
import.

A key that does not open gives `WrongPassword`. An item that does not open is
skipped with a warning. Because the AAD is empty and the file as a whole is not
authenticated, whoever could alter the export can remove, repeat or reorder
items, or put back old ones sealed under the same key, without being noticed.
They cannot read or forge one.

Tests: `tests/import.rs::sanctum_v1_roundtrip` (a file made by the v1 code),
`tests/import.rs::sanctum_v1_applies_neither_the_v2_floor_nor_nfc`,
`src/import/sanctum_v1.rs::four_times_the_v1_defaults_is_the_ceiling`,
`tests/import.rs::sanctum_v1_hostile_kdf_parameters_are_rejected`,
`tests/import.rs::sanctum_v1_wrong_password`,
`tests/import.rs::sanctum_v1_bad_structure`,
`tests/import.rs::sanctum_v1_damaged_items_are_skipped_with_a_warning`.

## Breached-password lookup (HIBP)

The core does the two offline halves. `hibp_prefix_suffix` returns the first 5
hex characters of the password's SHA-1 and the other 35. The **caller**
requests `https://api.pwnedpasswords.com/range/{prefix}`, and should send
`Add-Padding: true`. `hibp_count` then searches the response locally.

Only the prefix leaves the device. The service still learns it, along with the
caller's IP address and the time. The suffix is secret: never send or log it.
`hibp_count` returns an error, not zero, on a body with no valid row. It cannot
detect a response cut short after a valid row, so the caller must check that the
request succeeded. SHA-1 is used only because the protocol requires it.

The core has no on/off setting; that belongs to the application.

Tests: `tests/generator.rs::hibp_prefix_of_password_is_5baa6`,
`tests/generator.rs::hibp_count_parses_and_ignores_padding_zero_rows`,
`tests/generator.rs::hibp_count_rejects_a_body_without_any_valid_row`.

## WASM bindings and their limits

The bindings export: create and unlock an account, read the bundle, compare two
bundles, encrypt and decrypt an item, lock, password and passphrase generation
and scoring, the two HIBP functions, the imports, and reading a pairing link.

They do **not** export password change, recovery, account key rotation,
tombstones, merge, the device list or the pairing steps.

No exported function returns the account key, auth key, an item key, a sub-key
or a device seed. `lock()` and `free()` wipe the keys. After each call that
handles a secret, 64 KiB of the WASM stack is overwritten.

| Input | Largest accepted |
|---|---|
| Password | 64 KiB |
| Bundle, KDF parameters, options, timestamps, pairing link | 4 KiB |
| Item JSON | 16 MiB |
| Encrypted item JSON | 32 MiB |
| HIBP response body | 16 MiB |
| Import file | 64 MiB |

- Unlocking and importing block the thread. Run them in a Worker. Hostile
  inputs have been measured at 8 to 52 seconds.
- A trap (a `RuntimeError` with no `code`, for example out of memory) leaves
  the instance unusable, and `lock()` cannot run. Discard the instance.
- WASM memory never shrinks.
- JavaScript strings and arrays (passwords, decrypted items, generated
  passwords, import files) cannot be reliably erased.

Cross-target behaviour and the memory search for keys after `lock()` are in
`crates/wasm/tests/parity.mjs`, a Node script that needs a `wasm-pack` build
with `--features test-vectors`; `cargo test` does not run it. The native side
of its vectors is checked here.

Tests: `tests/vectors.rs::committed_vectors_are_up_to_date`.

## Relays written in JavaScript

**A relay must handle records as opaque text.** The `wall_ms` of an `hlc` is a
64-bit integer and can exceed 2^53: a broken or hostile device can make such a
timestamp, and `edit_hlc` then stamps above it. `JSON.parse` turns it into a
nearby double without an error, and writing it back gives another timestamp, so
the record no longer authenticates and is lost. Store and forward the text as it
was received, and let the core (compiled to WASM) or a parser with exact
integers read the fields. The `generation` of an account bundle stays within
2^53 - 1 and does not have this problem.

Tests: `tests/hlc.rs::a_timestamp_above_2_to_the_53_needs_exact_integers`.

## How the formats evolve

There is no version negotiation. Software reads the formats it knows and refuses
the others.

| Part | Its version | What older software does with a newer one |
|---|---|---|
| Encryption envelope | first two bytes: version `0x02` and algorithm `0x01` | `Malformed` |
| Account bundle | `version`, 2 | `Malformed` |
| Backup file | `version`, 1; unknown fields are refused | `Import`, with the version in the message |
| Pairing offer | `v`, 2; unknown fields are refused | refused, so the pairing does not start |
| Keys, AADs, MACs and signatures | the `sanctum/v2/` prefix of their labels | authentication fails |
| Item (the plaintext) | none; unknown fields are refused at every level | `Malformed`: the item cannot be read, but nothing is stripped from it |
| `EncryptedItem`, `SignedDeviceOp`, `hlc` | none of their own | see below |
| Pairing messages after the offer | none of their own: the offer's version covers them | the pairing fails |

Rules for a change:

- **Account bundle.** An unknown field is ignored on reading and lost on the next
  write. Any new field needs a new `version`.
- **`EncryptedItem` and `SignedDeviceOp`.** An unknown field next to the known
  ones is ignored and is not authenticated. One inside a device operation breaks
  the signature for older software. A change that matters needs a new label.
- **A new kind of `DeviceOp`** cannot be parsed by older software. **The sync
  layer must parse device operations one at a time, never a batch as one array**:
  otherwise a single unknown operation makes the whole batch fail, and the
  revocations in it are lost with it. For a record it cannot parse, it keeps and
  forwards the text, and tells the user that this software is too old: the list
  it shows may then be incomplete.
- **During pairing** the operations are part of one authenticated message. An
  unknown one makes the joiner refuse the Welcome (`Malformed`). That fails
  closed: update the software of the joiner first.

Tests: `tests/devices.rs::an_unknown_operation_fails_only_the_record_that_holds_it`,
`tests/devices.rs::a_field_added_to_an_operation_breaks_its_signature`,
`tests/account.rs::unlock_rejects_unsupported_bundle_version`,
`tests/aead.rs::unknown_version_is_malformed`,
`tests/aead.rs::unknown_algorithm_is_malformed`,
`tests/pairing.rs::parse_offer_rejects_any_other_version`,
`tests/pairing.rs::parse_offer_rejects_unknown_fields`,
`tests/backup.rs::an_unknown_version_is_named`,
`tests/vault.rs::unknown_item_fields_are_refused`.

## Known limits

- **No independent audit.**
- **A server sees metadata:** the number of items and their ids, blob sizes,
  `hlc`, `prev_hlc` and `merged` (wall-clock time, counter, device id), which items are
  deleted, the account id, salt and KDF parameters, and whether a recovery wrap
  exists. The device list is signed, **not encrypted**: device names, device
  public keys and root public keys are readable.
- **A relay can withhold** updates, including revocations, and can serve old
  data. A device that has not received a revocation still trusts the revoked
  device. A new device cannot tell that history is missing.
- **A rolled-back bundle** brings back an earlier password, recovery code or
  account key. Only a client that remembers a later generation notices. The
  recovery wrap can also be removed, or replaced by an earlier one of the same
  account key, without changing the generation.
- **A compromised unlocked device exposes the vault.** It can read everything,
  and can write records that others accept.
- **Old password plus old bundle** still opens the account key of that time.
  Changing the password does not change the account key. After a theft, change
  both with `change_password_and_rotate_key` to protect data written afterwards.
  Data already copied stays exposed.
- **History is sealed under the old key after a rotation.** The core rewrites
  only the versions the caller passes to `reencrypt_item`. The caller has to
  decide whether to drop or re-encrypt the history.
- **Memory wiping is best effort.** Keys and plaintext buffers that the core
  owns are wiped. `serde_json`, the CSV and XML parsers, and by-value copies in
  dependencies can leave unwiped copies. The operating system may swap or dump
  memory. The JavaScript copies cannot be wiped.
- **Post-quantum crates are pre-1.0** (`ml-kem` 0.3, `ml-dsa` 0.1), and both
  state that they have never been independently audited. The hybrid design
  keeps the classical algorithm in place if one of them fails.
- **The KEM combiner is custom.**
- **Older software refuses newer items** that have fields it does not know.
- **History holds 20 versions.** An unresolved concurrent edit older than that is
  dropped, and its conflict flag with it.
- **Password strength** is a simple heuristic, not an entropy estimate.

Tests: `tests/account.rs::change_password_keeps_account_key_and_old_password_fails`,
`tests/vault.rs::reencrypt_then_decrypt_with_new_key`,
`tests/vault.rs::unknown_item_fields_are_refused`,
`tests/generator.rs::score_matches_v1_examples`.
