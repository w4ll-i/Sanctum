# Requirements the core leaves to the next steps

Collected from the reviews of step 1 (Rust core). Each plan of a later step
starts from this list.

## Step 2 (server and sync): design first

1. **Login.** A fresh browser needs the wrapped account key to unlock, so "never
   serve it before authentication" and "`auth_key` only comes from `unlock`"
   cannot both hold. Choose: serve the bundle before login (offline guessing by
   whoever reaches the server), or a separate login key derivation with the KDF
   floor. Native clients pin their KDF parameters and refuse weaker ones.
2. **Recovery login.** A user who forgot the password needs a credential, under
   its own label, to fetch the bundle and replace the login secret. It must exist
   before real accounts do.
3. **Authenticated anchor** holding `list_id`, the pinned root and the bundle
   generation, for clients that were never paired (the web app). Also define the
   device id of a browser session.
4. **Device names** are visible to the server. Decide on encrypting them before
   the first release: it changes signed bytes.

## Step 2: hard requirements

- Revoking a device means rotating the account key, and the server refuses it.
- Before a rotation: sync fully with history, show conflicts, check that every
  item can be read. Handle errors item by item.
- After a rotation: re-encrypt unsynced edits made under the old key; drop the
  old history or keep the old key read-only for it.
- Changing the password also means rotating the root of the device list. After a
  theft, use `change_password_and_rotate_key`.
- Send missing history versions, not only current ones.
- Clients use `apply_remote_verified`; only the relay uses `apply_remote`. Bound
  record size, records per batch and device operations per batch. Parse device
  operations one by one.
- JavaScript handles records as opaque text (`wall_ms` can exceed 2^53).
- Sanity-check a saved clock before `HlcClock::restore`.
- Before pairing, the inviter fetches the latest bundle and list; before writing,
  the joiner compares its bundle with the server's.
- Pairing: ask for the master password early. A mistyped one in `on_welcome` ends
  the session. Joining runs Argon2 several times; combine the runs.

## Steps 3 and later (apps)

- **Vault export** (spec 6.5) is not in the core yet. It needs a versioned format
  and must land before real use.
- Test the 1Password and Bitwarden CSV importers with real exports.
- Run unlock and imports in a disposable worker: WASM memory never shrinks.
- Show device names with visible markers; show "update the app" for an item with
  unknown fields; do not present an empty `MergeReport::dropped` as proof that
  nothing was lost.
- Export `unresolved_heads` and the merge to JavaScript.
- The caller of `hibp_count` checks the HTTP status and sends `Add-Padding`.

## Before publication

- `LICENSE` is proprietary while the design promises open source.
- Fuzz targets for the parsers, `cargo audit` and a Rust 1.89 job in CI.
