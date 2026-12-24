# Sanctum v2, desktop app: design and plan

Builds on the [v2 design](../superpowers/specs/2026-12-21-sanctum-v2-design.md). The order of the
steps changes: the standalone Windows app comes before the server.

## Goal

A Windows installer (`.exe`) that gives a complete password manager on one PC: no server, no Docker,
no account anywhere. The vault is one encrypted file. Everything written now is ready to sync later.

**In:** create, unlock, lock, change the master password, recovery key; logins, notes, cards,
identities; nested folders, favorites, icons, search; TOTP codes; generator; password health and breach
check; import (Bitwarden, Chrome/Edge, Firefox, 1Password, KeePass, Sanctum v1); export and restore;
trash; French and English; light and dark; tray icon; installer built by CI.

**Later:** server and peer sync, device pairing, extension, passkeys, Windows Hello, Android, code
signing, automatic updates. Linux and macOS should build from the same code but are not published yet.

## Approaches

| | Approach | Verdict |
|---|---|---|
| A | Tauri 2, logic in a separate Rust crate, React interface | **Chosen.** Logic testable without a window, reusable on Android; keys stay in Rust |
| B | Tauri with the WASM core in the page | Rejected: keys would live in the page |
| C | Electron | Rejected: ten times larger, a second runtime to trust |

## Structure

```
crates/core      + export.rs: encrypted backup format
crates/app       session, storage and every operation; no window, no network
apps/desktop     Tauri shell (src-tauri): commands, clipboard, tray, dialogs, HIBP request, auto-lock
apps/ui          React interface; talks to an `Api` interface, with an in-memory demo for the browser
```

## Decisions

- **Storage:** SQLite file `vault.db` in `%APPDATA%\Sanctum` (or the folder named by `SANCTUM_DIR`), which
  the uninstaller never touches. Tables: `meta` (bundle, device seed sealed
  under the account key, device list, clock, settings) and `items` (encrypted versions). Item content,
  names and folders are never stored in clear. The schema has a version number. Every operation is one
  transaction; a failed write changes nothing.
- **Search** runs in memory on decrypted summaries, dropped at lock.
- **Secrets and the page:** lists carry no secrets. An item is sent whole only when it is opened. The page
  has a strict CSP (no network, no remote code); every request goes through a named command.
- **Clipboard:** written by Rust, excluded from the Windows clipboard history and cloud, cleared after 30 s
  (setting) if it still holds our text, and at lock or exit. Copying
  a selection takes the same path.
- **Auto-lock** is timed in Rust: 10 minutes by default. Locking drops the keys and the summaries.
- **Network:** one host only, `api.pwnedpasswords.com`, for the breach check: 5 characters of a hash. The
  user starts it from the health page; a setting disables it.
- **Files** are chosen in dialogs opened by Rust. The page never sends a path.
- **Trash:** deleting writes a tombstone. The previous version stays encrypted in the history and can be
  restored, until the trash is emptied.
- **Deleting a folder** moves its content to the parent folder.
- **Export:** encrypted by default, with its own password; plain JSON possible after a warning. Both need
  the master password again. Restoring adds items; one already present and identical is skipped.
- **Installer:** NSIS, current user (no administrator rights), French and English. Not signed: Windows
  SmartScreen shows a warning, which the README explains.
- **Closing the window** quits by default; "keep in the tray" is a setting.

## Contract between Rust and the interface

Command names, arguments and JSON are identical in `crates/app` (methods), `apps/desktop` (commands) and
`apps/ui` (`Api`). JSON uses snake_case; Tauri commands use `rename_all = "snake_case"`. `Item` is the core
type. Errors are `{ code, message }`, with codes: `wrong_password`, `locked`, `not_found`, `invalid`,
`import`, `io`, `network`, `already_exists`, `unsupported`, `internal`.

```ts
type ItemType = "login" | "passkey" | "card" | "secure_note" | "identity" | "folder"
interface Summary { id: string; type: ItemType; name: string; subtitle: string; folder_id: string | null;
  favorite: boolean; icon: Icon | null; uri: string | null; has_totp: boolean; updated_ms: number; conflict: boolean }
interface Status { state: "new" | "locked" | "unlocked"; vault_path: string; version: string;
  unreadable: number /* damaged items, missing from the lists */ }
interface Settings { language: "auto" | "fr" | "en"; theme: "auto" | "light" | "dark";
  auto_lock_minutes: number /* 0 = never */; clipboard_seconds: number /* 0 = never */;
  breach_check: boolean; close_to_tray: boolean }

status(): Status
create_vault(password)                         // at least 12 characters
unlock(password)
lock()
change_password(password, new_password)
create_recovery_key(password): string          // shown once
has_recovery_key(): boolean
recover(recovery_code, new_password)           // leaves the vault unlocked
list(): Summary[]                              // folders included, trash excluded
get_item(id): Item
save_item(item: Item): Item                    // nil id = new; Rust sets ids, dates, password history
set_favorite(id, favorite)
move_items(ids, folder_id | null)
delete_item(id)
list_trash(): Summary[]
restore_item(id)
empty_trash()
totp_code(id): { code: string; period: number; remaining: number }
generate_password({ length, lower, upper, digits, symbols, exclude_ambiguous }): string
generate_passphrase({ words, separator, capitalize, include_number }): string
score_password(password): number               // 0 to 4
health(): { weak: string[]; reused: string[][]; old: string[] }
check_breaches(): { found: { id: string; count: number }[]; checked: number; failed: number }
                                               // event "breach-progress": { done, total }
import_open(format, password | null): { items: number; folders: number; warnings: string[] } | null
                                               // opens a file dialog; null = cancelled
import_commit(): number
import_cancel()
export_vault(mode: "encrypted" | "plain", password, export_password | null): { items: number; skipped: number } | null
                                               // null = cancelled; skipped = damaged items
copy_text(text)
get_settings(): Settings
set_settings(settings)
activity()                                     // resets the auto-lock timer
open_uri(uri)                                  // http and https only, in the default browser
unsaved(unsaved)                               // whether closing would lose changes
quit()                                         // the answer to "quit-requested"
```

Import formats: `bitwarden_json`, `bitwarden_csv`, `chrome_csv`, `firefox_csv`, `onepassword_csv`,
`keepass_xml`, `keepass_csv`, `sanctum_v1` (password), `sanctum_backup` (password if encrypted).
Event `quit-requested`: the window is closing with unsaved changes; the interface asks, then calls `quit`.
Event `locked`: the interface drops everything it holds and shows the unlock screen.

## Backup format

JSON: `{ "format": "sanctum-backup", "version": 1, "encrypted": true, "salt", "kdf", "data" }`, where `data`
is an AEAD envelope of the plain form under a key derived by Argon2id then HKDF with the label
`sanctum/v2/backup`; format, version, salt and KDF parameters are authenticated. Plain form:
`{ "format": "sanctum-backup", "version": 1, "encrypted": false, "items": Item[] }`.
Same limits as imports.

## Tasks

1. `crates/core`: backup format, tests, `crypto.md`.
2. `crates/app`: storage and session, items and folders, trash, TOTP (RFC 6238 vectors), health, import and
   export, settings. Tests on real files, including a crash in the middle of a write, a damaged file, a file
   from a newer version, and a second process.
3. `apps/ui`: interface, demo API, tests.
4. `apps/desktop`: shell, permissions, installer; tested by driving the real application.
5. CI: build and tests on Windows; a `desktop-v*` tag publishes the installer with its SHA-256.
6. Independent review of the whole, fixes, README, pre-release `desktop-v2.0.0-alpha.1`.

## What must not go wrong

- A power cut or a full disk while saving must never lose the vault.
- An export must restore completely, on another PC, with only its password.
- Changing the master password must leave either the old or the new one working, never none.
- An app older than the file must refuse it cleanly, without modifying it.
- Nothing readable must remain in the file, the logs, or the window after locking.
