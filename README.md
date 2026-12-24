<div align="center">

<img src="logo.png" alt="Sanctum logo" width="120">

# Sanctum

**A password manager that stays with you: on your PC, or on a server you own**

[![Release](https://img.shields.io/github/v/release/w4ll-i/Sanctum)](https://github.com/w4ll-i/Sanctum/releases)
[![CI](https://github.com/w4ll-i/Sanctum/actions/workflows/core.yml/badge.svg)](https://github.com/w4ll-i/Sanctum/actions/workflows/core.yml)
[![Docker](https://img.shields.io/badge/Docker-ready-2496ED?logo=docker&logoColor=white)](#web-app)
[![License](https://img.shields.io/badge/license-AGPL--3.0-blue)](#license)

</div>

Sanctum keeps your passwords on a machine you own, encrypted. No cloud account, no telemetry, and no port to open on the internet.

<p align="center"><img src="docs/images/desktop.png" alt="The Sanctum app for Windows: folders on the left, the list of items, and an open login" width="820"></p>

> [!WARNING]
> Sanctum is a personal project and has had no independent security audit. Keep a backup of anything you cannot afford to lose.

## Two versions

| | For | State |
|---|---|---|
| [**Windows app (v2)**](#windows-app) | One PC, nothing else to install | New |
| [**Web app (v1)**](#web-app) | Several devices on your network, with a Docker server | Stable |

They do not share a vault. The Windows app can import an export of the web app. Sync, a browser extension and Android are planned for v2.

## Windows app

Download the installer from the [releases](https://github.com/w4ll-i/Sanctum/releases) (`desktop-v…`) and run it. No administrator rights are needed.

The installer is not signed, because a certificate is paid, so Windows warns about an unknown publisher: choose **More info**, then **Run anyway**. Each release includes a `SHA256SUMS.txt` to check the file.

- **Logins, notes, cards and identities** in nested folders, with favorites, icons and search
- **One-time codes**, password and passphrase generator, password history
- **Password health** and a **breach check** ([Have I Been Pwned](https://haveibeenpwned.com/Passwords)). It is the only time the app uses the internet, only when you start it, and it sends 5 characters of a hash, never a password
- **Import** from Bitwarden, Chrome, Edge, Firefox, 1Password, KeePass and Sanctum v1
- **Encrypted backups** that restore on any PC, and a **recovery key** for a forgotten master password
- **Auto-lock**, clipboard cleared after 30 seconds and kept out of the Windows clipboard history
- English and French, light and dark

| Shortcut | |
|---|---|
| `Ctrl+F` | Search |
| `Ctrl+N` | New login |
| `Ctrl+E`, `Ctrl+S` | Edit, save |
| `Ctrl+L` | Lock |

**Your vault** is one encrypted file, `%APPDATA%\Sanctum\vault.db`. Uninstalling the app leaves it there. It exists only on your PC, so save a backup elsewhere from **Settings**. To keep the vault in another folder, set the `SANCTUM_DIR` environment variable.

**How it is protected.** Argon2id (256 MiB) turns the master password into a key, and XChaCha20-Poly1305 encrypts every item. Keys stay in the Rust part of the app; the interface has no access to the network. What stays readable in the file: your settings, the number of items, their approximate size and when they changed. Details are in [`docs/security/crypto.md`](docs/security/crypto.md). Like any password manager, it cannot protect an unlocked vault from malware running on your PC.

### Build it

You need [Rust](https://rustup.rs) (with the Visual Studio C++ Build Tools) and Node.js 24.

```powershell
npm ci --prefix apps/ui
npm ci --prefix apps/desktop
cd apps/desktop
npx tauri build
```

The code is in `crates/core` (cryptography), `crates/app` (vault), `apps/desktop` (window) and `apps/ui` (interface).

## Web app

You need [Docker](https://docs.docker.com/get-docker/) with Compose.

```bash
git clone --branch v1.0.0 https://github.com/w4ll-i/Sanctum
cd Sanctum
docker compose up -d
```

Open **https://localhost**, accept the warning about the self-signed certificate, name your vault and create your account.

> [!IMPORTANT]
> In the web app there is no way to recover a forgotten master password: nobody else, including the server, has it.

The rest of this page is about the web app.

## Features

- **Client-side encryption**: AES-256-GCM, with keys derived from your master password by Argon2id
- **Logins, secure notes, cards and identities**, with favorites and search
- **Two-factor login** (TOTP) with QR code setup
- **Password health**: weak, reused and old passwords
- **Breach check** with [Have I Been Pwned](https://haveibeenpwned.com/Passwords): only the first 5 characters of a SHA-1 hash leave your browser
- **Password generator** with a strength indicator
- **Import** from Bitwarden (JSON), Chrome or Edge (CSV) and 1Password (CSV)
- **Offline access** to the encrypted vault after a first visit (needs a [trusted certificate](#https-certificate))
- **Auto-lock**, clipboard cleared after 30 seconds, keyboard shortcuts
- **Server protections**: rate limiting, account lockout, audit log

## Use it from your other devices

Open `https://<server address>` from any device on your network, for example `https://192.168.1.50`. Away from home, connect to your network with a VPN such as WireGuard first.

**Do not expose Sanctum to the internet.** Anyone who can reach the server can create an account on it. They could not read your vault, but there is no reason to let them in.

### HTTPS certificate

A self-signed certificate is created on first start. It only covers `localhost`. For another address, create one that includes it (replace the IP):

```bash
docker compose exec nginx openssl req -x509 -nodes -days 825 -newkey rsa:2048 \
  -keyout /etc/nginx/certs/key.pem -out /etc/nginx/certs/cert.pem \
  -subj "/CN=Sanctum" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:192.168.1.50"
docker compose restart nginx
```

To remove the browser warning, copy the certificate and trust it on each device:

```bash
docker compose cp nginx:/etc/nginx/certs/cert.pem ./cert.pem
```

| OS | How |
|---|---|
| Windows | `certmgr.msc` → Trusted Root CAs → Import `cert.pem` |
| macOS | Double-click `cert.pem` → Keychain → mark as trusted for SSL |
| Linux | `sudo cp cert.pem /usr/local/share/ca-certificates/sanctum.crt && sudo update-ca-certificates` |

## Backup, update, reset

**Back up** the whole database:

```bash
docker compose stop sanctum
docker compose cp sanctum:/app/backend/data ./sanctum-backup
docker compose start sanctum
```

**Update** to a newer release, after a backup:

```bash
git fetch --tags
git checkout <version>
docker compose up -d --build
```

**Reset.** This permanently deletes every account and password:

```bash
docker compose down -v
```

## Configuration

Everything is optional. To change a setting, run `cp .env.example .env`, edit `.env`, then run `docker compose up -d`.

| Variable | Default | Description |
|---|---|---|
| `JWT_ACCESS_SECRET` | auto-generated | 64-byte hex secret for access tokens |
| `JWT_REFRESH_SECRET` | auto-generated | 64-byte hex secret for refresh tokens |
| `JWT_ACCESS_EXPIRES` | `15m` | Access token lifetime |
| `JWT_REFRESH_EXPIRES` | `7d` | Refresh token lifetime |
| `ALLOWED_ORIGINS` | `http://localhost https://localhost` | Extra origins allowed to call the API. The address you open Sanctum at always works |
| `LOCKOUT_ATTEMPTS` | `5` | Failed login attempts before account lockout |
| `LOCKOUT_DURATION_MS` | `900000` | Lockout duration in ms (default: 15 min) |

## Security model

```
Master Password + Salt
        │
        ▼
   Argon2id KDF           (64 MiB · 3 iterations · 4 threads — client-side)
        │
        ▼
   Master Key (32 bytes)  ← never leaves the device
        │
   ┌────┴────┐
   ▼         ▼
HKDF        HKDF
"vault"     "auth"
   │         │
   ▼         ▼
Vault Key  Auth Key Hex ──► BCrypt (rounds=14) stored in DB
   │
   ▼
AES-256-GCM ──► encrypted blobs stored on server
```

| Layer | Implementation |
|---|---|
| KDF | Argon2id — 64 MiB, 3 iterations, 4 threads |
| Vault encryption | AES-256-GCM (authenticated) |
| Key derivation | HKDF-SHA256 |
| Server-side hashing | BCrypt rounds=14 (~1 s/hash, 4× harder than rounds=12) |
| Access tokens | JWT HS256 — 15 min expiry |
| Refresh tokens | Rotated on each use, SHA-256 hashed in DB |
| Transport | Nginx TLS termination (HTTPS auto-configured) |
| Headers | Helmet (CSP, HSTS, X-Frame-Options…) |

The server never sees your master password, your vault key or any item in clear text. It does see your email address, how many items you have, their type and when they change.

## Where v2 is going

The goal is one Rust core shared by desktop apps (Windows, Linux, macOS), an Android app, a browser extension and a small home server, still without opening a port to the internet.

| Step | State |
|---|---|
| Rust core and WebAssembly bindings | Done |
| Windows app, on one PC | Released (2.0.0) |
| Home server and sync | Next |
| Browser extension, passkeys, Android, Linux and macOS apps | Planned |

The core already covers hybrid post-quantum key exchange and signatures, conflict-aware sync, device pairing by QR code, and more importers.

- [Cryptography specification and known limits](docs/security/crypto.md)
- [Core crate](crates/core/README.md)

```bash
cargo test --workspace
```

## Repository layout

```
backend/     v1 server: Node.js 22, Express, SQLite
frontend/    v1 web app: React 18, Vite, Tailwind CSS
nginx/       HTTPS reverse proxy
apps/desktop v2 Windows app: window, tray, clipboard, installer (Tauri 2)
apps/ui      v2 interface (React)
crates/app   v2 vault: storage, items, import and backup
crates/core  v2 core: crypto, vault, sync, pairing, importers
crates/wasm  v2 bindings for browsers
docs/        design documents and cryptography specification
```

## License

Copyright (C) 2026 Wall-E

Sanctum is free software, licensed under the [GNU Affero General Public License v3.0 only](LICENSE) (`AGPL-3.0-only`). You may use, modify and redistribute it. If you distribute a modified version, or let others use one over a network, you must offer them its source code under the same licence. It comes with no warranty.
