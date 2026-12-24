The Sanctum app for Windows: a complete password manager on one PC, with no server, no Docker and no account.

> [!WARNING]
> This is a new app, and Sanctum has had no independent security audit. Do not make it the only copy of your passwords: keep a backup.

## Install

Download the `-setup.exe` file below and run it. It needs Windows 10 or 11 (64-bit) and no administrator rights.

The installer is not signed, because a certificate is paid. Windows SmartScreen therefore shows "Windows protected your PC": choose **More info**, then **Run anyway**. To check the file first, compare the result of this command with `SHA256SUMS.txt`:

```powershell
Get-FileHash .\Sanctum_2.0.0_x64-setup.exe
```

If you have 2.0.0-alpha.1, run the new installer over it: your vault stays where it is. Save a backup from **Settings** first.

## Since 2.0.0-alpha.1

- The notes shown before an import are now in French too when the app is in French

## What it does

- Logins, notes, cards and identities, in nested folders, with favorites, icons and search
- One-time codes, password and passphrase generator, password history
- Password health, and a breach check with Have I Been Pwned that you start yourself
- Import from Bitwarden, Chrome, Edge, Firefox, 1Password, KeePass and Sanctum v1
- Encrypted backups that restore on any PC, and a recovery key for a forgotten master password
- Auto-lock, clipboard cleared after 30 seconds, tray icon, light and dark, English and French

## Not there yet

Sync between devices, the browser extension, passkeys, Windows Hello, Android, and automatic updates.
