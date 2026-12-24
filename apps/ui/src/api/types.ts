// The contract with the Rust side: docs/design/2026-12-24-desktop-app.md.
export type ItemType = "login" | "passkey" | "card" | "secure_note" | "identity" | "folder";
export type Icon = { builtin: string } | { custom: { mime: string; data: string } };

export interface Login { type: "login"; username: string; password: string; uris: string[]; totp: string | null }
export interface Card { type: "card"; holder: string; number: string; exp_month: string; exp_year: string; cvv: string; brand: string }
export interface Identity { type: "identity"; title: string; first_name: string; last_name: string; email: string; phone: string; address: string }
export interface Passkey {
  type: "passkey"; rp_id: string; rp_name: string; user_handle: string; user_name: string;
  credential_id: string; private_key_pkcs8: string; alg: number; sign_count: number;
}
export type Kind = Login | Card | Identity | Passkey | { type: "secure_note" } | { type: "folder" };

export interface Item {
  id: string; kind: Kind; name: string; folder_id: string | null; favorite: boolean; icon: Icon | null; notes: string;
  custom_fields: { name: string; value: string; hidden: boolean }[];
  password_history: { password: string; changed_ms: number }[];
  created_ms: number; updated_ms: number;
}
export interface Summary {
  id: string; type: ItemType; name: string; subtitle: string; folder_id: string | null; favorite: boolean;
  icon: Icon | null; uri: string | null; has_totp: boolean; updated_ms: number; conflict: boolean;
}
export interface Status { state: "new" | "locked" | "unlocked"; vault_path: string; version: string; unreadable: number }
export interface Settings {
  language: "auto" | "fr" | "en"; theme: "auto" | "light" | "dark"; auto_lock_minutes: number;
  clipboard_seconds: number; breach_check: boolean; close_to_tray: boolean;
}
export interface PasswordOptions { length: number; lower: boolean; upper: boolean; digits: boolean; symbols: boolean; exclude_ambiguous: boolean }
export interface PassphraseOptions { words: number; separator: string; capitalize: boolean; include_number: boolean }
export interface Totp { code: string; period: number; remaining: number }
export interface Health { weak: string[]; reused: string[][]; old: string[] }
export interface Breaches { found: { id: string; count: number }[]; checked: number; failed: number }
export interface ImportPreview { items: number; folders: number; warnings: string[] }
export const IMPORT_FORMATS = [
  "sanctum_backup", "bitwarden_json", "bitwarden_csv", "chrome_csv", "firefox_csv",
  "onepassword_csv", "keepass_xml", "keepass_csv", "sanctum_v1",
] as const;
export type ImportFormat = (typeof IMPORT_FORMATS)[number];

export type ErrorCode =
  | "wrong_password" | "locked" | "not_found" | "invalid" | "import" | "io" | "network"
  | "already_exists" | "unsupported" | "internal";
export class ApiError extends Error {
  constructor(public code: ErrorCode, message: string) { super(message); }
}

export interface Api {
  status(): Promise<Status>;
  create_vault(password: string): Promise<void>;
  unlock(password: string): Promise<void>;
  lock(): Promise<void>;
  change_password(password: string, new_password: string): Promise<void>;
  create_recovery_key(password: string): Promise<string>;
  has_recovery_key(): Promise<boolean>;
  recover(recovery_code: string, new_password: string): Promise<void>;
  list(): Promise<Summary[]>;
  get_item(id: string): Promise<Item>;
  save_item(item: Item): Promise<Item>;
  set_favorite(id: string, favorite: boolean): Promise<void>;
  move_items(ids: string[], folder_id: string | null): Promise<void>;
  delete_item(id: string): Promise<void>;
  list_trash(): Promise<Summary[]>;
  restore_item(id: string): Promise<void>;
  empty_trash(): Promise<void>;
  totp_code(id: string): Promise<Totp>;
  generate_password(options: PasswordOptions): Promise<string>;
  generate_passphrase(options: PassphraseOptions): Promise<string>;
  score_password(password: string): Promise<number>;
  health(): Promise<Health>;
  check_breaches(): Promise<Breaches>;
  import_open(format: ImportFormat, password: string | null): Promise<ImportPreview | null>;
  import_commit(): Promise<number>;
  import_cancel(): Promise<void>;
  export_vault(mode: "encrypted" | "plain", password: string, export_password: string | null): Promise<{ items: number; skipped: number } | null>;
  copy_text(text: string): Promise<void>;
  get_settings(): Promise<Settings>;
  set_settings(settings: Settings): Promise<void>;
  activity(): Promise<void>;
  open_uri(uri: string): Promise<void>;
  unsaved(unsaved: boolean): Promise<void>;
  quit(): Promise<void>;
  on_quit_requested(handler: () => void): () => void;
  on_locked(handler: () => void): () => void;
  on_breach_progress(handler: (p: { done: number; total: number }) => void): () => void;
}

export const NIL = "00000000-0000-0000-0000-000000000000";
export function blankKind(type: ItemType): Kind {
  switch (type) {
    case "login": return { type, username: "", password: "", uris: [""], totp: null };
    case "card": return { type, holder: "", number: "", exp_month: "", exp_year: "", cvv: "", brand: "" };
    case "identity": return { type, title: "", first_name: "", last_name: "", email: "", phone: "", address: "" };
    case "folder": return { type };
    default: return { type: "secure_note" };
  }
}
export function blankItem(type: ItemType, folder_id: string | null = null): Item {
  return { id: NIL, kind: blankKind(type), name: "", folder_id, favorite: false, icon: null, notes: "",
    custom_fields: [], password_history: [], created_ms: 0, updated_ms: 0 };
}
