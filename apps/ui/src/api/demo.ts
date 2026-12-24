// An in-memory stand-in for the Rust side, for interface work in a browser and
// for tests. Sample data only: it encrypts nothing and saves nothing.
import { ApiError, blankItem, NIL, type Api, type Item, type Settings, type Summary } from "./types";

const DAY = 86_400_000;
const uid = () => crypto.randomUUID();

export function toSummary(i: Item): Summary {
  const k = i.kind;
  const subtitle = k.type === "login" ? k.username
    : k.type === "card" ? (k.number ? `•••• ${k.number.slice(-4)}` : k.holder)
    : k.type === "identity" ? [k.first_name, k.last_name].filter(Boolean).join(" ")
    : k.type === "passkey" ? k.user_name : "";
  return {
    id: i.id, type: k.type, name: i.name, subtitle, folder_id: i.folder_id, favorite: i.favorite, icon: i.icon,
    uri: k.type === "login" ? (k.uris[0] ?? null) : null, has_totp: k.type === "login" && !!k.totp,
    updated_ms: i.updated_ms, conflict: false,
  };
}

function sample(now: number): Item[] {
  const make = (name: string, patch: Partial<Item>, age = 30): Item => ({
    ...blankItem("login"), id: uid(), name, created_ms: now - age * DAY, updated_ms: now - age * DAY, ...patch });
  const login = (username: string, password: string, uri: string, totp: string | null = null) =>
    ({ type: "login" as const, username, password, uris: [uri], totp });
  const home = make("Homelab", { kind: { type: "folder" } });
  const net = make("Network", { kind: { type: "folder" }, folder_id: home.id });
  const bank = make("Bank", { kind: { type: "folder" } });
  return [
    home, net, bank,
    make("GitHub", { kind: login("w4ll-i", "vX9$kQ2!mZr7@LpT", "https://github.com", "JBSWY3DPEHPK3PXP"), favorite: true }, 12),
    make("Proxmox", { kind: login("root", "correct-Horse7-battery-staple", "https://192.168.1.10:8006"), folder_id: home.id, icon: { builtin: "server" } }, 90),
    make("Router", { kind: login("admin", "admin123", "http://192.168.1.1"), folder_id: net.id, icon: { builtin: "wifi" } }, 800),
    make("NAS", { kind: login("admin", "admin123", "https://nas.home"), folder_id: net.id }, 400),
    make("Webmail", { kind: login("me@example.com", "l1I0Oo|B8&s5S", "https://mail.example.com"), favorite: true }, 3),
    make("Everyday card", { kind: { type: "card", holder: "A. Martin", number: "4539148803436467", exp_month: "08", exp_year: "2029", cvv: "123", brand: "Visa" }, folder_id: bank.id }),
    make("Door code", { kind: { type: "secure_note" }, notes: "Gate 4071\nGarage 2280" }),
    make("Home address", { kind: { type: "identity", title: "", first_name: "Alex", last_name: "Martin", email: "alex@example.com", phone: "+33 6 12 34 56 78", address: "12 rue des Lilas\n69003 Lyon" } }),
  ];
}

export function createDemoApi(opts: { state?: "new" | "locked"; password?: string } = {}): Api {
  let state: "new" | "locked" | "unlocked" = opts.state ?? "locked";
  let master = opts.password ?? "demo";
  let recovery = "";
  let items = state === "new" ? [] : sample(Date.now());
  let trash: Item[] = [];
  let pending: Item[] | null = null;
  let settings: Settings = { language: "auto", theme: "auto", auto_lock_minutes: 10, clipboard_seconds: 30, breach_check: true, close_to_tray: false };
  const lockHandlers = new Set<() => void>();
  const progress = new Set<(p: { done: number; total: number }) => void>();
  const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));
  const open = () => { if (state !== "unlocked") throw new ApiError("locked", "the vault is locked"); };
  const find = (id: string) => {
    open();
    const item = items.find((i) => i.id === id);
    if (!item) throw new ApiError("not_found", "no such item");
    return item;
  };
  const check = (p: string) => { if (p !== master) throw new ApiError("wrong_password", "wrong password"); };
  const score = (p: string) => Math.min(4, [p.length >= 8, p.length >= 14, /[A-Z]/.test(p) && /[a-z]/.test(p), /\d/.test(p) && /[^\w]/.test(p)].filter(Boolean).length);
  const logins = () => items.flatMap((i) => (i.kind.type === "login" && i.kind.password ? [{ i, p: i.kind.password }] : []));

  return {
    async status() { return { state, vault_path: "(demo)", version: "demo", unreadable: 0 }; },
    async create_vault(password) { if (password.length < 12) throw new ApiError("invalid", "too short"); await wait(200); master = password; state = "unlocked"; },
    async unlock(password) { await wait(200); check(password); state = "unlocked"; },
    async lock() { state = "locked"; pending = null; lockHandlers.forEach((h) => h()); },
    async change_password(p, n) { open(); check(p); master = n; },
    async create_recovery_key(p) { open(); check(p); return (recovery = "7KQ2-M9XD-4RTV-HC6P-W3NE-8JYA-5GZS-2BFQ"); },
    async has_recovery_key() { return recovery !== ""; },
    async recover(code, n) { if (!recovery || code.trim() !== recovery) throw new ApiError("wrong_password", "wrong recovery key"); master = n; state = "unlocked"; },
    async list() { open(); return items.map(toSummary); },
    async get_item(id) { return structuredClone(find(id)); },
    async save_item(item) {
      open();
      const now = Date.now();
      if (item.id === NIL) {
        const saved = { ...structuredClone(item), id: uid(), created_ms: now, updated_ms: now };
        items = [...items, saved];
        return structuredClone(saved);
      }
      const old = find(item.id);
      const saved = { ...structuredClone(item), created_ms: old.created_ms, updated_ms: now, password_history: old.password_history };
      if (old.kind.type === "login" && item.kind.type === "login" && old.kind.password && old.kind.password !== item.kind.password)
        saved.password_history = [{ password: old.kind.password, changed_ms: now }, ...old.password_history];
      items = items.map((i) => (i.id === saved.id ? saved : i));
      return structuredClone(saved);
    },
    async set_favorite(id, favorite) { find(id).favorite = favorite; },
    async move_items(ids, folder_id) { ids.forEach((id) => { find(id).folder_id = folder_id; }); },
    async delete_item(id) {
      const gone = find(id);
      items = items.filter((i) => i.id !== id).map((i) => (i.folder_id === id ? { ...i, folder_id: gone.folder_id } : i));
      trash = [gone, ...trash];
    },
    async list_trash() { open(); return trash.map(toSummary); },
    async restore_item(id) {
      open();
      const item = trash.find((i) => i.id === id);
      if (!item) throw new ApiError("not_found", "no such item");
      trash = trash.filter((i) => i.id !== id);
      items = [...items, { ...item, folder_id: items.some((i) => i.id === item.folder_id) ? item.folder_id : null }];
    },
    async empty_trash() { open(); trash = []; },
    async totp_code() { open(); const s = Math.floor(Date.now() / 1000); return { code: String((Math.floor(s / 30) * 7919) % 1_000_000).padStart(6, "0"), period: 30, remaining: 30 - (s % 30) }; },
    async generate_password(o) {
      const set = (o.lower ? "abcdefghijkmnpqrstuvwxyz" : "") + (o.upper ? "ABCDEFGHJKLMNPQRSTUVWXYZ" : "") + (o.digits ? "23456789" : "") + (o.symbols ? "!@#$%^&*-_=+?" : "");
      if (!set) throw new ApiError("invalid", "choose at least one kind of character");
      return Array.from(crypto.getRandomValues(new Uint32Array(o.length)), (n) => set[n % set.length]).join("");
    },
    async generate_passphrase(o) {
      const words = ["lantern", "orbit", "cactus", "velvet", "harbor", "nickel", "tundra", "pepper", "violin", "summit"];
      const out = Array.from(crypto.getRandomValues(new Uint32Array(o.words)), (n) => words[n % words.length]!);
      return (o.capitalize ? out.map((w) => w[0]!.toUpperCase() + w.slice(1)) : out).join(o.separator) + (o.include_number ? "7" : "");
    },
    async score_password(p) { return score(p); },
    async health() {
      open();
      const by = new Map<string, string[]>();
      logins().forEach(({ i, p }) => by.set(p, [...(by.get(p) ?? []), i.id]));
      return {
        weak: logins().filter(({ p }) => score(p) < 2).map(({ i }) => i.id),
        reused: [...by.values()].filter((g) => g.length > 1),
        old: logins().filter(({ i }) => Date.now() - i.updated_ms >= 365 * DAY).map(({ i }) => i.id),
      };
    },
    async check_breaches() {
      open();
      const all = logins();
      for (let n = 1; n <= all.length; n++) { await wait(60); progress.forEach((h) => h({ done: n, total: all.length })); }
      return { found: all.filter(({ p }) => p === "admin123").map(({ i }) => ({ id: i.id, count: 42_157 })), checked: all.length, failed: 0 };
    },
    async import_open() {
      open(); await wait(150);
      pending = [{ ...blankItem("login"), id: uid(), name: "Imported site", kind: { type: "login", username: "me", password: "S3cure!pass-phrase", uris: ["https://example.org"], totp: null }, updated_ms: Date.now() }];
      return { items: 1, folders: 0, warnings: ["row 4: unknown column \"reprompt\" was not imported"] };
    },
    async import_commit() { open(); const n = pending?.length ?? 0; items = [...items, ...(pending ?? [])]; pending = null; return n; },
    async import_cancel() { pending = null; },
    async export_vault(_mode, p) { open(); check(p); return { items: items.length, skipped: 0 }; },
    async copy_text(text) { await navigator.clipboard?.writeText(text).catch(() => {}); },
    async get_settings() { return { ...settings }; },
    async set_settings(s) { settings = { ...s }; },
    async activity() {},
    async open_uri() {},
    async unsaved() {},
    async quit() {},
    on_quit_requested() { return () => {}; },
    on_locked(h) { lockHandlers.add(h); return () => lockHandlers.delete(h); },
    on_breach_progress(h) { progress.add(h); return () => progress.delete(h); },
  };
}
