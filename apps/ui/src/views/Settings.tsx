import { useEffect, useState, type FormEvent } from "react";
import { IMPORT_FORMATS, type ImportFormat, type ImportPreview, type Status } from "../api/types";
import { Dialog, Field, PasswordField, useAction } from "../components/ui";
import { errorText, useApp } from "../context";
import { useT } from "../i18n";
import { importWarning } from "../importWarnings";
import { MIN_PASSWORD } from "./Gate";

export function SettingsPage({ status, onImport }: { status: Status; onImport(): void }) {
  const t = useT();
  const { api, settings: s, updateSettings: set } = useApp();
  const [dialog, setDialog] = useState<"password" | "recovery" | "export" | null>(null);
  const [hasKey, setHasKey] = useState<boolean | null>(null);
  useEffect(() => { api.has_recovery_key().then(setHasKey, () => {}); }, [api, dialog]);

  const choice = <T extends string | number>(label: string, value: T, options: [T, string][], change: (v: T) => void) => (
    <label className="setting"><span>{label}</span>
      <select className="input" value={value} onChange={(e) => change(options.find(([v]) => String(v) === e.target.value)![0])}>
        {options.map(([v, text]) => <option key={v} value={v}>{text}</option>)}
      </select></label>
  );
  const toggle = (label: string, help: string, value: boolean, change: (v: boolean) => void) => (
    <label className="check"><input type="checkbox" checked={value} onChange={(e) => change(e.target.checked)} /><span>{label}<br /><span className="small quiet">{help}</span></span></label>
  );
  const withCurrent = (list: number[], v: number) => (list.includes(v) ? list : [...list, v].sort((a, b) => a - b));

  return (
    <div className="page">
      <h1 style={{ marginBottom: 24 }}>{t.settings}</h1>
      <section className="section"><h2>{t.data}</h2>
        <p className="quiet">{t.exportIntro}</p>
        <div className="row"><button className="btn primary" onClick={() => setDialog("export")}>{t.exportTitle}</button><button className="btn" onClick={onImport}>{t.importTitle}</button></div>
      </section>
      <section className="section"><h2>{t.security}</h2>
        {choice(t.autoLock, s.auto_lock_minutes, [...withCurrent([1, 5, 10, 30, 60], s.auto_lock_minutes || 10).map((n) => [n, t.minutes(n)] as [number, string]), [0, t.never]], (v) => void set({ auto_lock_minutes: v }))}
        {choice(t.clipboard, s.clipboard_seconds, [...withCurrent([15, 30, 60, 120], s.clipboard_seconds || 30).map((n) => [n, t.seconds(n)] as [number, string]), [0, t.never]], (v) => void set({ clipboard_seconds: v }))}
        {toggle(t.breachSetting, t.breachSettingText, s.breach_check, (v) => void set({ breach_check: v }))}
        <div className="setting"><span>{t.masterPassword}</span><button className="btn" onClick={() => setDialog("password")}>{t.changePassword}</button></div>
        <div className="setting"><span>{t.recoveryKey}<br /><span className="small quiet">{hasKey ? t.recoveryExists : hasKey === false ? t.recoveryNone : ""}</span></span>
          <button className="btn" onClick={() => setDialog("recovery")}>{hasKey ? t.recoveryNew : t.recoveryCreate}</button></div>
      </section>
      <section className="section"><h2>{t.general}</h2>
        {choice(t.language, s.language, [["auto", t.auto], ["fr", "Français"], ["en", "English"]], (v) => void set({ language: v }))}
        {choice(t.theme, s.theme, [["auto", t.auto], ["light", t.light], ["dark", t.dark]], (v) => void set({ theme: v }))}
        {toggle(t.tray, t.trayText, s.close_to_tray, (v) => void set({ close_to_tray: v }))}
      </section>
      <section className="section"><h2>{t.about}</h2>
        <dl className="values"><div><div className="grow"><dt>{t.version}</dt><dd>{status.version}</dd></div></div><div><div className="grow"><dt>{t.vaultFile}</dt><dd>{status.vault_path}</dd></div></div></dl>
        <p className="small quiet">{t.audit}</p>
      </section>
      {dialog === "password" && <ChangePassword onClose={() => setDialog(null)} />}
      {dialog === "recovery" && <RecoveryKey onClose={() => setDialog(null)} />}
      {dialog === "export" && <Export onClose={() => setDialog(null)} />}
    </div>
  );
}

function NewPassword({ label, value, confirm, onValue, onConfirm }: { label: string; value: string; confirm: string; onValue(v: string): void; onConfirm(v: string): void }) {
  const t = useT();
  return <>
    <PasswordField label={label} value={value} onChange={onValue} meter />
    <p className="small quiet">{t.minLength(MIN_PASSWORD)}</p>
    <PasswordField label={t.confirmPassword} value={confirm} onChange={onConfirm} />
    {confirm && value !== confirm && <p className="error">{t.noMatch}</p>}
  </>;
}
const ready = (a: string, b: string) => Array.from(a).length >= MIN_PASSWORD && a === b;

function ChangePassword({ onClose }: { onClose(): void }) {
  const t = useT();
  const { api, toast } = useApp();
  const [old, setOld] = useState(""), [next, setNext] = useState(""), [again, setAgain] = useState("");
  const { busy, error, run } = useAction();
  const submit = (e: FormEvent) => { e.preventDefault(); void run(async () => { await api.change_password(old, next); toast(t.passwordChanged); onClose(); }); };
  return (
    <Dialog title={t.changePassword} onClose={() => !busy && onClose()}>
      <form className="stack" onSubmit={submit}>
        <PasswordField label={t.currentPassword} value={old} onChange={setOld} autoFocus />
        <NewPassword label={t.newMasterPassword} value={next} confirm={again} onValue={setNext} onConfirm={setAgain} />
        {error != null && <p className="error" role="alert">{errorText(error, t)}</p>}
        <div className="row"><button className="btn primary" disabled={busy || !old || !ready(next, again)}>{t.changePassword}</button><button type="button" className="btn" disabled={busy} onClick={onClose}>{t.cancel}</button></div>
      </form>
    </Dialog>
  );
}

function RecoveryKey({ onClose }: { onClose(): void }) {
  const t = useT();
  const { api } = useApp();
  const [password, setPassword] = useState(""), [key, setKey] = useState("");
  const { busy, error, run } = useAction();
  if (key) return (
    <Dialog title={t.recoverySaveTitle} onClose={() => {}}>
      <p className="quiet">{t.recoverySaveIntro}</p><div className="recovery-code">{key}</div>
      <div><button className="btn primary" onClick={onClose}>{t.recoverySaved}</button></div>
    </Dialog>
  );
  return (
    <Dialog title={t.recoveryCreate} onClose={() => !busy && onClose()}>
      <form className="stack" onSubmit={(e) => { e.preventDefault(); void run(async () => { setKey(await api.create_recovery_key(password)); setPassword(""); }); }}>
        <PasswordField label={t.masterPassword} value={password} onChange={setPassword} autoFocus />
        {error != null && <p className="error" role="alert">{errorText(error, t)}</p>}
        <div className="row"><button className="btn primary" disabled={busy || !password}>{t.recoveryCreate}</button><button type="button" className="btn" disabled={busy} onClick={onClose}>{t.cancel}</button></div>
      </form>
    </Dialog>
  );
}

function Export({ onClose }: { onClose(): void }) {
  const t = useT();
  const { api, toast } = useApp();
  const [mode, setMode] = useState<"encrypted" | "plain">("encrypted");
  const [skipped, setSkipped] = useState(0);
  const [master, setMaster] = useState(""), [pass, setPass] = useState(""), [again, setAgain] = useState("");
  const { busy, error, run } = useAction();
  const submit = (e: FormEvent) => {
    e.preventDefault();
    void run(async () => { const done = await api.export_vault(mode, master, mode === "encrypted" ? pass : null);
      if (done?.skipped) setSkipped(done.skipped);
      else if (done) { toast(t.exportDone); onClose(); } });
  };
  if (skipped) return <Dialog title={t.exportTitle} onClose={onClose}><p className="notice warn" role="alert">{t.exportSkipped(skipped)}</p><div><button className="btn primary" onClick={onClose}>{t.close}</button></div></Dialog>;
  return (
    <Dialog title={t.exportTitle} onClose={() => !busy && onClose()}>
      <form className="stack" onSubmit={submit}>
        {(["encrypted", "plain"] as const).map((m) => (
          <label className="check" key={m}><input type="radio" name="mode" checked={mode === m} onChange={() => setMode(m)} />
            <span>{m === "encrypted" ? t.exportEncrypted : t.exportPlain}{m === "encrypted" && <><br /><span className="small quiet">{t.exportEncryptedText}</span></>}</span></label>
        ))}
        {mode === "encrypted" ? <NewPassword label={t.exportPassword} value={pass} confirm={again} onValue={setPass} onConfirm={setAgain} /> : <p className="notice warn">{t.exportPlainText}</p>}
        <PasswordField label={t.masterPassword} value={master} onChange={setMaster} />
        {error != null && <p className="error" role="alert">{errorText(error, t)}</p>}
        <div className="row"><button className={mode === "plain" ? "btn danger" : "btn primary"} disabled={busy || !master || (mode === "encrypted" && !ready(pass, again))}>{t.exportAction}</button>
          <button type="button" className="btn" disabled={busy} onClick={onClose}>{t.cancel}</button></div>
      </form>
    </Dialog>
  );
}

export function ImportDialog({ onClose, onDone }: { onClose(): void; onDone(): Promise<void> }) {
  const t = useT();
  const { api, toast } = useApp();
  const [format, setFormat] = useState<ImportFormat>("bitwarden_json");
  const [password, setPassword] = useState("");
  const [preview, setPreview] = useState<ImportPreview | null>(null);
  const [done, setDone] = useState(false);
  const { busy, error, run, clear } = useAction();
  const wantsPassword = format === "sanctum_v1" || format === "sanctum_backup";
  const close = () => { if (busy) return; if (preview && !done) void api.import_cancel().catch(() => {}); onClose(); };

  if (done) return <Dialog title={t.importTitle} onClose={onClose}><p className="notice warn">{t.importDeleteFile}</p><div><button className="btn primary" onClick={onClose}>{t.close}</button></div></Dialog>;
  return (
    <Dialog title={t.importTitle} onClose={close}>
      {preview ? <>
        <p><strong>{t.importFound(preview.items, preview.folders)}</strong></p>
        {preview.warnings.length > 0 && <div className="notice"><strong>{t.importWarnings(preview.warnings.length)}</strong>
          <ul className="small selectable" style={{ maxHeight: 180, overflow: "auto", marginTop: 6 }}>{preview.warnings.map((w, n) => <li key={n}>{importWarning(w, t.locale)}</li>)}</ul></div>}
      </> : <>
        <Field label={t.importFrom}>{(id) => (
          <select id={id} className="input" value={format} onChange={(e) => { setFormat(e.target.value as ImportFormat); setPassword(""); clear(); }}>
            {IMPORT_FORMATS.map((f) => <option key={f} value={f}>{t.formats[f]}</option>)}
          </select>
        )}</Field>
        {wantsPassword && <PasswordField label={format === "sanctum_v1" ? t.importPassword : t.importPasswordOptional} value={password} onChange={setPassword} />}
      </>}
      {error != null && <p className="error" role="alert">{errorText(error, t)}</p>}
      <div className="row">
        {preview
          ? <button className="btn primary" disabled={busy || preview.items + preview.folders === 0} onClick={() => void run(async () => {
              const n = await api.import_commit().catch((e) => { setPreview(null); throw e; }); // Rust has dropped it
              await onDone();
              toast(t.imported(n));
              if (format === "sanctum_backup") onClose(); else setDone(true);
            })}>{t.importConfirm}</button>
          : <button className="btn primary" disabled={busy || (format === "sanctum_v1" && !password)} onClick={() => void run(async () => { setPreview(await api.import_open(format, password || null)); setPassword(""); })}>{t.chooseFile}</button>}
        <button className="btn" disabled={busy} onClick={close}>{t.cancel}</button>
      </div>
    </Dialog>
  );
}
