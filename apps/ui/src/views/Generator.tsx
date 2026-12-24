import { Copy, RefreshCw } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import type { PassphraseOptions, PasswordOptions } from "../api/types";
import { Field, Secret, Strength } from "../components/ui";
import { useApp } from "../context";
import { useT } from "../i18n";

export function Generator({ onUse, onCancel }: { onUse?: (password: string) => void; onCancel?: () => void }) {
  const t = useT();
  const { api, copy, fail } = useApp();
  const [mode, setMode] = useState<"password" | "words">("password");
  const [p, setP] = useState<PasswordOptions>({ length: 20, lower: true, upper: true, digits: true, symbols: true, exclude_ambiguous: false });
  const [w, setW] = useState<PassphraseOptions>({ words: 5, separator: "-", capitalize: false, include_number: false });
  const [value, setValue] = useState("");

  const make = useCallback(async () => {
    try { setValue(mode === "password" ? await api.generate_password(p) : await api.generate_passphrase(w)); } catch (e) { fail(e); }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api, mode, p, w]);
  useEffect(() => void make(), [make]);

  const kinds = ["lower", "upper", "digits", "symbols"] as const;
  const only = kinds.filter((k) => p[k]).length === 1;
  return (
    <div className="stack">
      <div className="output"><div className="grow"><Secret value={value} shown /></div>
        <button type="button" className="icon-btn" title={t.regenerate} aria-label={t.regenerate} onClick={() => void make()}><RefreshCw size={17} /></button></div>
      <Strength password={value} />
      <div><div className="seg">
        <button type="button" aria-pressed={mode === "password"} onClick={() => setMode("password")}>{t.characters}</button>
        <button type="button" aria-pressed={mode === "words"} onClick={() => setMode("words")}>{t.words}</button>
      </div></div>
      {mode === "password" ? <>
        <Field label={`${t.length} : ${p.length}`}>{(id) => <input id={id} type="range" min={8} max={64} value={p.length} onChange={(e) => setP({ ...p, length: +e.target.value })} />}</Field>
        <div className="pair">{kinds.map((k) => (
          <label className="check" key={k}><input type="checkbox" checked={p[k]} disabled={only && p[k]} onChange={(e) => setP({ ...p, [k]: e.target.checked })} />{t[k]}</label>
        ))}</div>
        <label className="check"><input type="checkbox" checked={p.exclude_ambiguous} onChange={(e) => setP({ ...p, exclude_ambiguous: e.target.checked })} />{t.ambiguous}</label>
      </> : <>
        <Field label={`${t.length} : ${w.words}`}>{(id) => <input id={id} type="range" min={4} max={10} value={w.words} onChange={(e) => setW({ ...w, words: +e.target.value })} />}</Field>
        <Field label={t.separator}>{(id) => <input id={id} className="input mono" style={{ width: 80 }} maxLength={3} value={w.separator} onChange={(e) => setW({ ...w, separator: e.target.value })} />}</Field>
        <label className="check"><input type="checkbox" checked={w.capitalize} onChange={(e) => setW({ ...w, capitalize: e.target.checked })} />{t.capitalize}</label>
        <label className="check"><input type="checkbox" checked={w.include_number} onChange={(e) => setW({ ...w, include_number: e.target.checked })} />{t.includeNumber}</label>
      </>}
      <div className="row">{onUse
        ? <button type="button" className="btn primary" disabled={!value} onClick={() => onUse(value)}>{t.usePassword}</button>
        : <button type="button" className="btn primary" disabled={!value} onClick={() => void copy(value, t.password)}><Copy size={16} />{t.copy}</button>}
        {onCancel && <button type="button" className="btn" onClick={onCancel}>{t.cancel}</button>}</div>
    </div>
  );
}
