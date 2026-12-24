import { Plus, WandSparkles, X } from "lucide-react";
import { useId, useRef, useState, type FormEvent } from "react";
import { NIL, type Item, type Kind } from "../api/types";
import { BUILTIN, Glyph, imageToIcon } from "../components/Glyph";
import { Dialog, Field, PasswordField, useAction } from "../components/ui";
import { errorText, useApp } from "../context";
import { flatten, type FolderNode } from "../folders";
import { useT } from "../i18n";
import { Generator } from "./Generator";

export function Editor({ initial, tree, onDirty, onSave, onCancel }: {
  initial: Item; tree: FolderNode[]; onDirty(dirty: boolean): void; onSave(item: Item): Promise<void>; onCancel(): void;
}) {
  const t = useT();
  const { toast } = useApp();
  const [item, setItem] = useState(initial);
  const [picking, setPicking] = useState(false);
  const [generating, setGenerating] = useState(false);
  const [noName, setNoName] = useState(false);
  const file = useRef<HTMLInputElement>(null);
  const uriId = useId();
  const { busy, error, run } = useAction();
  const isNew = item.id === NIL;
  const k = item.kind;

  const set = (patch: Partial<Item>) => { setItem((i) => ({ ...i, ...patch })); onDirty(true); };
  const kind = (patch: object) => { setItem((i) => ({ ...i, kind: { ...i.kind, ...patch } as Kind })); onDirty(true); };
  const text = (label: string, value: string, change: (v: string) => void, props: React.InputHTMLAttributes<HTMLInputElement> = {}) => (
    <Field label={label}>{(id) => <input id={id} className="input" value={value} autoComplete="off" spellCheck={false} onChange={(e) => change(e.target.value)} {...props} />}</Field>
  );
  const field = (n: number, patch: object) => set({ custom_fields: item.custom_fields.map((f, i) => (i === n ? { ...f, ...patch } : f)) });

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!item.name.trim()) return setNoName(true);
    const clean = item.kind.type === "login"
      ? { ...item, kind: { ...item.kind, uris: item.kind.uris.map((u) => u.trim()).filter(Boolean), totp: item.kind.totp?.trim() || null } } : item;
    void run(() => onSave({ ...clean, name: item.name.trim() }));
  };

  return (<>
    <form className="page editor" onSubmit={submit}>
      <h1>{isNew ? t.newItem(t.types[k.type]) : t.editItem}</h1>
      <div className="row" style={{ alignItems: "flex-end", flexWrap: "nowrap" }}>
        <button type="button" title={t.chooseIcon} aria-label={t.chooseIcon} onClick={() => setPicking(true)}><Glyph big icon={item.icon} type={k.type} name={item.name} /></button>
        <div className="grow">{text(t.name, item.name, (v) => { setNoName(false); set({ name: v }); }, { autoFocus: true })}</div>
      </div>
      {noName && <p className="error" role="alert">{t.nameRequired}</p>}
      {k.type === "login" && <>
        {text(t.username, k.username, (v) => kind({ username: v }))}
        <PasswordField label={t.password} value={k.password} onChange={(v) => kind({ password: v })} meter extra={
          <button type="button" className="btn" onClick={() => setGenerating(true)}><WandSparkles size={15} />{t.generate}</button>} />
        <div className="field"><label htmlFor={uriId}>{t.website}</label>
          <div className="stack" style={{ gap: 8 }}>
            {(k.uris.length ? k.uris : [""]).map((u, n) => (
              <div className="with-actions" key={n}>
                <input id={n === 0 ? uriId : undefined} aria-label={t.website} className="input" value={u} placeholder="https://" autoComplete="off" spellCheck={false}
                  onChange={(e) => kind({ uris: (k.uris.length ? k.uris : [""]).map((x, i) => (i === n ? e.target.value : x)) })} />
                {k.uris.length > 1 && <button type="button" className="icon-btn" aria-label={t.removeField} onClick={() => kind({ uris: k.uris.filter((_, i) => i !== n) })}><X size={16} /></button>}
              </div>
            ))}
            <div><button type="button" className="link small" onClick={() => kind({ uris: [...k.uris, ""] })}>{t.addWebsite}</button></div>
          </div>
        </div>
        <div className="stack" style={{ gap: 5 }}>
          <PasswordField label={t.totpSecret} value={k.totp ?? ""} onChange={(v) => kind({ totp: v || null })} />
          <span className="small quiet">{t.totpHint}</span>
        </div>
      </>}
      {k.type === "card" && <>
        {text(t.holder, k.holder, (v) => kind({ holder: v }))}
        {text(t.number, k.number, (v) => kind({ number: v }), { inputMode: "numeric", className: "input mono" })}
        <div className="pair">{text(t.month, k.exp_month, (v) => kind({ exp_month: v }), { placeholder: "08" })}{text(t.year, k.exp_year, (v) => kind({ exp_year: v }), { placeholder: "2029" })}</div>
        <div className="pair"><PasswordField label={t.cvv} value={k.cvv} onChange={(v) => kind({ cvv: v })} />{text(t.brand, k.brand, (v) => kind({ brand: v }))}</div>
      </>}
      {k.type === "identity" && <>
        <div className="pair">{text(t.firstName, k.first_name, (v) => kind({ first_name: v }))}{text(t.lastName, k.last_name, (v) => kind({ last_name: v }))}</div>
        <div className="pair">{text(t.email, k.email, (v) => kind({ email: v }))}{text(t.phone, k.phone, (v) => kind({ phone: v }))}</div>
        {text(t.title, k.title, (v) => kind({ title: v }))}
        <Field label={t.address}>{(id) => <textarea id={id} className="input" autoComplete="off" spellCheck={false} value={k.address} onChange={(e) => kind({ address: e.target.value })} />}</Field>
      </>}
      <Field label={t.notes}>{(id) => <textarea id={id} className="input" autoComplete="off" spellCheck={false} style={k.type === "secure_note" ? { minHeight: 240 } : undefined} value={item.notes} onChange={(e) => set({ notes: e.target.value })} />}</Field>
      <Field label={t.folder}>{(id) => (
        <select id={id} className="input" value={item.folder_id ?? ""} onChange={(e) => set({ folder_id: e.target.value || null })}>
          <option value="">{t.noFolder}</option>
          {flatten(tree).map(({ folder, depth }) => <option key={folder.id} value={folder.id}>{"\u2003".repeat(depth) + folder.name}</option>)}
        </select>
      )}</Field>
      <div className="stack" style={{ gap: 8 }}>
        {item.custom_fields.length > 0 && <span className="label">{t.customFields}</span>}
        {item.custom_fields.map((f, n) => (
          <div className="with-actions" key={n}>
            <input className="input" autoComplete="off" aria-label={t.fieldName} placeholder={t.fieldName} value={f.name} onChange={(e) => field(n, { name: e.target.value })} />
            <input className="input" aria-label={t.fieldValue} placeholder={t.fieldValue} type={f.hidden ? "password" : "text"} autoComplete="off" value={f.value} onChange={(e) => field(n, { value: e.target.value })} />
            <label className="check small"><input type="checkbox" checked={f.hidden} onChange={(e) => field(n, { hidden: e.target.checked })} />{t.hidden}</label>
            <button type="button" className="icon-btn" aria-label={t.removeField} onClick={() => set({ custom_fields: item.custom_fields.filter((_, i) => i !== n) })}><X size={16} /></button>
          </div>
        ))}
        <div><button type="button" className="btn" onClick={() => set({ custom_fields: [...item.custom_fields, { name: "", value: "", hidden: false }] })}><Plus size={15} />{t.addField}</button></div>
      </div>
      {error != null && <p className="error" role="alert">{errorText(error, t)}</p>}
      <div className="actions">
        <button className="btn primary" disabled={busy} title="Ctrl+S">{t.save}</button>
        <button type="button" className="btn" onClick={onCancel}>{t.cancel}</button>
      </div>
    </form>
      {picking && (
        <Dialog title={t.chooseIcon} onClose={() => setPicking(false)}>
          <div className="icons">{Object.entries(BUILTIN).map(([name, Icon]) => (
            <button type="button" key={name} aria-label={t.icons[name] ?? name} aria-pressed={!!item.icon && "builtin" in item.icon && item.icon.builtin === name}
              onClick={() => { set({ icon: { builtin: name } }); setPicking(false); }}><Icon size={20} /></button>
          ))}</div>
          <input ref={file} type="file" hidden accept="image/png,image/jpeg,image/webp,image/gif" onChange={(e) => {
            const f = e.target.files?.[0];
            if (f) imageToIcon(f).then((icon) => { set({ icon }); setPicking(false); }, () => toast(t.imageError));
          }} />
          <div className="row">
            <button type="button" className="btn" onClick={() => file.current?.click()}>{t.ownImage}</button>
            <button type="button" className="btn" onClick={() => { set({ icon: null }); setPicking(false); }}>{t.resetIcon}</button>
          </div>
        </Dialog>
      )}
      {generating && (
        <Dialog title={t.generator} onClose={() => setGenerating(false)}>
          <Generator onUse={(p) => { kind({ password: p }); setGenerating(false); }} onCancel={() => setGenerating(false)} />
        </Dialog>
      )}
  </>);
}
