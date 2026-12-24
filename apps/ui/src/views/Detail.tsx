import { Copy, ExternalLink, Eye, EyeOff, Pencil, Star, Trash2 } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { ApiError, type Item, type Summary, type Totp } from "../api/types";
import { Glyph } from "../components/Glyph";
import { Secret } from "../components/ui";
import { useApp } from "../context";
import { useT } from "../i18n";

export const isWeb = (uri: string) => /^https?:\/\//i.test(uri);

export function Detail({ item, summary, onEdit, onDelete, onFavorite }: {
  item: Item; summary: Summary; onEdit(): void; onDelete(): void; onFavorite(): void;
}) {
  const t = useT();
  const { api, copy, fail } = useApp();
  const k = item.kind;
  const date = (ms: number) => new Date(ms).toLocaleDateString(t.locale, { dateStyle: "medium" });

  return (
    <article className="page">
      <header className="head">
        <Glyph big icon={item.icon} type={k.type} name={item.name} />
        <div className="grow"><h1>{item.name}</h1></div>
        <button className={`icon-btn${summary.favorite ? " on" : ""}`} aria-pressed={summary.favorite} title={summary.favorite ? t.unfavorite : t.favorite} aria-label={summary.favorite ? t.unfavorite : t.favorite} onClick={onFavorite}>
          <Star size={18} fill={summary.favorite ? "currentColor" : "none"} /></button>
        <button className="icon-btn" title={t.remove} aria-label={t.remove} onClick={onDelete}><Trash2 size={18} /></button>
        {k.type !== "passkey" && <button className="btn" title="Ctrl+E" onClick={onEdit}><Pencil size={15} />{t.edit}</button>}
      </header>
      {summary.conflict && <p className="notice" style={{ marginBottom: 16 }}>{t.conflict}</p>}
      <dl className="values">
        {k.type === "login" && <>
          <Value label={t.username} value={k.username} />
          <Hidden label={t.password} value={k.password} />
          {k.totp && <TotpRow id={item.id} key={k.totp} />}
          {k.uris.filter(Boolean).map((u, n) => (
            <Value key={n} label={t.website} value={u} extra={isWeb(u) &&
              <button className="icon-btn" title={t.openSite} aria-label={t.openSite} onClick={() => void api.open_uri(u).catch(fail)}><ExternalLink size={17} /></button>} />
          ))}
        </>}
        {k.type === "card" && <>
          <Value label={t.holder} value={k.holder} />
          <Hidden label={t.number} value={k.number} display={k.number.replace(/\s/g, "").replace(/(.{4})(?=.)/g, "$1 ")} />
          <Value label={t.expiry} value={[k.exp_month, k.exp_year].filter(Boolean).join(" / ")} />
          <Hidden label={t.cvv} value={k.cvv} />
          <Value label={t.brand} value={k.brand} />
        </>}
        {k.type === "identity" && <>
          <Value label={t.title} value={k.title} /><Value label={t.firstName} value={k.first_name} /><Value label={t.lastName} value={k.last_name} />
          <Value label={t.email} value={k.email} /><Value label={t.phone} value={k.phone} /><Value label={t.address} value={k.address} />
        </>}
        {k.type === "passkey" && <><Value label={t.passkeyFor} value={k.rp_id} /><Value label={t.username} value={k.user_name} /></>}
        {item.custom_fields.map((f, n) => f.hidden ? <Hidden key={n} label={f.name} value={f.value} /> : <Value key={n} label={f.name} value={f.value} />)}
        <Value label={t.notes} value={item.notes} />
      </dl>
      {k.type === "passkey" && <p className="notice" style={{ marginTop: 16 }}>{t.passkeyInfo}</p>}
      {item.password_history.length > 0 && (
        <details className="history"><summary>{t.oldPasswords(item.password_history.length)}</summary>
          <ul>{item.password_history.map((h, n) => (
            <li key={n}><span className="small quiet">{date(h.changed_ms)}</span><div className="grow"><Secret value={h.password} shown /></div>
              <button className="icon-btn" aria-label={t.copy} title={t.copy} onClick={() => void copy(h.password, t.password)}><Copy size={16} /></button></li>
          ))}</ul>
        </details>
      )}
      <p className="meta"><span>{t.updated} {date(item.updated_ms)}</span><span>{t.created} {date(item.created_ms)}</span></p>
    </article>
  );
}

function Row({ label, value, children, extra }: { label: string; value: string; children: ReactNode; extra?: ReactNode }) {
  const t = useT();
  const { copy } = useApp();
  return (
    <div><div className="grow"><dt>{label}</dt><dd>{children}</dd></div>{extra}
      <button className="icon-btn" title={t.copy} aria-label={`${t.copy} ${label}`} onClick={() => void copy(value, label)}><Copy size={17} /></button></div>
  );
}
const Value = ({ label, value, extra }: { label: string; value: string; extra?: ReactNode }) =>
  value ? <Row label={label} value={value} extra={extra}>{value}</Row> : null;

function Hidden({ label, value, display }: { label: string; value: string; display?: string }) {
  const t = useT();
  const [shown, setShown] = useState(false);
  if (!value) return null;
  return (
    <Row label={label} value={value} extra={
      <button className="icon-btn" title={shown ? t.hide : t.show} aria-label={`${shown ? t.hide : t.show} ${label}`} onClick={() => setShown(!shown)}>{shown ? <EyeOff size={17} /> : <Eye size={17} />}</button>}>
      <Secret value={display ?? value} shown={shown} />
    </Row>
  );
}

function TotpRow({ id }: { id: string }) {
  const t = useT();
  const { api, copy } = useApp();
  const [totp, setTotp] = useState<Totp | null>(null);
  const [bad, setBad] = useState(false);
  useEffect(() => {
    let live = true;
    const load = () => api.totp_code(id).then((c) => live && setTotp(c), (e) => { if (live && e instanceof ApiError && (e.code === "invalid" || e.code === "unsupported")) setBad(true); });
    void load();
    const timer = setInterval(load, 1000);
    return () => { live = false; clearInterval(timer); };
  }, [api, id]);
  if (bad) return <div><div className="grow"><dt>{t.totp}</dt><dd className="error">{t.totpInvalid}</dd></div></div>;
  if (!totp) return null;
  const c = 2 * Math.PI * 13;
  const half = Math.ceil(totp.code.length / 2);
  return (
    <div><div className="grow"><dt>{t.totp}</dt><dd className="big">{totp.code.slice(0, half)} {totp.code.slice(half)}</dd></div>
      <svg className={`ring${totp.remaining <= 5 ? " soon" : ""}`} viewBox="0 0 32 32" role="img" aria-label={t.seconds(totp.remaining)}>
        <circle cx="16" cy="16" r="13" /><circle className="left" cx="16" cy="16" r="13" strokeDasharray={c} strokeDashoffset={c * (1 - totp.remaining / totp.period)} /></svg>
      <button className="icon-btn" title={t.copy} aria-label={`${t.copy} ${t.totp}`} onClick={() => void copy(totp.code, t.totp)}><Copy size={17} /></button></div>
  );
}
