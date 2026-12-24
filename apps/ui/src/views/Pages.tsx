import { useCallback, useEffect, useState } from "react";
import type { Breaches, Health, Summary } from "../api/types";
import { Glyph } from "../components/Glyph";
import { Confirm } from "../components/ui";
import { useApp } from "../context";
import { useT } from "../i18n";

function Lines({ ids, byId, note, onOpen }: { ids: string[]; byId: Map<string, Summary>; note?: (id: string) => string; onOpen(id: string): void }) {
  return (
    <ul className="lines">{ids.flatMap((id) => {
      const i = byId.get(id);
      return i ? [<li key={id}><button className="open" onClick={() => onOpen(id)}><Glyph icon={i.icon} type={i.type} name={i.name} />
        <span className="grow"><span className="ellipsis" style={{ display: "block" }}>{i.name}</span><span className="small quiet">{note?.(id) ?? i.subtitle}</span></span></button></li>] : [];
    })}</ul>
  );
}

interface BreachCheck { result: Breaches | null; progress: { done: number; total: number } | null; start(): Promise<void> }

/** Lives as long as the vault is open, so that leaving the page neither stops the check nor loses its result. */
export function useBreachCheck(): BreachCheck {
  const { api, fail } = useApp();
  const [result, setResult] = useState<Breaches | null>(null);
  const [progress, setProgress] = useState<BreachCheck["progress"]>(null);
  useEffect(() => api.on_breach_progress((p) => setProgress((old) => old && p)), [api]);
  const start = async () => {
    if (progress) return;
    setProgress({ done: 0, total: 0 });
    setResult(null);
    try { setResult(await api.check_breaches()); } catch (e) { fail(e); } finally { setProgress(null); }
  };
  return { result, progress, start };
}

export function HealthPage({ items, check, onOpen }: { items: Summary[]; check: BreachCheck; onOpen(id: string): void }) {
  const t = useT();
  const { api, settings, fail } = useApp();
  const [health, setHealth] = useState<Health | null>(null);
  const { result: breaches, progress } = check;
  const byId = new Map(items.map((i) => [i.id, i]));

  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => { api.health().then(setHealth, fail); }, [api, items]);
  const good = health && !health.weak.length && !health.reused.length && !health.old.length;

  return (
    <div className="page">
      <h1>{t.health}</h1><p className="quiet" style={{ margin: "6px 0 24px" }}>{t.healthIntro}</p>
      <section className="section">
        <h2>{t.breached}</h2>
        {breaches && breaches.found.length > 0 && <Lines ids={breaches.found.map((f) => f.id)} byId={byId} onOpen={onOpen} note={(id) => t.breachedText(breaches.found.find((f) => f.id === id)!.count)} />}
        {breaches && breaches.found.length === 0 && breaches.checked > 0 && <p>{t.breachNone(breaches.checked)}</p>}
        {breaches && breaches.failed > 0 && <p className="error">{t.breachFailed(breaches.failed)}</p>}
        <p className="small quiet">{settings.breach_check ? t.breachIntro : t.breachOff}</p>
        {progress ? <div className="stack" style={{ gap: 6 }}><progress value={progress.total ? progress.done : undefined} max={progress.total || 1} /><span className="small quiet">{t.checking(progress.done, progress.total)}</span></div>
          : settings.breach_check && <div><button className="btn primary" onClick={() => void check.start()}>{t.breachCheck}</button></div>}
      </section>
      {good && <section className="section"><p>{t.healthGood}</p></section>}
      {health && health.weak.length > 0 && <section className="section"><h2>{t.weak}</h2><Lines ids={health.weak} byId={byId} onOpen={onOpen} /></section>}
      {health && health.reused.length > 0 && <section className="section"><h2>{t.reused}</h2>
        {health.reused.map((g) => <div key={g[0]}><p className="small quiet">{t.reusedText(g.length)}</p><Lines ids={g} byId={byId} onOpen={onOpen} /></div>)}</section>}
      {health && health.old.length > 0 && <section className="section"><h2>{t.old}</h2><Lines ids={health.old} byId={byId} onOpen={onOpen} /></section>}
    </div>
  );
}

export function TrashPage({ onChanged }: { onChanged(): Promise<void> }) {
  const t = useT();
  const { api, fail, toast } = useApp();
  const [items, setItems] = useState<Summary[] | null>(null);
  const [asking, setAsking] = useState(false);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const load = useCallback(() => api.list_trash().then(setItems, fail), [api]);
  useEffect(() => void load(), [load]);
  const restore = async (id: string) => {
    try { await api.restore_item(id); toast(t.restored); await Promise.all([load(), onChanged()]); } catch (e) { fail(e); }
  };
  if (!items) return null;
  return (
    <div className="page">
      <div className="head"><h1 className="grow">{t.trash}</h1>{items.length > 0 && <button className="btn danger" onClick={() => setAsking(true)}>{t.emptyTrash}</button>}</div>
      {items.length === 0 ? <p className="quiet">{t.trashEmpty}</p> : <>
        <p className="quiet">{t.trashIntro}</p>
        <ul className="lines" style={{ marginTop: 12 }}>{items.map((i) => (
          <li key={i.id}><Glyph icon={i.icon} type={i.type} name={i.name} /><div className="grow"><div className="ellipsis">{i.name}</div><div className="small quiet">{i.subtitle || t.types[i.type]}</div></div>
            <button className="btn" onClick={() => void restore(i.id)}>{t.restore}</button></li>
        ))}</ul></>}
      {asking && <Confirm title={t.emptyTrash} text={t.emptyTrashText(items.length)} action={t.emptyTrash} onClose={() => setAsking(false)}
        onConfirm={() => void api.empty_trash().then(load, fail)} />}
    </div>
  );
}
