import { CreditCard, IdCard, Plus, Search, Star, StickyNote, UserRound, X } from "lucide-react";
import { useEffect, useLayoutEffect, useRef, useState, type RefObject } from "react";
import type { ItemType, Summary } from "../api/types";
import { Glyph } from "../components/Glyph";
import { useT } from "../i18n";
import { DRAG, Menu } from "./Sidebar";

const ROW = 56;

export function List({ items, title, query, selected, searchRef, onQuery, onSelect, onOpen, onNew, empty, notice, onNoticeRead }: {
  items: Summary[]; title: string; query: string; selected: string | null; searchRef: RefObject<HTMLInputElement | null>;
  onQuery(q: string): void; onSelect(id: string): void; onOpen(id: string): void; onNew(type: ItemType): void; empty: React.ReactNode; notice?: string; onNoticeRead?(): void;
}) {
  const t = useT();
  const box = useRef<HTMLDivElement>(null);
  const [top, setTop] = useState(0);
  const [height, setHeight] = useState(800);
  const [menu, setMenu] = useState<{ x: number; y: number } | null>(null);

  useLayoutEffect(() => {
    const el = box.current!;
    const measure = () => setHeight(el.clientHeight || 800);
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const o = new ResizeObserver(measure);
    o.observe(el);
    return () => o.disconnect();
  }, []);
  const index = items.findIndex((i) => i.id === selected);
  useEffect(() => {
    const el = box.current!;
    if (index < 0) return;
    if (index * ROW < el.scrollTop) el.scrollTop = index * ROW;
    else if ((index + 1) * ROW > el.scrollTop + el.clientHeight && el.clientHeight) el.scrollTop = (index + 1) * ROW - el.clientHeight;
  }, [index]);

  const keys = (e: React.KeyboardEvent) => {
    const step = e.key === "ArrowDown" ? 1 : e.key === "ArrowUp" ? -1 : 0;
    if (step && items.length) {
      e.preventDefault();
      onSelect(items[Math.max(0, Math.min(items.length - 1, index + step))]!.id);
    } else if (e.key === "Enter" && index >= 0) { e.preventDefault(); onOpen(items[index]!.id); }
    else if (e.key === "Escape" && query) onQuery("");
  };
  const first = Math.max(0, Math.floor(top / ROW) - 5);
  const visible = items.slice(first, first + Math.ceil(height / ROW) + 10);

  return (
    <section className="list" aria-label={title}>
      <header>
        <div className="row" style={{ flexWrap: "nowrap" }}>
          <div className="search">
            <Search size={16} />
            <input ref={searchRef} className="input" type="text" aria-label={t.search} placeholder={`${t.search} (Ctrl+F)`} value={query} autoComplete="off" spellCheck={false}
              onChange={(e) => onQuery(e.target.value)} onKeyDown={keys} />
            {query && <button className="icon-btn" aria-label={t.clearSearch} onClick={() => { onQuery(""); searchRef.current?.focus(); }}><X size={16} /></button>}
          </div>
          <button className="btn primary" style={{ padding: "0 10px", minHeight: 38 }} title={`${t.add} (Ctrl+N)`} aria-label={t.add} aria-haspopup="menu"
            onClick={(e) => { const r = e.currentTarget.getBoundingClientRect(); setMenu({ x: r.left, y: r.bottom + 6 }); }}><Plus size={18} /></button>
        </div>
        <div className="row" style={{ justifyContent: "space-between", flexWrap: "nowrap" }}>
          <h2 className="ellipsis">{title}</h2><span className="small quiet" style={{ flex: "none" }}>{t.items(items.length)}</span>
        </div>
        {notice && <div className="notice warn" role="alert">{notice} <button className="link" onClick={onNoticeRead}>{t.close}</button></div>}
      </header>
      <div className="rows" ref={box} role="listbox" tabIndex={0} aria-label={title} aria-activedescendant={index >= 0 ? `row-${selected}` : undefined}
        onScroll={(e) => setTop(e.currentTarget.scrollTop)} onKeyDown={keys}>
        {items.length === 0 ? empty : (
          <div style={{ height: items.length * ROW }}>
            {visible.map((i, n) => (
              <div key={i.id} id={`row-${i.id}`} role="option" aria-selected={i.id === selected} className="item" style={{ top: (first + n) * ROW }} draggable
                onDragStart={(e) => { e.dataTransfer.setData(DRAG, i.id); e.dataTransfer.effectAllowed = "move"; }}
                onClick={() => onSelect(i.id)} onDoubleClick={() => onOpen(i.id)}>
                <Glyph icon={i.icon} type={i.type} name={i.name} />
                <div className="grow"><div className="name ellipsis">{i.name}</div><div className="sub ellipsis">{i.subtitle || t.types[i.type]}</div></div>
                {i.favorite && <Star className="star" size={14} fill="currentColor" aria-label={t.favorites} />}
              </div>
            ))}
          </div>
        )}
      </div>
      {menu && <Menu {...menu} onClose={() => setMenu(null)} entries={[
        { label: t.types.login, Icon: UserRound, run: () => onNew("login") }, { label: t.types.card, Icon: CreditCard, run: () => onNew("card") },
        { label: t.types.secure_note, Icon: StickyNote, run: () => onNew("secure_note") }, { label: t.types.identity, Icon: IdCard, run: () => onNew("identity") },
      ]} />}
    </section>
  );
}
