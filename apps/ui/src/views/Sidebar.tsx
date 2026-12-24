import {
  ChevronRight, CreditCard, Ellipsis, Folder, FolderPlus, HeartPulse, IdCard, KeyRound, Layers, LockKeyhole, Pencil, Settings,
  Star, StickyNote, Trash2, UserRound, WandSparkles, type LucideIcon,
} from "lucide-react";
import { useEffect, useRef, useState, type DragEvent } from "react";
import type { ItemType, Summary } from "../api/types";
import { Mark } from "../components/ui";
import type { FolderNode } from "../folders";
import { useT } from "../i18n";

export type View =
  | { kind: "all" | "favorites" | "trash" | "health" | "generator" | "settings" }
  | { kind: "type"; type: ItemType } | { kind: "folder"; id: string };
export const sameView = (a: View, b: View) => JSON.stringify(a) === JSON.stringify(b);
export const DRAG = "application/x-sanctum-item";

const TYPES: [ItemType, LucideIcon][] = [["login", UserRound], ["card", CreditCard], ["secure_note", StickyNote], ["identity", IdCard], ["passkey", KeyRound]];

interface Props {
  view: View; items: Summary[]; tree: FolderNode[];
  onView(v: View): void; onNewFolder(parent: string | null): void; onRename(f: Summary): void; onDelete(f: Summary): void;
  onDrop(id: string, folder: string | null): void; onLock(): void;
}

export function Sidebar({ view, items, tree, onView, onNewFolder, onRename, onDelete, onDrop, onLock }: Props) {
  const t = useT();
  const [closed, setClosed] = useState<Set<string>>(new Set());
  const [menu, setMenu] = useState<{ folder: Summary; x: number; y: number } | null>(null);
  const [over, setOver] = useState<string | null>(null);
  const count = (f: (i: Summary) => boolean) => items.filter(f).length;

  const drop = (key: string, folder: string | null) => ({
    onDragOver: (e: DragEvent) => { if (e.dataTransfer.types.includes(DRAG)) { e.preventDefault(); setOver(key); } },
    onDragLeave: () => setOver(null),
    onDrop: (e: DragEvent) => { e.preventDefault(); setOver(null); const id = e.dataTransfer.getData(DRAG); if (id) onDrop(id, folder); },
  });
  const nav = (v: View, Icon: LucideIcon, label: string, n?: number, extra = {}) => (
    <button key={label} className={`nav${over === "root" && v.kind === "all" ? " drop" : ""}`} title={label} aria-current={sameView(view, v)} onClick={() => onView(v)} {...extra}>
      <Icon size={17} /><span className="ellipsis">{label}</span>{n !== undefined && <span className="count">{n}</span>}
    </button>
  );

  const row = ({ folder, depth, children }: FolderNode): React.ReactNode => {
    const open = !closed.has(folder.id);
    return (
      <li key={folder.id}>
        <div className="folder" style={{ paddingLeft: depth * 14 }} onContextMenu={(e) => { e.preventDefault(); setMenu({ folder, x: e.clientX, y: e.clientY }); }}>
          {children.length > 0
            ? <button className="twist" aria-expanded={open} aria-label={open ? t.collapse : t.expand}
                onClick={() => setClosed((s) => { const n = new Set(s); if (!n.delete(folder.id)) n.add(folder.id); return n; })}><ChevronRight size={14} /></button>
            : <span className="twist" />}
          <button className={`nav${over === folder.id ? " drop" : ""}`} style={{ minWidth: 0 }} aria-current={sameView(view, { kind: "folder", id: folder.id })}
            onClick={() => onView({ kind: "folder", id: folder.id })} {...drop(folder.id, folder.id)}>
            <Folder size={16} /><span className="ellipsis">{folder.name}</span>
          </button>
          <button className="icon-btn more" aria-label={`${t.folderMenu} ${folder.name}`} aria-expanded={menu?.folder.id === folder.id}
            onClick={(e) => { const r = e.currentTarget.getBoundingClientRect(); setMenu({ folder, x: r.left, y: r.bottom + 4 }); }}><Ellipsis size={16} /></button>
        </div>
        {open && children.length > 0 && <ul>{children.map(row)}</ul>}
      </li>
    );
  };

  return (
    <nav className="side">
      <div className="brand"><Mark /><span>Sanctum</span></div>
      <div className="scroll">
        {nav({ kind: "all" }, Layers, t.all, items.length, drop("root", null))}
        {nav({ kind: "favorites" }, Star, t.favorites, count((i) => i.favorite))}
        {TYPES.map(([type, Icon]) => { const n = count((i) => i.type === type); return n || type === "login" ? nav({ kind: "type", type }, Icon, t.typesPlural[type], n) : null; })}
        <div className="side-head">{t.folders}
          <button className="icon-btn" title={t.newFolder} aria-label={t.newFolder} onClick={() => onNewFolder(null)}><FolderPlus size={16} /></button>
        </div>
        <ul className="folders">{tree.map(row)}</ul>
      </div>
      {nav({ kind: "health" }, HeartPulse, t.healthShort, undefined, { title: t.health })}
      {nav({ kind: "generator" }, WandSparkles, t.generator)}
      {nav({ kind: "trash" }, Trash2, t.trash)}
      {nav({ kind: "settings" }, Settings, t.settings)}
      <button className="nav" title={`${t.lock} (Ctrl+L)`} onClick={onLock}><LockKeyhole size={17} /><span>{t.lock}</span></button>
      {menu && (
        <Menu x={menu.x} y={menu.y} onClose={() => setMenu(null)} entries={[
          { label: t.renameFolder, Icon: Pencil, run: () => onRename(menu.folder) },
          { label: t.subfolder, Icon: FolderPlus, run: () => onNewFolder(menu.folder.id) },
          { label: t.deleteFolder, Icon: Trash2, danger: true, run: () => onDelete(menu.folder) },
        ]} />
      )}
    </nav>
  );
}

export function Menu({ x, y, entries, onClose }: { x: number; y: number; onClose: () => void; entries: { label: string; Icon: LucideIcon; danger?: boolean; run: () => void }[] }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const back = document.activeElement as HTMLElement | null;
    ref.current?.querySelector("button")?.focus();
    const outside = (e: PointerEvent) => { if (!ref.current?.contains(e.target as Node)) onClose(); };
    window.addEventListener("pointerdown", outside);
    return () => { window.removeEventListener("pointerdown", outside); if (back?.isConnected) back.focus(); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  return (
    <div className="menu" role="menu" ref={ref} style={{ left: Math.min(x, window.innerWidth - 220), top: Math.min(y, window.innerHeight - entries.length * 34 - 16) }}
      onKeyDown={(e) => {
        if (e.key === "Escape") { e.stopPropagation(); onClose(); }
        const step = e.key === "ArrowDown" ? 1 : e.key === "ArrowUp" ? -1 : 0;
        if (!step) return;
        e.preventDefault();
        const all = [...ref.current!.querySelectorAll("button")];
        all[(all.indexOf(document.activeElement as HTMLButtonElement) + step + all.length) % all.length]?.focus();
      }}>
      {entries.map(({ label, Icon, danger, run }) => (
        <button key={label} role="menuitem" className={danger ? "danger" : ""} onClick={() => { onClose(); run(); }}><Icon size={16} />{label}</button>
      ))}
    </div>
  );
}
