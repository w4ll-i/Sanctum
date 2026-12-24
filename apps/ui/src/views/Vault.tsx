import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { blankItem, type Item, type ItemType, type Status, type Summary } from "../api/types";
import { Confirm, Dialog, Field, Mark, useAction } from "../components/ui";
import { errorText, useApp } from "../context";
import { descendants, folderTree, matches } from "../folders";
import { useT } from "../i18n";
import { Detail } from "./Detail";
import { Editor } from "./Editor";
import { Generator } from "./Generator";
import { List } from "./List";
import { HealthPage, TrashPage, useBreachCheck } from "./Pages";
import { ImportDialog, SettingsPage } from "./Settings";
import { Sidebar, type View } from "./Sidebar";

export function Vault({ status }: { status: Status }) {
  const t = useT();
  const { api, fail, toast } = useApp();
  const [all, setAll] = useState<Summary[] | null>(null);
  const [view, setView] = useState<View>({ kind: "all" });
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const [item, setItem] = useState<Item | null>(null);
  const [draft, setDraft] = useState<Item | null>(null);
  const [leaving, setLeaving] = useState<(() => void) | null>(null);
  const [folder, setFolder] = useState<{ parent: string | null; edit?: Summary } | null>(null);
  const [deleting, setDeleting] = useState<Summary | null>(null);
  const [importing, setImporting] = useState(false);
  const [warned, setWarned] = useState(false);
  const breaches = useBreachCheck();
  const dirty = useRef(false);
  /** Rust also needs to know: it asks before closing the window. */
  const setDirty = (value: boolean) => {
    if (value === dirty.current) return;
    dirty.current = value;
    api.unsaved(value).catch(() => {});
  };
  const search = useRef<HTMLInputElement>(null);

  // eslint-disable-next-line react-hooks/exhaustive-deps
  const reload = useCallback(async () => { try { setAll(await api.list()); } catch (e) { fail(e); } }, [api]);
  useEffect(() => void reload(), [reload]);

  const { items, tree, byId } = useMemo(() => {
    const list = all ?? [];
    return {
      items: list.filter((i) => i.type !== "folder").sort((a, b) => a.name.localeCompare(b.name, t.locale, { sensitivity: "base" })),
      tree: folderTree(list.filter((i) => i.type === "folder"), t.locale), byId: new Map(list.map((i) => [i.id, i])),
    };
  }, [all, t.locale]);
  const shown = useMemo(() => {
    const inside = view.kind === "folder" ? descendants(view.id, tree) : null;
    return items.filter((i) =>
      (view.kind !== "favorites" || i.favorite) && (view.kind !== "type" || i.type === view.type) &&
      (!inside || (i.folder_id !== null && inside.has(i.folder_id))) && (!query.trim() || matches(i, query.trim())));
  }, [items, tree, view, query]);

  const current = selected ? byId.get(selected) : undefined;
  // The opened item is fetched whole, and forgotten as soon as another is chosen.
  useEffect(() => {
    setItem((old) => (old?.id === selected ? old : null));
    if (!selected) return;
    let live = true;
    api.get_item(selected).then((i) => live && setItem(i), (e) => { if (live) { setSelected(null); fail(e); } });
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api, selected, current?.updated_ms, current?.favorite, current?.folder_id]);

  /** Runs `next`, after asking if unsaved changes would be lost. */
  const guard = (next: () => void) => {
    const leave = () => { setDirty(false); setDraft(null); next(); };
    if (draft && dirty.current) setLeaving(() => leave); else leave();
  };
  const select = (id: string) => { if (id !== selected || draft) guard(() => setSelected(id)); };
  const go = (v: View) => guard(() => { setView(v); setQuery(""); setSelected(null); });
  const open = (id: string) => guard(() => { setView({ kind: "all" }); setQuery(""); setSelected(id); });
  const create = (type: ItemType) => guard(() => {
    if (["trash", "health", "generator", "settings"].includes(view.kind)) setView({ kind: "all" });
    setSelected(null);
    setDraft({ ...blankItem(type, view.kind === "folder" ? view.id : null), favorite: view.kind === "favorites" });
  });
  const edit = () => { if (item && item.kind.type !== "passkey") { setDirty(false); setDraft(item); } };
  // Never waits for an answer: someone who locks wants it locked, unsaved changes included.
  const lock = () => void api.lock().catch(fail);

  const save = async (next: Item) => {
    // The list may have changed while the form was open: a star, a move, a deleted folder.
    const now = byId.get(next.id);
    const folder_id = now && next.folder_id === draft?.folder_id ? now.folder_id : next.folder_id;
    const saved = await api.save_item({
      ...next, favorite: now?.favorite ?? next.favorite, folder_id: folder_id && byId.has(folder_id) ? folder_id : null });
    setDirty(false);
    await reload();
    setItem(saved);
    setDraft(null);
    setSelected(saved.id);
    toast(t.saved);
  };
  const remove = async (s: Summary) => {
    try {
      await api.delete_item(s.id);
      if (s.id === selected) setSelected(null);
      if (view.kind === "folder" && view.id === s.id) setView({ kind: "all" });
      await reload();
      toast(t.trashed, s.type === "folder" ? undefined : { label: t.undo, run: () => void api.restore_item(s.id).then(reload, fail) });
    } catch (e) { fail(e); }
  };
  const favorite = async (s: Summary) => { try { await api.set_favorite(s.id, !s.favorite); await reload(); } catch (e) { fail(e); } };
  const move = async (id: string, to: string | null) => { try { await api.move_items([id], to); await reload(); } catch (e) { fail(e); } };

  const quitting = useRef(() => {});
  quitting.current = () => {
    if (draft && dirty.current) setLeaving(() => () => { setDirty(false); void api.quit(); });
    else void api.quit();
  };
  useEffect(() => api.on_quit_requested(() => quitting.current()), [api]);

  const keys = useRef<(e: KeyboardEvent) => void>(() => {});
  keys.current = (e) => {
    if (!(e.ctrlKey || e.metaKey) || e.altKey || e.shiftKey) return;
    const key = e.key.toLowerCase();
    if (key === "l") lock();
    else if (document.querySelector("dialog[open]")) return;
    else if (key === "n") create("login");
    else if (key === "e" && !draft) edit();
    else if (key === "s" && draft) document.querySelector<HTMLFormElement>("form.editor")?.requestSubmit();
    else if (key === "f") {
      if (search.current) search.current.focus();
      else { go({ kind: "all" }); setTimeout(() => search.current?.focus()); }
    } else return;
    e.preventDefault();
  };
  useEffect(() => {
    const h = (e: KeyboardEvent) => keys.current(e);
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, []);

  if (!all) return null;
  const summary = current;
  const wide = view.kind === "trash" || view.kind === "health" || view.kind === "generator" || view.kind === "settings";
  const title = view.kind === "folder" ? (byId.get(view.id)?.name ?? "") : view.kind === "type" ? t.typesPlural[view.type] : view.kind === "favorites" ? t.favorites : t.all;

  return (
    <div className={`vault${wide ? " wide" : ""}`}>
      <Sidebar view={view} items={items} tree={tree} onView={go} onNewFolder={(parent) => setFolder({ parent })} onRename={(f) => setFolder({ parent: f.folder_id, edit: f })}
        onDelete={setDeleting} onDrop={(id, to) => void move(id, to)} onLock={lock} />
      {wide ? (
        <main className="detail">
          {view.kind === "health" && <HealthPage items={items} check={breaches} onOpen={open} />}
          {view.kind === "trash" && <TrashPage onChanged={reload} />}
          {view.kind === "generator" && <div className="page"><h1 style={{ marginBottom: 24 }}>{t.generator}</h1><Generator /></div>}
          {view.kind === "settings" && <SettingsPage status={status} onImport={() => setImporting(true)} />}
        </main>
      ) : <>
        <List items={shown} title={title} query={query} selected={selected} searchRef={search} onQuery={setQuery} onSelect={select}
          onOpen={(id) => { if (id === selected) edit(); else select(id); }} onNew={create}
          notice={status.unreadable > 0 && !warned ? t.unreadable(status.unreadable) : undefined} onNoticeRead={() => setWarned(true)}
          empty={<div className="empty">{query.trim() ? <p>{t.noResults(query.trim())}</p> : items.length ? <p>{t.emptyFolder}</p>
            : <><h2>{t.emptyTitle}</h2><p>{t.emptyText}</p><button className="btn primary" onClick={() => setImporting(true)}>{t.importAction}</button></>}</div>} />
        <main className="detail">
          {draft ? <Editor key={draft.id + draft.kind.type} initial={draft} tree={tree} onDirty={setDirty} onSave={save} onCancel={() => guard(() => {})} />
            : item && summary && item.id === selected ? <Detail key={item.id} item={item} summary={summary} onEdit={edit} onDelete={() => void remove(summary)} onFavorite={() => void favorite(summary)} />
            : !selected && <div className="blank"><Mark />{items.length > 0 && <p>{t.pickItem}</p>}</div>}
        </main>
      </>}
      {leaving && <Confirm title={t.discardTitle} text={t.discardText} action={t.discard} cancel={t.keepEditing} onConfirm={leaving} onClose={() => { setLeaving(null); if (dirty.current) api.unsaved(true).catch(() => {}); }} />}
      {deleting && <Confirm title={t.deleteFolder} text={t.deleteFolderText(deleting.name)} action={t.deleteFolder} onConfirm={() => void remove(deleting)} onClose={() => setDeleting(null)} />}
      {folder && <FolderDialog {...folder} onClose={() => setFolder(null)} onDone={reload} />}
      {importing && <ImportDialog onClose={() => setImporting(false)} onDone={reload} />}
    </div>
  );
}

function FolderDialog({ parent, edit, onClose, onDone }: { parent: string | null; edit?: Summary; onClose(): void; onDone(): Promise<void> }) {
  const t = useT();
  const { api } = useApp();
  const [name, setName] = useState(edit?.name ?? "");
  const { busy, error, run } = useAction();
  const submit = (e: FormEvent) => {
    e.preventDefault();
    void run(async () => {
      const base = edit ? await api.get_item(edit.id) : blankItem("folder", parent);
      await api.save_item({ ...base, name: name.trim() });
      await onDone();
      onClose();
    });
  };
  return (
    <Dialog title={edit ? t.renameFolder : parent ? t.subfolder : t.newFolder} onClose={onClose}>
      <form className="stack" onSubmit={submit}>
        <Field label={t.folderName}>{(id) => <input id={id} className="input" autoFocus autoComplete="off" spellCheck={false} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
        {error != null && <p className="error" role="alert">{errorText(error, t)}</p>}
        <div className="row"><button className="btn primary" disabled={busy || !name.trim()}>{t.save}</button><button type="button" className="btn" onClick={onClose}>{t.cancel}</button></div>
      </form>
    </Dialog>
  );
}
