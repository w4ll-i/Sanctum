import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ApiError, type Api, type Settings, type Status } from "./api/types";
import { AppContext, errorText, type Ctx } from "./context";
import { strings, StringsContext } from "./i18n";
import { Gate } from "./views/Gate";
import { Vault } from "./views/Vault";

interface Toast { id: number; text: string; action?: { label: string; run: () => void } }

export function App({ api }: { api: Api }) {
  const [status, setStatus] = useState<Status | null>(null);
  const [settings, setSettings] = useState<Settings | null>(null);
  const [fatal, setFatal] = useState<string | null>(null);
  const [toasts, setToasts] = useState<Toast[]>([]);
  const nextToast = useRef(0);

  const refresh = useCallback(async () => {
    try {
      const [st, se] = await Promise.all([api.status(), api.get_settings()]);
      setStatus(st);
      setSettings(se);
    } catch (e) {
      setFatal(errorText(e, strings("auto")));
    }
  }, [api]);

  useEffect(() => void refresh(), [refresh]);
  useEffect(() => api.on_locked(() => { setToasts([]); void refresh(); }), [api, refresh]);

  // Rust runs the auto-lock timer; the page only reports that someone is there.
  const unlocked = status?.state === "unlocked";
  useEffect(() => {
    if (!unlocked) return;
    let last = 0;
    const ping = () => {
      if (Date.now() - last < 5000) return;
      last = Date.now();
      api.activity().catch(() => {});
    };
    const events = ["pointerdown", "pointermove", "keydown", "wheel"] as const;
    events.forEach((e) => window.addEventListener(e, ping, { passive: true }));
    return () => events.forEach((e) => window.removeEventListener(e, ping));
  }, [api, unlocked]);

  const t = strings(settings?.language ?? "auto");
  useEffect(() => {
    document.documentElement.lang = t.locale;
    if (settings && settings.theme !== "auto") document.documentElement.dataset.theme = settings.theme;
    else delete document.documentElement.dataset.theme;
  }, [t, settings]);

  const ctx = useMemo<Ctx | null>(() => {
    if (!settings) return null;
    const toast: Ctx["toast"] = (text, action) => {
      const id = nextToast.current++;
      setToasts((all) => [...all.slice(-1), { id, text, action }]);
      setTimeout(() => setToasts((all) => all.filter((x) => x.id !== id)), action ? 7000 : 3500);
    };
    const fail = (e: unknown) => {
      if (e instanceof ApiError && e.code === "locked") void refresh();
      else toast(errorText(e, t));
    };
    return {
      api, settings, toast, fail,
      async updateSettings(patch) {
        const next = { ...settings, ...patch };
        try { await api.set_settings(next); setSettings(next); } catch (e) { fail(e); }
      },
      async copy(text, what) {
        try {
          await api.copy_text(text);
          toast(settings.clipboard_seconds ? `${t.copied(what)}. ${t.copyClears(settings.clipboard_seconds)}.` : t.copied(what));
        } catch (e) { fail(e); }
      },
    };
  }, [api, settings, t, refresh]);

  // Copying a selection also goes through Rust, which keeps it out of the clipboard history and clears it.
  const copy = useRef(ctx?.copy);
  copy.current = ctx?.copy;
  useEffect(() => {
    const onCopy = (e: ClipboardEvent) => {
      e.preventDefault();
      const field = document.activeElement;
      const typed = field instanceof HTMLInputElement || field instanceof HTMLTextAreaElement;
      if (typed && field.type === "password") return;
      const text = typed ? field.value.slice(field.selectionStart ?? 0, field.selectionEnd ?? 0) : String(document.getSelection() ?? "");
      if (!text) return;
      void copy.current?.(text, t.selection);
      if (e.type === "cut" && typed) document.execCommand("delete");
    };
    document.addEventListener("copy", onCopy);
    document.addEventListener("cut", onCopy);
    return () => { document.removeEventListener("copy", onCopy); document.removeEventListener("cut", onCopy); };
  }, [t]);

  if (fatal) return <div className="empty" role="alert"><p>{fatal}</p></div>;
  if (!status || !ctx) return null;
  return (
    <StringsContext value={t}>
      <AppContext value={ctx}>
        {unlocked ? <Vault status={status} /> : <Gate state={status.state as "new" | "locked"} onOpen={refresh} />}
        <div className="toasts" role="status">
          {toasts.map((x) => (
            <div className="toast" key={x.id}>
              {x.text}
              {x.action && <button onClick={() => { x.action!.run(); setToasts((all) => all.filter((y) => y.id !== x.id)); }}>{x.action.label}</button>}
            </div>
          ))}
        </div>
      </AppContext>
    </StringsContext>
  );
}
