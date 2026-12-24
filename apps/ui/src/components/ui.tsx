import { Eye, EyeOff } from "lucide-react";
import { useEffect, useId, useRef, useState, type InputHTMLAttributes, type ReactNode } from "react";
import { useApp } from "../context";
import { useT } from "../i18n";

export function Mark() { return <div className="mark" aria-hidden />; }

export function Secret({ value, shown }: { value: string; shown: boolean }) {
  const t = useT();
  // A fixed number of dots: the length of a password is nobody's business.
  if (!shown) return <div className="secret masked" aria-label={t.hidden}>••••••••••</div>;
  return (
    <div className="secret">
      {Array.from(value).map((c, i) => <span key={i} className={/\p{L}|\s/u.test(c) ? undefined : /\d/.test(c) ? "d" : "s"}>{c}</span>)}
    </div>
  );
}

export function Field({ label, children }: { label: string; children: (id: string) => ReactNode }) {
  const id = useId();
  return <div className="field"><label htmlFor={id}>{label}</label>{children(id)}</div>;
}

type PasswordProps = Omit<InputHTMLAttributes<HTMLInputElement>, "onChange" | "value"> & {
  label: string; value: string; onChange: (v: string) => void; extra?: ReactNode; meter?: boolean; startShown?: boolean;
};
export function PasswordField({ label, value, onChange, extra, meter, startShown = false, ...rest }: PasswordProps) {
  const t = useT();
  const [shown, setShown] = useState(startShown);
  return (
    <Field label={label}>{(id) => (
      <>
        <div className="with-actions">
          <input id={id} className="input mono" type={shown ? "text" : "password"} value={value} autoComplete="off" spellCheck={false}
            onChange={(e) => onChange(e.target.value)} {...rest} />
          <button type="button" className="icon-btn" title={shown ? t.hide : t.show} aria-label={shown ? t.hide : t.show} onClick={() => setShown(!shown)}>
            {shown ? <EyeOff size={17} /> : <Eye size={17} />}
          </button>
          {extra}
        </div>
        {meter && <Strength password={value} />}
      </>
    )}</Field>
  );
}

export function Strength({ password }: { password: string }) {
  const { api } = useApp();
  const t = useT();
  const [score, setScore] = useState(0);
  useEffect(() => {
    let live = true;
    api.score_password(password).then((n) => live && setScore(n), () => {});
    return () => { live = false; };
  }, [api, password]);
  if (!password) return null;
  const color = ["var(--red)", "var(--red)", "var(--amber)", "var(--accent)", "var(--accent)"][score];
  return (
    <div className="stack" style={{ gap: 5, ["--c" as string]: color }}>
      <div className="strength" aria-hidden>{[1, 2, 3, 4].map((n) => <i key={n} className={n <= Math.max(1, score) ? "on" : ""} />)}</div>
      <span className="small quiet">{t.strength[score]}</span>
    </div>
  );
}

export function Dialog({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  const id = useId();
  useEffect(() => {
    const d = ref.current!;
    d.showModal?.();
    return () => d.close?.();
  }, []);
  return (
    <dialog ref={ref} aria-labelledby={id} onCancel={(e) => { e.preventDefault(); onClose(); }}>
      <div className="stack"><h2 id={id}>{title}</h2>{children}</div>
    </dialog>
  );
}

export function Confirm({ title, text, action, cancel, onConfirm, onClose }: {
  title: string; text: string; action: string; cancel?: string; onConfirm: () => void; onClose: () => void;
}) {
  const t = useT();
  return (
    <Dialog title={title} onClose={onClose}>
      <p>{text}</p>
      <div className="row">
        <button className="btn danger" onClick={() => { onClose(); onConfirm(); }}>{action}</button>
        <button className="btn" onClick={onClose} autoFocus>{cancel ?? t.cancel}</button>
      </div>
    </Dialog>
  );
}

/** Runs one async action at a time and keeps its error. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const run = async (f: () => Promise<void>) => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try { await f(); } catch (e) { setError(e); } finally { setBusy(false); }
  };
  return { busy, error, run, clear: () => setError(null) };
}
