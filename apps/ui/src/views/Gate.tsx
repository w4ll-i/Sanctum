import { useEffect, useState, type FormEvent } from "react";
import { ApiError } from "../api/types";
import { Field, Mark, PasswordField, useAction } from "../components/ui";
import { errorText, useApp } from "../context";
import { useT } from "../i18n";

export const MIN_PASSWORD = 12;
type Step = "create" | "unlock" | "recover" | "offer";

export function Gate({ state, onOpen }: { state: "new" | "locked"; onOpen: () => Promise<void> }) {
  const { api } = useApp();
  const t = useT();
  const [step, setStep] = useState<Step>(state === "new" ? "create" : "unlock");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [code, setCode] = useState("");
  const [recoveryKey, setRecoveryKey] = useState("");
  const [mismatch, setMismatch] = useState(false);
  const { busy, error, run, clear } = useAction();

  // If the vault locks again while a new recovery key is on screen, start over.
  useEffect(() => api.on_locked(() => { setPassword(""); setConfirm(""); setRecoveryKey(""); setStep("unlock"); }), [api]);

  const go = (next: Step) => { setPassword(""); setConfirm(""); setCode(""); setMismatch(false); clear(); setStep(next); };
  const edit = (set: (v: string) => void) => (v: string) => { set(v); setMismatch(false); if (error) clear(); };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (step !== "unlock" && password !== confirm) return setMismatch(true);
    void run(async () => {
      if (step === "unlock") { await api.unlock(password); return onOpen(); }
      if (step === "recover") { await api.recover(code, password); return onOpen(); }
      await api.create_vault(password);
      setConfirm("");
      setStep("offer"); // keeps the password a moment, to create the recovery key
    });
  };

  const message = mismatch ? t.noMatch
    : error instanceof ApiError && step === "recover" && error.code !== "internal" && error.code !== "io" ? t.wrongRecovery
    : error ? errorText(error, t) : null;

  return (
    <div className="gate">
      <div className="door"><Mark /></div>
      <main>
        {step === "offer" ? (
          <div className="pane">
            <h1>{recoveryKey ? t.recoverySaveTitle : t.recoveryOfferTitle}</h1>
            <p className="quiet">{recoveryKey ? t.recoverySaveIntro : t.recoveryOfferIntro}</p>
            {recoveryKey && <div className="recovery-code">{recoveryKey}</div>}
            {message && <p className="error" role="alert">{message}</p>}
            <div className="row">
              {recoveryKey
                ? <button className="btn primary" onClick={() => void onOpen()}>{t.recoverySaved}</button>
                : <>
                    <button className="btn primary" disabled={busy} onClick={() => void run(async () => { setRecoveryKey(await api.create_recovery_key(password)); setPassword(""); })}>{t.recoveryCreate}</button>
                    <button className="btn" disabled={busy} onClick={() => void onOpen()}>{t.recoveryLater}</button>
                  </>}
            </div>
          </div>
        ) : (
          <form onSubmit={submit} key={step}>
            <h1>{step === "create" ? t.createTitle : step === "unlock" ? t.unlockTitle : t.recoverTitle}</h1>
            {step !== "unlock" && <p className="quiet">{step === "create" ? t.createIntro : t.recoverIntro}</p>}
            {step === "recover" && (
              <Field label={t.recoveryKey}>{(id) => (
                <input id={id} className="input mono" autoFocus autoComplete="off" spellCheck={false} value={code} onChange={(e) => edit(setCode)(e.target.value)} />
              )}</Field>
            )}
            <PasswordField label={step === "recover" ? t.newMasterPassword : t.masterPassword} value={password} onChange={edit(setPassword)}
              autoFocus={step !== "recover"} meter={step !== "unlock"} disabled={busy} />
            {step !== "unlock" && <>
              <p className="small quiet">{t.minLength(MIN_PASSWORD)}</p>
              <PasswordField label={t.confirmPassword} value={confirm} onChange={edit(setConfirm)} disabled={busy} />
            </>}
            {message && <p className="error" role="alert">{message}</p>}
            <div className="row">
              <button className="btn primary" disabled={busy || !password || (step !== "unlock" && Array.from(password).length < MIN_PASSWORD) || (step === "recover" && !code.trim())}>
                {step === "create" ? (busy ? t.creating : t.create) : step === "unlock" ? (busy ? t.unlocking : t.unlock) : t.recoverAction}
              </button>
              {step === "unlock" && <button type="button" className="link" onClick={() => go("recover")}>{t.forgot}</button>}
              {step === "recover" && <button type="button" className="link" onClick={() => go("unlock")}>{t.backToUnlock}</button>}
            </div>
          </form>
        )}
      </main>
    </div>
  );
}
