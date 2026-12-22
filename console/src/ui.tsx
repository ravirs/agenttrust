import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { message, type Decision } from "./api";

const TONES: Record<string, string> = {
  allowed: "good", redeemed: "good", active: "good", approved: "good",
  denied: "bad", rejected: "bad", suspended: "bad",
  pending: "wait",
};
const WORDS: Record<string, string> = { redeemed: "approved and used", pending: "waiting" };

export const Badge = ({ value }: { value: string }) => (
  <span className={`badge ${TONES[value] ?? ""}`}>{WORDS[value] ?? value}</span>
);

export const Problem = ({ text }: { text: string }) =>
  text ? <p className="problem" role="alert">{text}</p> : null;

export function when(iso: string) {
  const date = new Date(iso);
  const today = date.toDateString() === new Date().toDateString();
  const time = date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  return today ? time : `${date.toLocaleDateString([], { day: "numeric", month: "short" })}, ${time}`;
}

export const Time = ({ iso }: { iso: string }) => (
  <time dateTime={iso} title={new Date(iso).toLocaleString()}>{when(iso)}</time>
);

/** The exact arguments, plus a dollar reading of any *_cents value. */
export function Arguments({ args }: { args: Decision["args"] }) {
  const names = Object.keys(args);
  if (!names.length) return <p className="quiet">No arguments</p>;
  return (
    <dl className="args">
      {names.map((name) => {
        const value = args[name];
        return (
          <div key={name}>
            <dt>{name}</dt>
            <dd>
              <code>{typeof value === "string" ? value : JSON.stringify(value)}</code>
              {name.endsWith("_cents") && typeof value === "number" && (
                <span className="quiet"> ${(value / 100).toLocaleString("en-US", { minimumFractionDigits: 2 })}</span>
              )}
            </dd>
          </div>
        );
      })}
    </dl>
  );
}

export function Dialog({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => ref.current?.showModal(), []);
  return (
    <dialog ref={ref} onClose={onClose} aria-labelledby="dialog-title">
      <header>
        <h2 id="dialog-title">{title}</h2>
        <button type="button" className="plain" onClick={() => ref.current?.close()}>Close</button>
      </header>
      {children}
    </dialog>
  );
}

/** A form that shows its own error and cannot be sent twice. */
export function Form({ submit, label, danger, children }: {
  submit: () => Promise<unknown>; label: string; danger?: boolean; children: ReactNode;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const send = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError("");
    try { await submit(); } catch (e) { setError(message(e)); } finally { setBusy(false); }
  };
  return (
    <form onSubmit={send}>
      {children}
      <Problem text={error} />
      <button className={danger ? "danger" : "primary"} disabled={busy}>{label}</button>
    </form>
  );
}
