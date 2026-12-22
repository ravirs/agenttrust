import { useState } from "react";
import { api, message, useLoad, type Me, type Policy } from "../api";
import { Form, Problem, Time } from "../ui";

interface Check { approval_rules: Record<string, string>; log_only: string[] }

export function Policies({ me }: { me: Me }) {
  const { data, error, reload } = useLoad<Policy[]>("/policies");
  const [shown, setShown] = useState<number>();
  const [draft, setDraft] = useState<string>();
  const [note, setNote] = useState("");
  const [status, setStatus] = useState("");
  if (!data) return <><h1>Policies</h1><Problem text={error} /></>;
  const latest = data[0];
  const viewed = data.find((p) => p.version === shown) ?? latest;
  const editing = draft !== undefined;

  const check = () =>
    api<Check>("POST", "/policies/check", { text: draft }).then(
      (r) => setStatus(`The policy is valid. ${Object.keys(r.approval_rules).length} rules ask for approval and ${r.log_only.length} are log-only.`),
      (e) => setStatus(message(e)),
    );
  const publish = async () => {
    const saved = await api<Policy>("POST", "/policies", { text: draft, note, base_version: latest.version });
    setDraft(undefined);
    setNote("");
    setShown(undefined);
    setStatus(`Version ${saved.version} is in force.`);
    reload();
  };

  return (
    <>
      <h1>Policies</h1>
      <p className="lead">Version {latest.version} is in force. Publishing a new version applies it to the next call.</p>
      <Problem text={error} />
      <div className="split">
        <ol className="versions" reversed>
          {data.map((p) => (
            <li key={p.version}>
              <button aria-pressed={p.version === viewed.version} disabled={editing}
                onClick={() => { setShown(p.version); setStatus(""); }}>
                <strong>Version {p.version}</strong>
                <span>{p.note || "No note"}</span>
                <span className="quiet">{p.author.replace("user:", "")}, <Time iso={p.created_at} /></span>
              </button>
            </li>
          ))}
        </ol>
        <section>
          {editing ? (
            <Form submit={publish} label={`Publish version ${latest.version + 1}`}>
              <label>Policy text
                <textarea spellCheck={false} rows={26} value={draft}
                  onChange={(e) => { setDraft(e.target.value); setStatus(""); }} />
              </label>
              <label>What changed
                <input required maxLength={500} value={note} onChange={(e) => setNote(e.target.value)} />
              </label>
              <div className="row">
                <button type="button" onClick={check}>Check</button>
                <button type="button" onClick={() => { setDraft(undefined); setStatus(""); }}>Discard draft</button>
              </div>
              {status && <p role="status">{status}</p>}
            </Form>
          ) : (
            <>
              {status && <p role="status">{status}</p>}
              <pre className="policy" tabIndex={0}>{viewed.text}</pre>
              {me.role === "admin" && (
                <button onClick={() => { setDraft(viewed.text); setStatus(""); }}>
                  {viewed === latest ? "Edit" : `Start from version ${viewed.version}`}
                </button>
              )}
            </>
          )}
        </section>
      </div>
    </>
  );
}
