import { useState } from "react";
import { api, message, useLoad, type Agent, type Entry, type Report } from "../api";
import { Form, Problem, Time } from "../ui";

const EVENTS: Record<string, string> = {
  "decision.made": "Decision", "action.finished": "Tool finished", "approval.given": "Approved",
  "approval.refused": "Approval refused", "approval.used": "Approval used",
  "approval.not_used": "Approval not usable", "approval.expired": "Approval expired",
  "agent.registered": "Agent registered", "agent.updated": "Agent changed",
  "agent.suspended": "Agent suspended", "agent.resumed": "Agent resumed",
  "agent.key_rotated": "Key replaced", "agent.revoked_key_used": "Revoked key used",
  "policy.published": "Policy published", "action.saved": "Action saved", "user.added": "Person added",
};

function summary(entry: Entry) {
  const body = entry.content.body as Record<string, string>;
  return [body.action, body.result, body.outcome, body.reason, body.note, body.version && `Version ${body.version}`]
    .filter(Boolean).join(" · ");
}

function Verify() {
  const [report, setReport] = useState<Report>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const run = async () => {
    setBusy(true);
    setError("");
    try { setReport(await api<Report>("GET", "/audit/verify")); } catch (e) { setError(message(e)); }
    setBusy(false);
  };
  return (
    <section className="panel">
      <h2>Check the log</h2>
      <p className="quiet">Compares every entry with the chain and the signed checkpoints.</p>
      <button onClick={run} disabled={busy}>{busy ? "Checking" : "Check now"}</button>
      {report && <p role="status" className={report.ok ? "good-text" : "problem"}>{report.message}</p>}
      <Problem text={error} />
    </section>
  );
}

const localDay = (d: Date) =>
  `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;

function Export() {
  const agents = useLoad<Agent[]>("/agents");
  const [agent, setAgent] = useState("");
  const today = localDay(new Date());
  const [from, setFrom] = useState(today);
  const [to, setTo] = useState(today);
  const download = async () => {
    const query = new URLSearchParams({
      agent, start: new Date(`${from}T00:00:00`).toISOString(), end: new Date(`${to}T23:59:59.999`).toISOString(),
    });
    const bundle = await api<object>("GET", `/evidence?${query}`);
    const url = URL.createObjectURL(new Blob([JSON.stringify(bundle)], { type: "application/json" }));
    Object.assign(document.createElement("a"), { href: url, download: `${agent}-${from}-to-${to}.json` }).click();
    URL.revokeObjectURL(url);
  };
  return (
    <section className="panel">
      <h2>Export evidence</h2>
      <Form submit={download} label="Download file">
        <div className="filters">
          <label>Agent
            <select required value={agent} onChange={(e) => setAgent(e.target.value)}>
              <option value="">Choose an agent</option>
              {agents.data?.map((a) => <option key={a.id} value={a.id}>{a.name} ({a.id})</option>)}
            </select>
          </label>
          <label>From<input type="date" required max={to} value={from} onChange={(e) => setFrom(e.target.value)} /></label>
          <label>To<input type="date" required min={from} value={to} onChange={(e) => setTo(e.target.value)} /></label>
        </div>
      </Form>
    </section>
  );
}

export function AuditLog() {
  const [before, setBefore] = useState<number>();
  const { data, error } = useLoad<Entry[]>(`/audit?limit=50${before ? `&before=${before}` : ""}`, before ? undefined : 3000);
  return (
    <>
      <h1>Audit log</h1>
      <div className="panels"><Verify /><Export /></div>
      <Problem text={error} />
      {!!data?.length && (
        <div className="scroll">
          <table>
            <thead><tr><th>Entry</th><th>Time</th><th>Event</th><th>About</th><th>By</th><th>Summary</th></tr></thead>
            <tbody>
              {data.map((e) => (
                <tr key={e.seq}>
                  <td className="num">{e.seq}</td>
                  <td><Time iso={e.content.time} /></td>
                  <td>{EVENTS[e.event] ?? e.event}</td>
                  <td>{e.subject}</td>
                  <td>{e.content.actor}</td>
                  <td>
                    <details><summary>{summary(e) || "Details"}</summary>
                      <pre>{JSON.stringify(e.content.body, null, 2)}</pre>
                    </details>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="row">
        {before && <button onClick={() => setBefore(undefined)}>Newest</button>}
        {data?.length === 50 && <button onClick={() => setBefore(data[49].seq)}>Older entries</button>}
      </div>
    </>
  );
}
