import { useState } from "react";
import { api, message, useLoad, type Agent, type Decision } from "../api";
import { Arguments, Badge, Dialog, Problem, Time } from "../ui";

interface Replay { same: boolean; policy_version: number; reason: string }

function Detail({ item, onClose }: { item: Decision; onClose: () => void }) {
  const [replay, setReplay] = useState("");
  const run = () =>
    api<Replay>("POST", `/decisions/${item.id}/replay`).then(
      (r) => setReplay(r.same
        ? `Same result under policy version ${r.policy_version}.`
        : `Different result under policy version ${r.policy_version}: ${r.reason}`),
      (e) => setReplay(message(e)),
    );
  return (
    <Dialog title={`${item.action} on ${item.resource}`} onClose={onClose}>
      <p><Badge value={item.state} /> {item.reason}</p>
      {item.shadow && (
        <p className="quiet">Not enforced: {item.shadow.rules.join(", ")} would have answered {item.shadow.result}.</p>
      )}
      <Arguments args={item.args} />
      {item.approvals.map((a) => (
        <p key={a.label}>{a.user} {a.approved ? "approved" : "denied"} for {a.label}: {a.reason}</p>
      ))}
      <dl className="facts">
        <div><dt>Agent</dt><dd>{item.agent_name}</dd></div>
        <div><dt>Rules</dt><dd>{item.rules.join(", ")}</dd></div>
        <div><dt>Policy</dt><dd>Version {item.policy_version}</dd></div>
        <div><dt>Tool result</dt><dd>{item.outcome ?? "Not reported"}</dd></div>
        <div><dt>Decision</dt><dd><code>{item.id}</code></dd></div>
        {item.trace_id && <div><dt>Trace</dt><dd><code>{item.trace_id}</code></dd></div>}
      </dl>
      <button onClick={run}>Replay this decision</button>
      {replay && <p role="status">{replay}</p>}
    </Dialog>
  );
}

export function Activity() {
  const [agent, setAgent] = useState("");
  const [result, setResult] = useState("");
  const [open, setOpen] = useState<Decision>();
  const agents = useLoad<Agent[]>("/agents");
  const query = new URLSearchParams({ limit: "100", ...(agent && { agent }), ...(result && { result }) });
  const { data, error } = useLoad<Decision[]>(`/decisions?${query}`, 3000);
  return (
    <>
      <h1>Activity</h1>
      <div className="filters">
        <label>Agent
          <select value={agent} onChange={(e) => setAgent(e.target.value)}>
            <option value="">All agents</option>
            {agents.data?.map((a) => <option key={a.id} value={a.id}>{a.name} ({a.id})</option>)}
          </select>
        </label>
        <label>First answer
          <select value={result} onChange={(e) => setResult(e.target.value)}>
            <option value="">Any</option>
            <option value="allow">Allowed</option>
            <option value="deny">Denied</option>
            <option value="hold">Held</option>
          </select>
        </label>
      </div>
      <Problem text={error} />
      {data?.length === 0 && <p className="empty">No decisions match.</p>}
      {!!data?.length && (
        <div className="scroll">
          <table>
            <thead><tr><th>Time</th><th>Agent</th><th>Action</th><th>Now</th><th>Why</th></tr></thead>
            <tbody>
              {data.map((d) => (
                <tr key={d.id}>
                  <td><Time iso={d.created_at} /></td>
                  <td>{d.agent_name}</td>
                  <td><button className="link" onClick={() => setOpen(d)}><code>{d.action}</code></button> <span className="quiet">{d.resource}</span></td>
                  <td><Badge value={d.state} /></td>
                  <td>{d.reason}{d.shadow && <span className="quiet"> (log-only: {d.shadow.result})</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {open && <Detail item={open} onClose={() => setOpen(undefined)} />}
    </>
  );
}
