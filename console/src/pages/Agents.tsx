import { useState } from "react";
import { api, useLoad, type ActionType, type Agent, type Me, type Tier } from "../api";
import { Badge, Dialog, Form, Problem, Time } from "../ui";

const TIERS: { value: Tier; text: string }[] = [
  { value: "untrusted", text: "Untrusted: reads only" },
  { value: "supervised", text: "Supervised: every write needs approval" },
  { value: "trusted", text: "Trusted: reads and writes within limits" },
];
const BLANK = { id: "", name: "", owner: "", purpose: "", environment: "production", tier: "untrusted" as Tier, allowed_tools: [] as string[] };

function Editor({ agent, onSaved, onClose }: { agent?: Agent; onSaved: () => void; onClose: () => void }) {
  const [form, setForm] = useState(agent
    ? { id: agent.id, name: agent.name, owner: agent.owner, purpose: agent.purpose, environment: agent.environment, tier: agent.tier, allowed_tools: agent.allowed_tools }
    : BLANK);
  const [key, setKey] = useState("");
  const actions = useLoad<ActionType[]>("/actions");
  const field = (name: "id" | "name" | "owner" | "purpose" | "environment", label: string) => (
    <label>{label}
      <input required value={form[name]} disabled={name === "id" && !!agent}
        onChange={(e) => setForm({ ...form, [name]: e.target.value })} />
    </label>
  );
  const save = async () => {
    if (agent) {
      const { id, ...changes } = form;
      await api("PATCH", `/agents/${id}`, changes);
      onSaved();
      onClose();
    } else {
      setKey((await api<{ key: string }>("POST", "/agents", form)).key);
      onSaved();
    }
  };
  if (key) return <NewKey value={key} onClose={onClose} />;
  return (
    <Dialog title={agent ? `Edit ${agent.name}` : "Register an agent"} onClose={onClose}>
      <Form submit={save} label={agent ? "Save changes" : "Register and get key"}>
        {field("id", agent ? "Id" : "Id, such as refund-agent")}
        {field("name", "Name")}
        {field("owner", "Owner")}
        {field("purpose", "Purpose")}
        {field("environment", "Environment")}
        <label>Trust tier
          <select value={form.tier} onChange={(e) => setForm({ ...form, tier: e.target.value as Tier })}>
            {TIERS.map((t) => <option key={t.value} value={t.value}>{t.text}</option>)}
          </select>
        </label>
        <fieldset>
          <legend>Allowed tools</legend>
          {actions.data?.map((a) => (
            <label key={a.name} className="check">
              <input type="checkbox" checked={form.allowed_tools.includes(a.name)}
                onChange={(e) => setForm({ ...form, allowed_tools: e.target.checked
                  ? [...form.allowed_tools, a.name] : form.allowed_tools.filter((t) => t !== a.name) })} />
              <span><code>{a.name}</code> <span className="quiet">{a.kind}. {a.description}</span></span>
            </label>
          ))}
        </fieldset>
      </Form>
    </Dialog>
  );
}

const NewKey = ({ value, onClose }: { value: string; onClose: () => void }) => (
  <Dialog title="Agent key" onClose={onClose}>
    <p>Copy this key now. It is not shown again.</p>
    <pre className="key">{value}</pre>
  </Dialog>
);

function Switch({ agent, onSaved, onClose }: { agent: Agent; onSaved: () => void; onClose: () => void }) {
  const [reason, setReason] = useState("");
  const active = agent.status === "active";
  const submit = async () => {
    await api("POST", `/agents/${agent.id}/${active ? "suspend" : "resume"}`, { reason });
    onSaved();
    onClose();
  };
  return (
    <Dialog title={`${active ? "Suspend" : "Resume"} ${agent.name}`} onClose={onClose}>
      <p>{active
        ? "Its next call is denied, and approvals it is waiting for are cancelled. A tool that is already running is not interrupted."
        : "It can act again under the current policy. Cancelled approvals stay cancelled."}</p>
      <Form submit={submit} label={active ? "Suspend agent" : "Resume agent"} danger={active}>
        <label>Reason<input required value={reason} maxLength={500} onChange={(e) => setReason(e.target.value)} /></label>
      </Form>
    </Dialog>
  );
}

function Rotate({ agent, onClose }: { agent: Agent; onClose: () => void }) {
  const [key, setKey] = useState("");
  if (key) return <NewKey value={key} onClose={onClose} />;
  return (
    <Dialog title={`Replace the key for ${agent.name}`} onClose={onClose}>
      <p>The current key stops working at once.</p>
      <Form danger label="Replace key" submit={async () =>
        setKey((await api<{ key: string }>("POST", `/agents/${agent.id}/rotate-key`)).key)}>{null}</Form>
    </Dialog>
  );
}

export function Agents({ me }: { me: Me }) {
  const { data, error, reload } = useLoad<Agent[]>("/agents", 5000);
  const [dialog, setDialog] = useState<{ kind: "new" | "edit" | "switch" | "rotate"; agent?: Agent }>();
  const close = () => setDialog(undefined);
  const admin = me.role === "admin";
  return (
    <>
      <div className="title">
        <h1>Agents</h1>
        {admin && <button className="primary" onClick={() => setDialog({ kind: "new" })}>Register an agent</button>}
      </div>
      <Problem text={error} />
      {data?.length === 0 && <p className="empty">No agents yet. An agent that is not registered cannot act.</p>}
      {!!data?.length && (
        <div className="scroll">
          <table>
            <thead><tr><th>Agent</th><th>Owner</th><th>Tier</th><th>Allowed tools</th><th>Last decision</th><th>Status</th>{admin && <th><span className="sr">Controls</span></th>}</tr></thead>
            <tbody>
              {data.map((a) => (
                <tr key={a.id}>
                  <td><strong>{a.name}</strong><br /><span className="quiet">{a.purpose}</span></td>
                  <td>{a.owner}</td>
                  <td>{a.tier}</td>
                  <td className="tools">{a.allowed_tools.map((t) => <code key={t}>{t}</code>)}</td>
                  <td>{a.last_seen ? <Time iso={a.last_seen} /> : "Never"}</td>
                  <td><Badge value={a.status} /></td>
                  {admin && (
                    <td className="controls">
                      <button onClick={() => setDialog({ kind: "edit", agent: a })}>Edit</button>
                      <button onClick={() => setDialog({ kind: "rotate", agent: a })}>Replace key</button>
                      <button className={a.status === "active" ? "danger" : ""} onClick={() => setDialog({ kind: "switch", agent: a })}>
                        {a.status === "active" ? "Suspend" : "Resume"}
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {dialog?.kind === "new" && <Editor onSaved={reload} onClose={close} />}
      {dialog?.kind === "edit" && <Editor agent={dialog.agent} onSaved={reload} onClose={close} />}
      {dialog?.kind === "switch" && <Switch agent={dialog.agent!} onSaved={reload} onClose={close} />}
      {dialog?.kind === "rotate" && <Rotate agent={dialog.agent!} onClose={close} />}
    </>
  );
}
