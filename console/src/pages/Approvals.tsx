import { useEffect, useState } from "react";
import { api, message, useLoad, type Decision, type Me } from "../api";
import { Arguments, Problem, Time } from "../ui";

function minutesLeft(iso: string) {
  const seconds = Math.max(0, Math.round((Date.parse(iso) - Date.now()) / 1000));
  return seconds >= 60 ? `${Math.floor(seconds / 60)} min left` : `${seconds} s left`;
}

function Request({ item, me, onDone }: { item: Decision; me: Me; onDone: () => void }) {
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const signed = item.approvals.map((a) => a.label);
  const open = item.labels.filter((l) => !signed.includes(l));
  const mine = me.role === "approver" && open.some((l) => me.groups.includes(l));

  const answer = async (approve: boolean) => {
    if (!reason.trim()) return setError("Give a reason. It is kept in the audit log.");
    setBusy(true);
    setError("");
    try {
      await api("POST", `/approvals/${item.id}`, { approve, reason });
      onDone();
    } catch (e) {
      setError(message(e));
      setBusy(false);
    }
  };

  return (
    <article className="request">
      <header>
        <h2><code>{item.action}</code> on {item.resource}</h2>
        <span className="quiet">{minutesLeft(item.expires_at!)}</span>
      </header>
      <Arguments args={item.args} />
      <dl className="facts">
        <div><dt>Agent</dt><dd>{item.agent_name} <span className="quiet">({item.tier})</span></dd></div>
        <div><dt>Purpose</dt><dd>{item.purpose}</dd></div>
        <div><dt>Held by</dt><dd>{item.rules.join(", ")}</dd></div>
        <div><dt>Asked at</dt><dd><Time iso={item.created_at} /></dd></div>
      </dl>
      {item.approvals.map((a) => (
        <p key={a.label} className="quiet">{a.user} approved for {a.label}: {a.reason}</p>
      ))}
      {mine ? (
        <div className="answer">
          <label>Reason
            <input value={reason} maxLength={500} onChange={(e) => setReason(e.target.value)} />
          </label>
          <button className="primary" disabled={busy} onClick={() => answer(true)}>Approve once</button>
          <button className="danger" disabled={busy} onClick={() => answer(false)}>Deny</button>
          <Problem text={error} />
        </div>
      ) : (
        <p className="quiet">Waiting for {open.join(" and ")}.</p>
      )}
    </article>
  );
}

export function Approvals({ me }: { me: Me }) {
  const { data, error, reload } = useLoad<Decision[]>("/approvals", 2000);
  const [, tick] = useState(0);
  useEffect(() => {
    const timer = setInterval(() => tick((n) => n + 1), 1000);
    return () => clearInterval(timer);
  }, []);
  return (
    <>
      <h1>Approvals</h1>
      <p className="lead">An approval covers one run with exactly these arguments.</p>
      <Problem text={error} />
      {data?.length === 0 && <p className="empty">Nothing is waiting. Held actions appear here within two seconds.</p>}
      {data?.map((item) => <Request key={item.id} item={item} me={me} onDone={reload} />)}
    </>
  );
}
