import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { api, session, useLoad, type Decision, type Me } from "./api";
import { Activity } from "./pages/Activity";
import { Agents } from "./pages/Agents";
import { Approvals } from "./pages/Approvals";
import { AuditLog } from "./pages/AuditLog";
import { Policies } from "./pages/Policies";
import { Form } from "./ui";
import "./styles.css";

const PAGES = {
  approvals: { name: "Approvals", view: Approvals },
  activity: { name: "Activity", view: Activity },
  agents: { name: "Agents", view: Agents },
  policies: { name: "Policies", view: Policies },
  log: { name: "Audit log", view: AuditLog },
} as const;
type Page = keyof typeof PAGES;

const pageFromHash = (): Page => {
  const name = location.hash.slice(1);
  return name in PAGES ? (name as Page) : "approvals";
};

function SignIn({ onDone }: { onDone: (me: Me) => void }) {
  const [token, setToken] = useState("");
  const submit = async () => {
    session.set(token.trim());
    try { onDone(await api<Me>("GET", "/me")); } catch (e) { session.clear(); throw e; }
  };
  return (
    <main className="signin">
      <h1>AgentTrust</h1>
      <p className="quiet">Use the access token your administrator gave you.</p>
      <Form submit={submit} label="Sign in">
        <label>Access token
          <input type="password" autoComplete="off" required autoFocus value={token}
            onChange={(e) => setToken(e.target.value)} />
        </label>
      </Form>
    </main>
  );
}

function Shell({ me, onSignOut }: { me: Me; onSignOut: () => void }) {
  const [page, setPage] = useState(pageFromHash);
  const waiting = useLoad<Decision[]>("/approvals", 3000);
  useEffect(() => {
    const change = () => setPage(pageFromHash());
    addEventListener("hashchange", change);
    return () => removeEventListener("hashchange", change);
  }, []);
  const visible = (Object.keys(PAGES) as Page[]).filter((p) => p !== "log" || me.role !== "approver");
  const View = PAGES[page].view;
  return (
    <div className="shell">
      <nav aria-label="Main">
        <strong className="brand">AgentTrust</strong>
        {visible.map((p) => (
          <a key={p} href={`#${p}`} aria-current={p === page ? "page" : undefined}>
            {PAGES[p].name}
            {p === "approvals" && !!waiting.data?.length && <span className="count">{waiting.data.length}</span>}
          </a>
        ))}
        <div className="who">
          <span>{me.name}</span>
          <span className="quiet">{me.role}</span>
          <button className="plain" onClick={onSignOut}>Sign out</button>
        </div>
      </nav>
      <main><View me={me} /></main>
    </div>
  );
}

function App() {
  const [me, setMe] = useState<Me | null>();
  useEffect(() => {
    if (!session.get()) return setMe(null);
    api<Me>("GET", "/me").then(setMe, () => setMe(null));
  }, []);
  if (me === undefined) return null;
  if (me === null) return <SignIn onDone={setMe} />;
  return <Shell me={me} onSignOut={() => { session.clear(); setMe(null); }} />;
}

createRoot(document.getElementById("root")!).render(<StrictMode><App /></StrictMode>);
