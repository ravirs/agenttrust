import { useCallback, useEffect, useState } from "react";

export type Role = "admin" | "approver" | "auditor";
export type Tier = "untrusted" | "supervised" | "trusted";
export interface Me { id: string; name: string; role: Role; groups: string[] }
export interface Agent {
  id: string; name: string; owner: string; purpose: string; environment: string; tier: Tier;
  allowed_tools: string[]; status: "active" | "suspended"; last_seen: string | null;
}
export interface ActionType { name: string; kind: string; description: string }
export interface Approval { label: string; user: string; approved: boolean; reason: string; at: string }
export interface Decision {
  id: string; agent_id: string; agent_name: string; purpose: string; tier: Tier; action: string;
  resource: string; args: Record<string, unknown>; args_hash: string; policy_version: number;
  result: "allow" | "deny" | "hold"; rules: string[]; reason: string;
  shadow: { result: string; rules: string[] } | null; trace_id: string | null; labels: string[];
  outcome: string | null; created_at: string; expires_at: string | null; state: string;
  approvals: Approval[];
}
export interface Policy { version: number; text: string; note: string; author: string; created_at: string }
export interface Entry {
  seq: number; subject: string; event: string; hash: string;
  content: { time: string; actor: string; body: Record<string, unknown> };
}
export interface Report { ok: boolean; checked: number; message: string }

const KEY = "agenttrust-token";
export const session = {
  get: () => sessionStorage.getItem(KEY) ?? "",
  set: (token: string) => sessionStorage.setItem(KEY, token),
  clear: () => sessionStorage.removeItem(KEY),
};

export async function api<T>(method: string, path: string, body?: unknown): Promise<T> {
  const response = await fetch(`/v1${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${session.get()}`,
      ...(body === undefined ? {} : { "Content-Type": "application/json" }),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  }).catch(() => {
    throw new Error("The AgentTrust service is not answering.");
  });
  const data = await response.json().catch(() => null);
  if (!response.ok) throw new Error(data?.detail ?? `The service answered ${response.status}.`);
  return data as T;
}

export const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** Load a path now and, with `every`, again on a timer. Old data stays up if a refresh fails. */
export function useLoad<T>(path: string, every?: number) {
  const [data, setData] = useState<T>();
  const [error, setError] = useState("");
  const [round, setRound] = useState(0);
  useEffect(() => {
    let current = true;
    const load = () =>
      api<T>("GET", path).then(
        (d) => { if (current) { setData(d); setError(""); } },
        (e) => { if (current) setError(message(e)); },
      );
    load();
    const timer = every ? setInterval(load, every) : undefined;
    return () => { current = false; clearInterval(timer); };
  }, [path, every, round]);
  return { data, error, reload: useCallback(() => setRound((r) => r + 1), []) };
}
