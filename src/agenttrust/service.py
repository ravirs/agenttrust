"""What AgentTrust does. Every function runs in the caller's transaction.

Lock order is agent, then decision, then usage, then the log head. Keep it, or two requests can
deadlock.
"""

import re
import secrets
from datetime import timedelta
from functools import lru_cache

from psycopg.types.json import Json

from . import audit
from .canonical import dumps, keyed_hash, sha256
from .engine import Policy, Verdict, compile_policy, evaluate, redact

MAX_ARGS_BYTES = 64 * 1024
ACTION_NAME = re.compile(r"[a-z][a-z0-9_]*(\.[a-z0-9_]+)+")
AGENT_ID = re.compile(r"[a-z][a-z0-9-]{1,62}")


class ServiceError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


def new_token(prefix: str) -> tuple[str, str]:
    token = f"{prefix}_{secrets.token_urlsafe(32)}"
    return token, sha256(token)


# --- policy ----------------------------------------------------------------------------------


@lru_cache(maxsize=32)
def _compiled(_sha256: str, text: str) -> Policy:
    return compile_policy(text)


def _policy(conn, version: int | None = None) -> tuple[dict, Policy]:
    if version is None:
        row = conn.execute("SELECT * FROM policy_versions ORDER BY version DESC LIMIT 1").fetchone()
    else:
        row = conn.execute("SELECT * FROM policy_versions WHERE version = %s", (version,)).fetchone()
    if row is None:
        raise ServiceError(503, "No policy has been published.")
    return row, _compiled(row["sha256"], row["text"])


def publish_policy(conn, actor: str, text: str, note: str, base_version: int) -> dict:
    compile_policy(text)
    conn.execute("SELECT pg_advisory_xact_lock(727001)")
    current = conn.execute("SELECT coalesce(max(version), 0) AS v FROM policy_versions").fetchone()["v"]
    if current != base_version:
        raise ServiceError(409, f"Version {current} was published while you were editing.")
    row = conn.execute(
        "INSERT INTO policy_versions (version, text, sha256, note, author)"
        " VALUES (%s, %s, %s, %s, %s) RETURNING *",
        (current + 1, text, sha256(text), note, actor),
    ).fetchone()
    body = {"version": row["version"], "sha256": row["sha256"], "note": note}
    audit.append(conn, "policy", "policy.published", actor, body)
    return row


# --- agents and actions ----------------------------------------------------------------------


def _check_tools(conn, tools: list[str]) -> None:
    known = {r["name"] for r in conn.execute("SELECT name FROM actions")}
    if unknown := sorted(set(tools) - known):
        raise ServiceError(422, f"Not in the action catalogue: {', '.join(unknown)}.")


def register_agent(conn, actor: str, data: dict) -> tuple[dict, str]:
    if not AGENT_ID.fullmatch(data["id"]):
        raise ServiceError(422, "An agent id uses lowercase letters, digits and hyphens.")
    _check_tools(conn, data["allowed_tools"])
    row = conn.execute(
        "INSERT INTO agents (id, name, owner, purpose, environment, tier, allowed_tools)"
        " VALUES (%(id)s, %(name)s, %(owner)s, %(purpose)s, %(environment)s, %(tier)s,"
        " %(allowed_tools)s) ON CONFLICT DO NOTHING RETURNING *",
        data,
    ).fetchone()
    if row is None:
        raise ServiceError(409, f"An agent called {data['id']} already exists.")
    token, token_hash = new_token("at")
    conn.execute("INSERT INTO agent_keys (key_hash, agent_id) VALUES (%s, %s)", (token_hash, row["id"]))
    audit.append(conn, f"agent:{row['id']}", "agent.registered", actor, data)
    return row, token


# Row locks let a steady stream of shared holders starve a writer, so a busy agent could delay its
# own suspension. Advisory locks queue in order, so the kill switch waits only for calls already
# in progress.
AGENT_LOCK = 727002


def _locked_agent(conn, agent_id: str) -> dict:
    conn.execute("SELECT pg_advisory_xact_lock(%s, hashtext(%s))", (AGENT_LOCK, agent_id))
    row = conn.execute("SELECT * FROM agents WHERE id = %s FOR UPDATE", (agent_id,)).fetchone()
    if row is None:
        raise ServiceError(404, f"There is no agent called {agent_id}.")
    return row


def update_agent(conn, actor: str, agent_id: str, changes: dict) -> dict:
    before = _locked_agent(conn, agent_id)
    changes = {k: v for k, v in changes.items() if before[k] != v}
    if not changes:
        return before
    if "allowed_tools" in changes:
        _check_tools(conn, changes["allowed_tools"])
    merged = {**before, **changes}
    row = conn.execute(
        "UPDATE agents SET name = %(name)s, owner = %(owner)s, purpose = %(purpose)s,"
        " environment = %(environment)s, tier = %(tier)s, allowed_tools = %(allowed_tools)s"
        " WHERE id = %(id)s RETURNING *",
        merged,
    ).fetchone()
    body = {"before": {k: before[k] for k in changes}, "after": changes}
    audit.append(conn, f"agent:{agent_id}", "agent.updated", actor, body)
    return row


def rotate_key(conn, actor: str, agent_id: str) -> str:
    _locked_agent(conn, agent_id)
    conn.execute(
        "UPDATE agent_keys SET revoked_at = now() WHERE agent_id = %s AND revoked_at IS NULL",
        (agent_id,),
    )
    token, token_hash = new_token("at")
    conn.execute("INSERT INTO agent_keys (key_hash, agent_id) VALUES (%s, %s)", (token_hash, agent_id))
    audit.append(conn, f"agent:{agent_id}", "agent.key_rotated", actor, {})
    return token


def set_suspended(conn, actor: str, agent_id: str, suspended: bool, reason: str) -> dict:
    """The kill switch. Later calls are denied, and nothing already held can still run."""
    before = _locked_agent(conn, agent_id)
    status = "suspended" if suspended else "active"
    if before["status"] == status:
        return before
    row = conn.execute(
        "UPDATE agents SET status = %s WHERE id = %s RETURNING *", (status, agent_id)
    ).fetchone()
    cancelled = []
    if suspended:
        cancelled = [
            r["id"]
            for r in conn.execute(
                "UPDATE decisions SET state = 'cancelled'"
                " WHERE agent_id = %s AND state IN ('pending', 'approved') RETURNING id",
                (agent_id,),
            )
        ]
    event = "agent.suspended" if suspended else "agent.resumed"
    audit.append(
        conn, f"agent:{agent_id}", event, actor, {"reason": reason, "cancelled": sorted(cancelled)}
    )
    return row


def save_action(conn, actor: str, data: dict) -> dict:
    if not ACTION_NAME.fullmatch(data["name"]):
        raise ServiceError(422, "An action name looks like refund.create.")
    if data["amount_field"] and data["amount_field"] in data["redact"]:
        raise ServiceError(422, "The amount argument cannot be redacted, because limits need it.")
    row = conn.execute(
        "INSERT INTO actions (name, kind, description, redact, amount_field)"
        " VALUES (%(name)s, %(kind)s, %(description)s, %(redact)s, %(amount_field)s)"
        " ON CONFLICT (name) DO UPDATE SET kind = excluded.kind, description = excluded.description,"
        " redact = excluded.redact, amount_field = excluded.amount_field RETURNING *",
        data,
    ).fetchone()
    audit.append(conn, f"action:{row['name']}", "action.saved", actor, data)
    return row


# --- decisions -------------------------------------------------------------------------------


def authenticate_agent(conn, token: str) -> dict:
    """Find the agent for a key and hold it steady, so a suspension cannot slip in midway."""
    key_hash = sha256(token)
    key = conn.execute("SELECT agent_id FROM agent_keys WHERE key_hash = %s", (key_hash,)).fetchone()
    if key is None:
        raise ServiceError(401, "Unknown agent key.")
    conn.execute(
        "SELECT pg_advisory_xact_lock_shared(%s, hashtext(%s))", (AGENT_LOCK, key["agent_id"])
    )
    # Read the status only after the lock, or a suspension that just finished would be missed.
    return conn.execute(
        "SELECT a.*, k.revoked_at FROM agent_keys k JOIN agents a ON a.id = k.agent_id"
        " WHERE k.key_hash = %s",
        (key_hash,),
    ).fetchone()


def reject_revoked_key(conn, agent: dict) -> None:
    audit.append(
        conn, f"agent:{agent['id']}", "agent.revoked_key_used", f"agent:{agent['id']}", {}
    )


def _args_hash(key: bytes, agent_id: str, action: str, resource: str, args: dict) -> str:
    return keyed_hash(key, {"agent": agent_id, "action": action, "resource": resource, "args": args})


def _check_request(resource: str, args: dict) -> None:
    try:
        size = len(dumps(args).encode("utf-8"))
        resource.encode("utf-8")
    except (ValueError, RecursionError) as exc:
        raise ServiceError(422, "The arguments are not valid JSON text.") from exc
    if size > MAX_ARGS_BYTES:
        raise ServiceError(422, "The arguments are larger than 64 KB.")
    if "\x00" in resource:
        raise ServiceError(422, "The resource contains an invalid character.")


def _amount(action: dict | None, args: dict) -> int | None:
    value = args.get(action["amount_field"]) if action and action["amount_field"] else None
    if isinstance(value, int) and not isinstance(value, bool) and abs(value) < 2**62:
        return abs(value)
    return None


def _build_input(conn, agent: dict, action_name: str, resource: str, args: dict) -> dict:
    """Collect what policy sees. The usage row stays locked, so parallel calls cannot pass a cap."""
    action = conn.execute("SELECT * FROM actions WHERE name = %s", (action_name,)).fetchone()
    usage = {"calls_after": 1}
    amount = _amount(action, args)
    if action and action["kind"] != "read":
        row = conn.execute(
            "INSERT INTO usage_daily (agent_id, action, day)"
            " VALUES (%s, %s, (now() AT TIME ZONE 'utc')::date)"
            " ON CONFLICT (agent_id, action, day) DO UPDATE SET calls = usage_daily.calls"
            " RETURNING calls, amount",
            (agent["id"], action_name),
        ).fetchone()
        usage["calls_after"] = row["calls"] + 1
        if amount is not None:
            usage["amount_after"] = min(int(row["amount"]) + amount, 2**62)
    return {
        "agent": {
            "id": agent["id"],
            "tier": agent["tier"],
            "environment": agent["environment"],
            "status": agent["status"],
            "allowed_tools": agent["allowed_tools"],
        },
        "action": {"name": action_name, "kind": action["kind"] if action else None},
        "resource": resource,
        "args": redact(args, set(action["redact"])) if action else {},
        "usage": usage,
    }


def _count_usage(conn, agent_id: str, data: dict, action_amount: int | None) -> None:
    if data["action"]["kind"] in (None, "read"):
        return
    conn.execute(
        "UPDATE usage_daily SET calls = calls + 1, amount = amount + %s"
        " WHERE agent_id = %s AND action = %s AND day = (now() AT TIME ZONE 'utc')::date",
        (action_amount or 0, agent_id, data["action"]["name"]),
    )


def decide(
    conn, hash_key: bytes, hold_ttl: int, agent: dict, action_name: str, resource: str, args: dict,
    trace_id: str | None,
) -> dict:
    _check_request(resource, args)
    data = _build_input(conn, agent, action_name, resource, args)
    version, policy = _policy(conn)
    verdict, shadow = evaluate(policy, data)
    state = {"allow": "allowed", "deny": "denied", "hold": "pending"}[verdict.result]
    expires = audit.now() + timedelta(seconds=hold_ttl) if verdict.result == "hold" else None
    if verdict.result == "allow":
        action = conn.execute("SELECT * FROM actions WHERE name = %s", (action_name,)).fetchone()
        _count_usage(conn, agent["id"], data, _amount(action, args))
    record = {
        "id": f"dec_{secrets.token_hex(12)}",
        "agent_id": agent["id"],
        "action": action_name,
        "resource": resource,
        "args_hash": _args_hash(hash_key, agent["id"], action_name, resource, args),
        "input": data,
        "policy_version": version["version"],
        "result": verdict.result,
        "rules": verdict.rules,
        "reason": verdict.reason,
        "shadow": shadow,
        "trace_id": trace_id,
        "labels": verdict.labels,
    }
    row = conn.execute(
        "INSERT INTO decisions (id, agent_id, action, resource, args_hash, input, policy_version,"
        " result, rules, reason, shadow, trace_id, labels, state, expires_at)"
        " VALUES (%(id)s, %(agent_id)s, %(action)s, %(resource)s, %(args_hash)s, %(input)s,"
        " %(policy_version)s, %(result)s, %(rules)s, %(reason)s, %(shadow)s, %(trace_id)s,"
        " %(labels)s, %(state)s, %(expires_at)s) RETURNING *",
        {
            **record,
            "input": Json(data, dumps=dumps),
            "shadow": Json(shadow, dumps=dumps) if shadow else None,
            "state": state,
            "expires_at": expires,
        },
    ).fetchone()
    audit.append(
        conn, f"agent:{agent['id']}", "decision.made", f"agent:{agent['id']}",
        {**record, "policy_sha256": version["sha256"]},
    )
    return row


def _locked_decision(conn, decision_id: str, agent_id: str | None = None) -> dict:
    row = conn.execute("SELECT * FROM decisions WHERE id = %s FOR UPDATE", (decision_id,)).fetchone()
    if row is None or (agent_id and row["agent_id"] != agent_id):
        raise ServiceError(404, "There is no such decision.")
    return row


def review(conn, user: dict, decision_id: str, approved: bool, reason: str) -> dict:
    """Record one approver's answer. A hold with two groups needs a yes from both."""
    if not reason.strip():
        raise ServiceError(422, "Give a reason.")
    row = _locked_decision(conn, decision_id)
    if row["state"] != "pending":
        raise ServiceError(409, f"This request is already {row['state']}.")
    if row["expires_at"] <= audit.now():
        raise ServiceError(409, "This request has expired.")
    signed = {
        r["label"]
        for r in conn.execute("SELECT label FROM approvals WHERE decision_id = %s", (decision_id,))
    }
    mine = [g for g in row["labels"] if g in user["groups"] and g not in signed]
    if not mine:
        raise ServiceError(403, f"This needs {' and '.join(sorted(set(row['labels']) - signed))}.")
    for label in mine:
        conn.execute(
            "INSERT INTO approvals (decision_id, label, user_id, approved, reason)"
            " VALUES (%s, %s, %s, %s, %s)",
            (decision_id, label, user["id"], approved, reason),
        )
    complete = signed | set(mine) == set(row["labels"])
    state = "rejected" if not approved else "approved" if complete else "pending"
    # An approval gets a fresh window, so a slow approver does not leave the agent with seconds.
    row = conn.execute(
        "UPDATE decisions SET state = %s,"
        " expires_at = CASE WHEN %s = 'approved' THEN now() + (expires_at - created_at)"
        " ELSE expires_at END WHERE id = %s RETURNING *",
        (state, state, decision_id),
    ).fetchone()
    audit.append(
        conn, f"agent:{row['agent_id']}", "approval.given" if approved else "approval.refused",
        f"user:{user['id']}",
        {
            "id": decision_id, "args_hash": row["args_hash"], "labels": mine, "reason": reason,
            "state": state,
        },
    )
    return row


def redeem(
    conn, hash_key: bytes, agent: dict, decision_id: str, action_name: str, resource: str, args: dict
) -> Verdict:
    """Use an approval once, for exactly the approved arguments, under the policy in force now."""
    _check_request(resource, args)
    row = _locked_decision(conn, decision_id, agent["id"])

    def refuse(rule: str, reason: str) -> Verdict:
        body = {"id": decision_id, "result": "deny", "rules": [rule], "reason": reason}
        audit.append(conn, f"agent:{agent['id']}", "approval.not_used", f"agent:{agent['id']}", body)
        return Verdict("deny", [rule], reason, [])

    if row["state"] != "approved":
        return refuse("builtin:not-approved", f"This request is {row['state']}, not approved.")
    if row["expires_at"] <= audit.now():
        return refuse("builtin:approval-expired", "The approval has expired.")
    if row["args_hash"] != _args_hash(hash_key, agent["id"], action_name, resource, args):
        return refuse("builtin:arguments-changed", "These are not the approved arguments.")

    data = _build_input(conn, agent, action_name, resource, args)
    version, policy = _policy(conn)
    verdict, _ = evaluate(policy, data)
    covered = verdict.result == "allow" or (
        verdict.result == "hold" and set(verdict.labels) <= set(row["labels"])
    )
    if not covered:
        return refuse(verdict.rules[0], f"Policy changed since the approval. {verdict.reason}")

    action = conn.execute("SELECT * FROM actions WHERE name = %s", (action_name,)).fetchone()
    _count_usage(conn, agent["id"], data, _amount(action, args))
    conn.execute("UPDATE decisions SET state = 'redeemed' WHERE id = %s", (decision_id,))
    body = {
        "id": decision_id, "result": "allow", "input": data,
        "policy_version": version["version"], "policy_sha256": version["sha256"],
    }
    audit.append(conn, f"agent:{agent['id']}", "approval.used", f"agent:{agent['id']}", body)
    return Verdict("allow", row["rules"], "Approved.", [])


def record_outcome(conn, agent: dict, decision_id: str, outcome: str, error_type: str | None) -> None:
    row = _locked_decision(conn, decision_id, agent["id"])
    if row["state"] not in ("allowed", "redeemed"):
        raise ServiceError(409, "This action was not allowed to run.")
    if row["outcome"] is not None:
        raise ServiceError(409, "An outcome is already recorded.")
    conn.execute("UPDATE decisions SET outcome = %s WHERE id = %s", (outcome, decision_id))
    body = {"id": decision_id, "outcome": outcome, "error_type": error_type}
    audit.append(conn, f"agent:{agent['id']}", "action.finished", f"agent:{agent['id']}", body)


def replay(conn, decision_id: str) -> dict:
    row = conn.execute("SELECT * FROM decisions WHERE id = %s", (decision_id,)).fetchone()
    if row is None:
        raise ServiceError(404, "There is no such decision.")
    _, policy = _policy(conn, row["policy_version"])
    verdict, shadow = evaluate(policy, row["input"])
    same = (verdict.result, verdict.rules, shadow) == (row["result"], row["rules"], row["shadow"])
    return {
        "same": same, "policy_version": row["policy_version"], "result": verdict.result,
        "rules": verdict.rules, "reason": verdict.reason,
    }


def expire_holds(conn) -> int:
    rows = conn.execute(
        "UPDATE decisions SET state = 'expired' WHERE id IN ("
        "  SELECT id FROM decisions WHERE state IN ('pending', 'approved') AND expires_at <= now()"
        "  FOR UPDATE SKIP LOCKED) RETURNING id, agent_id"
    ).fetchall()
    for row in rows:
        audit.append(
            conn, f"agent:{row['agent_id']}", "approval.expired", "system", {"id": row["id"]}
        )
    return len(rows)
