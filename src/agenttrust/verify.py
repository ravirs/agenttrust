"""Checks the log and names the first entry that is wrong."""

import json
from dataclasses import dataclass

from .audit import GENESIS, checkpoint_is_signed, link
from .canonical import dumps, sha256


@dataclass(frozen=True)
class Report:
    ok: bool
    checked: int
    message: str
    broken_seq: int | None = None


def _bad(checked: int, seq: int | None, message: str) -> Report:
    return Report(False, checked, message, seq)


def verify_database(conn, checkpoints: list[dict], public_key) -> Report:
    """Check the whole chain, every checkpoint, and the tables the log describes."""
    signed: dict[int, str] = {}
    for cp in checkpoints:
        if not checkpoint_is_signed(cp, public_key):
            return _bad(0, None, f"The checkpoint for entry {cp.get('seq')} has a bad signature.")
        signed[cp["seq"]] = cp["hash"]

    prev, expected, last_good_checkpoint = GENESIS, 1, 0
    logged_decisions: set[str] = set()
    for row in conn.execute("SELECT * FROM audit_log ORDER BY seq"):
        seq = row["seq"]
        checked = expected - 1
        if seq != expected:
            return _bad(checked, expected, f"Entry {expected} is missing.")
        if sha256(row["content"]) != row["content_hash"]:
            return _bad(checked, seq, f"Entry {seq} was edited.")
        content = json.loads(row["content"])
        if (content["seq"], content["subject"], content["event"]) != (seq, row["subject"], row["event"]):
            return _bad(checked, seq, f"Entry {seq} was moved or relabelled.")
        if row["prev_hash"] != prev:
            return _bad(checked, seq, f"Entry {seq} does not follow the entry before it.")
        if row["hash"] != link(prev, sha256(row["subject"]), row["content_hash"]):
            return _bad(checked, seq, f"Entry {seq} has a wrong hash.")
        if seq in signed:
            if signed[seq] != row["hash"]:
                return _bad(
                    last_good_checkpoint,
                    last_good_checkpoint + 1,
                    f"The log was rewritten. It differs from the signed checkpoint at entry {seq}, "
                    f"so the change starts between entries {last_good_checkpoint + 1} and {seq}.",
                )
            last_good_checkpoint = seq
        if row["event"] == "decision.made":
            logged_decisions.add(content["body"]["id"])
        prev, expected = row["hash"], expected + 1

    checked = expected - 1
    if signed and max(signed) > checked:
        return _bad(checked, expected, f"Entry {expected} is missing. The end of the log was removed.")
    head = conn.execute("SELECT seq, hash FROM audit_head").fetchone()
    if (head["seq"], head["hash"]) != (checked, prev):
        return _bad(checked, expected, f"Entry {expected} is missing. The log is shorter than its head.")
    return _verify_tables(conn, checked, logged_decisions)


DECISION_FIELDS = (
    "agent_id", "action", "resource", "args_hash", "input", "policy_version", "result", "rules",
    "reason", "shadow",
)


def _verify_tables(conn, checked: int, logged: set[str]) -> Report:
    """The console reads these tables, so they must agree with the log."""
    rows = conn.execute(
        "SELECT l.seq, l.content, d.* FROM decisions d LEFT JOIN audit_log l"
        " ON l.event = 'decision.made' AND l.content::json->'body'->>'id' = d.id ORDER BY l.seq"
    )
    found = set()
    for row in rows:
        found.add(row["id"])
        if row["seq"] is None:
            return _bad(checked, None, f"Decision {row['id']} has no log entry.")
        body = json.loads(row["content"])["body"]
        for field in DECISION_FIELDS:
            if dumps(row[field]) != dumps(body[field]):
                return _bad(
                    checked, row["seq"],
                    f"Decision {row['id']} was edited: its {field} differs from log entry {row['seq']}.",
                )
    if missing := logged - found:
        return _bad(checked, None, f"Decision {min(missing)} is in the log but was deleted.")
    for row in conn.execute(
        "SELECT p.version, p.text, l.content, l.seq FROM policy_versions p LEFT JOIN audit_log l"
        " ON l.event = 'policy.published'"
        " AND (l.content::json->'body'->>'version')::int = p.version ORDER BY p.version"
    ):
        if row["content"] is None or json.loads(row["content"])["body"]["sha256"] != sha256(row["text"]):
            return _bad(checked, row["seq"], f"Policy version {row['version']} was edited.")
    return Report(True, checked, f"All {checked} entries are intact.")


def verify_evidence(evidence: dict, public_key) -> Report:
    """Check an exported file without the database."""
    entries, checkpoint = evidence["entries"], evidence["checkpoint"]
    if not checkpoint or not checkpoint_is_signed(checkpoint, public_key):
        return _bad(0, None, "The file has no validly signed checkpoint.")
    if not entries:
        return _bad(0, None, "The file has no entries for this period.")
    tag = sha256(f"agent:{evidence['agent']}")
    policies = {p["version"]: sha256(p["text"]) for p in evidence["policies"]}
    prev, expected, shown = evidence["previous_hash"], entries[0]["seq"], 0
    for entry in entries:
        seq = entry["seq"]
        if seq != expected:
            return _bad(shown, expected, f"Entry {expected} is missing.")
        if entry["subject_tag"] == tag:
            if "content" not in entry:
                return _bad(shown, seq, f"Entry {seq} is about this agent but its content was removed.")
            if sha256(entry["content"]) != entry["content_hash"]:
                return _bad(shown, seq, f"Entry {seq} was edited.")
            body = json.loads(entry["content"])["body"]
            if "policy_sha256" in body and policies.get(body["policy_version"]) != body["policy_sha256"]:
                return _bad(shown, seq, f"The policy used by entry {seq} is missing or was edited.")
            shown += 1
        prev = link(prev, entry["subject_tag"], entry["content_hash"])
        expected += 1
    if (entries[-1]["seq"], prev) != (checkpoint["seq"], checkpoint["hash"]):
        return _bad(shown, None, "The entries do not lead to the signed checkpoint. One was changed.")
    return Report(True, shown, f"All {shown} entries for {evidence['agent']} are intact and complete.")
