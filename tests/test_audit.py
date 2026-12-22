import copy
import json
from datetime import UTC, datetime, timedelta

import pytest

from agenttrust import audit
from agenttrust.canonical import dumps, sha256
from agenttrust.verify import verify_database, verify_evidence


@pytest.fixture
def log(fresh):
    _, fresh.key = fresh.new_agent()
    for i in range(12):
        fresh.call(fresh.key, "POST", "/v1/decisions", {"action": "order.lookup", "args": {"n": i}})
    fresh.checkpointer = audit.Checkpointer(fresh.settings.data_dir)
    fresh.public = audit.load_public_key(fresh.settings.data_dir / "signing.pub.pem")
    with fresh.db() as conn:
        fresh.checkpointer.write(conn)
        fresh.head = conn.execute("SELECT seq FROM audit_head").fetchone()["seq"]
    return fresh


def check(log):
    with log.db() as conn:
        return verify_database(conn, audit.read_checkpoints(log.checkpointer.path), log.public)


def tamper(log, *statements):
    with log.db() as conn:
        conn.execute("ALTER TABLE audit_log DISABLE TRIGGER audit_log_guard")
        for sql in statements:
            conn.execute(sql)
        conn.execute("ALTER TABLE audit_log ENABLE TRIGGER audit_log_guard")


def rechain(conn):
    prev = audit.GENESIS
    for row in conn.execute("SELECT * FROM audit_log ORDER BY seq").fetchall():
        h = sha256(row["content"])
        new = audit.link(prev, sha256(row["subject"]), h)
        conn.execute("UPDATE audit_log SET content_hash=%s, prev_hash=%s, hash=%s WHERE seq=%s",
                     (h, prev, new, row["seq"]))
        prev = new
    conn.execute("UPDATE audit_head SET hash = %s", (prev,))


def test_untouched_log_passes(log):
    assert check(log).ok


def test_log_refuses_ordinary_edits(log):
    with log.db() as conn, pytest.raises(Exception, match="append-only"):
        conn.execute("DELETE FROM audit_log WHERE seq = 5")


@pytest.mark.parametrize("sql, seq", [
    ("UPDATE audit_log SET content = replace(content, 'system', 'nobody') WHERE seq = 3", 3),
    ("DELETE FROM audit_log WHERE seq = 5", 5),
    ("DELETE FROM audit_log WHERE seq = 1", 1),
    ("UPDATE audit_log SET subject = 'agent:x' WHERE seq = 4", 4),
    ("UPDATE audit_log SET event = 'other' WHERE seq = 4", 4),
    ("UPDATE audit_log SET hash = repeat('a', 64) WHERE seq = 6", 6),
])
def test_edits_and_deletions_are_named(log, sql, seq):
    tamper(log, sql)
    report = check(log)
    assert (report.ok, report.broken_seq) == (False, seq)


def test_reordering_is_named(log):
    tamper(log, "UPDATE audit_log SET seq = -1 WHERE seq = 7", "UPDATE audit_log SET seq = 7 WHERE seq = 8",
           "UPDATE audit_log SET seq = 8 WHERE seq = -1")
    assert check(log).broken_seq == 7


def test_removed_tail_is_found_even_if_head_is_moved(log):
    tamper(log, f"DELETE FROM audit_log WHERE seq > {log.head - 2}",
           f"UPDATE audit_head SET seq = {log.head - 2},"
           f" hash = (SELECT hash FROM audit_log WHERE seq = {log.head - 2})")
    assert check(log).broken_seq == log.head - 1


def test_full_rewrite_is_caught_by_the_checkpoint(log):
    with log.db() as conn:
        conn.execute("ALTER TABLE audit_log DISABLE TRIGGER audit_log_guard")
        conn.execute("UPDATE audit_log SET content = replace(content, 'system', 'nobody') WHERE seq = 3")
        rechain(conn)
        chain_only = verify_database(conn, [], log.public)
    assert chain_only.ok  # the chain alone cannot see this, which is why checkpoints exist
    assert "rewritten" in check(log).message


def test_forged_checkpoint_is_refused(log):
    path = log.checkpointer.path
    cp = json.loads(path.read_text().splitlines()[-1])
    path.write_text(dumps({**cp, "hash": "0" * 64}) + "\n")
    assert "bad signature" in check(log).message


@pytest.mark.parametrize("sql, message", [
    ("UPDATE decisions SET result = 'deny' WHERE action = 'order.lookup'", "result differs"),
    ("UPDATE decisions SET input = '{}' WHERE action = 'order.lookup'", "input differs"),
    ("DELETE FROM decisions WHERE action = 'order.lookup'", "was deleted"),
    ("UPDATE policy_versions SET text = text || ' '", "Policy version 1 was edited"),
])
def test_edited_tables_are_found(log, sql, message):
    with log.db() as conn:
        conn.execute(sql)
    assert message in check(log).message


@pytest.fixture
def evidence(log):
    _, other = log.new_agent()
    for key in (log.key, other, log.key):
        log.call(key, "POST", "/v1/decisions", {"action": "order.lookup", "args": {}})
    agent = log.call(log.key, "POST", "/v1/decisions", {"action": "order.lookup", "args": {}}).json()
    row = log.call("aud", "GET", f"/v1/decisions/{agent['id']}").json()
    now = datetime.now(UTC)
    r = log.call("aud", "GET", "/v1/evidence", params={
        "agent": row["agent_id"], "start": (now - timedelta(hours=1)).isoformat(), "end": now.isoformat()})
    assert r.status_code == 200, r.text
    return r.json(), log.public


def test_evidence_verifies_offline_and_hides_other_agents(evidence):
    bundle, key = evidence
    assert verify_evidence(bundle, key).ok
    shown = [e for e in bundle["entries"] if "content" in e]
    assert len(shown) < len(bundle["entries"])
    assert all(json.loads(e["content"])["subject"] == f"agent:{bundle['agent']}" for e in shown)


def test_changed_evidence_fails(evidence):
    bundle, key = evidence

    def broken(change):
        copied = copy.deepcopy(bundle)
        shown = [e for e in copied["entries"] if "content" in e]
        change(copied, shown)
        return not verify_evidence(copied, key).ok

    assert broken(lambda b, s: s[2].update(content=s[2]["content"].replace("allow", "deny")))
    assert broken(lambda b, s: s[2].pop("content"))
    assert broken(lambda b, s: b["entries"].remove(s[2]))
    assert broken(lambda b, s: b["entries"].pop())
    assert broken(lambda b, s: b["policies"][0].update(text="permit(principal, action, resource);"))
    assert broken(lambda b, s: b["policies"].clear())
    assert broken(lambda b, s: s[2].update(subject_tag="x"))
