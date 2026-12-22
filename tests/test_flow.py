import asyncio
import threading
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

from agenttrust_sdk import ActionDenied, ActionHeld, AgentTrust, DecisionUnavailable


def tool_for(trust, ran):
    @trust.guard("refund.create", resource="order_id")
    def create_refund(order_id, amount_cents, card_number="4111"):
        ran.append((order_id, amount_cents))
        return "paid"

    return create_refund


def ask(server, key, amount, **extra):
    return server.call(key, "POST", "/v1/decisions", {
        "action": "refund.create", "resource": "o1", "args": {"amount_cents": amount, **extra}}).json()


def redeem(server, key, decision_id, amount):
    return server.call(key, "POST", f"/v1/decisions/{decision_id}/redeem", {
        "action": "refund.create", "resource": "o1", "args": {"amount_cents": amount}}).json()


def approve(server, who, decision_id, yes=True):
    return server.call(who, "POST", f"/v1/approvals/{decision_id}", {"approve": yes, "reason": "ok"})


def test_allowed_tool_runs_and_outcome_is_recorded(server):
    agent, key = server.new_agent()
    ran = []
    assert tool_for(server.sdk(key), ran)("o1", 4000) == "paid"
    assert ran == [("o1", 4000)]
    row = server.call("aud", "GET", f"/v1/decisions?agent={agent}").json()[0]
    assert (row["state"], row["outcome"]) == ("allowed", "success")
    assert row["args"]["card_number"] == "[redacted]"


def test_failed_tool_is_recorded_and_still_raises(server):
    agent, key = server.new_agent()

    @server.sdk(key).guard("order.lookup")
    def lookup():
        raise KeyError("secret detail")

    with pytest.raises(KeyError):
        lookup()
    assert server.call("aud", "GET", f"/v1/decisions?agent={agent}").json()[0]["outcome"] == "error"
    log = server.call("aud", "GET", f"/v1/audit?subject=agent:{agent}").text
    assert "KeyError" in log and "secret detail" not in log


def test_held_tool_runs_once_after_approval(server):
    _, key = server.new_agent()
    ran, held = [], []
    trust = server.sdk(key, on_hold=lambda d: (held.append(d), approve(server, "fin", d["id"])))
    assert tool_for(trust, ran)("o1", 90000) == "paid"
    assert len(ran) == len(held) == 1


def test_refused_or_ignored_holds_do_not_run(server):
    _, key = server.new_agent()
    ran = []
    with pytest.raises(ActionDenied, match="rejected"):
        tool_for(server.sdk(key, on_hold=lambda d: approve(server, "fin", d["id"], False)), ran)("o1", 90000)
    with pytest.raises(ActionHeld):
        tool_for(server.sdk(key, approval_wait=0), ran)("o1", 90000)
    assert ran == []


def test_async_tool(server):
    _, key = server.new_agent()

    @server.sdk(key).guard("order.lookup")
    async def lookup(order_id):
        return order_id

    assert asyncio.run(lookup("o9")) == "o9"


@pytest.mark.parametrize("answer", [
    lambda r: (_ for _ in ()).throw(httpx.ConnectError("down")),
    lambda r: httpx.Response(500, json={"detail": "x"}),
    lambda r: httpx.Response(200, text="not json"),
    lambda r: httpx.Response(200, json={}),
    lambda r: httpx.Response(200, json=[]),
    lambda r: httpx.Response(302, json={}, headers={"location": "http://elsewhere"}),
])
def test_tool_stops_when_the_service_fails(answer):
    ran = []
    trust = AgentTrust("http://x", "at_k", transport=httpx.MockTransport(answer))
    with pytest.raises(DecisionUnavailable):
        tool_for(trust, ran)("o1", 1)
    assert ran == []


def test_approval_is_bound_to_arguments_and_single_use(server):
    _, key = server.new_agent()
    d = ask(server, key, 90000)
    assert redeem(server, key, d["id"], 90000)["rules"] == ["builtin:not-approved"]
    assert approve(server, "fin", d["id"]).status_code == 200
    assert redeem(server, key, d["id"], 95000)["rules"] == ["builtin:arguments-changed"]
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(lambda _: redeem(server, key, d["id"], 90000)["result"], range(8)))
    assert sorted(results) == ["allow"] + ["deny"] * 7


def test_hidden_argument_is_still_bound(server):
    """A redacted value is hidden from approvers, but changing it voids the approval."""
    _, key = server.new_agent()
    d = ask(server, key, 90000, card_number="1111")
    approve(server, "fin", d["id"])
    r = server.call(key, "POST", f"/v1/decisions/{d['id']}/redeem", {
        "action": "refund.create", "resource": "o1",
        "args": {"amount_cents": 90000, "card_number": "2222"}}).json()
    assert r["rules"] == ["builtin:arguments-changed"]


def test_another_agent_cannot_use_an_approval(server):
    _, key = server.new_agent()
    _, other = server.new_agent()
    d = ask(server, key, 90000)
    approve(server, "fin", d["id"])
    path = f"/v1/decisions/{d['id']}"
    assert server.call(other, "GET", path).status_code == 404
    body = {"action": "refund.create", "resource": "o1", "args": {"amount_cents": 90000}}
    assert server.call(other, "POST", path + "/redeem", body).status_code == 404


def test_two_groups_must_both_approve(server):
    _, key = server.new_agent(tier="supervised")
    d = ask(server, key, 90000)
    assert approve(server, "fin", d["id"]).json()["state"] == "pending"
    assert approve(server, "fin", d["id"]).status_code == 403
    assert redeem(server, key, d["id"], 90000)["result"] == "deny"
    assert approve(server, "omar", d["id"]).json()["state"] == "approved"
    assert redeem(server, key, d["id"], 90000)["result"] == "allow"


def test_wrong_people_cannot_approve(server):
    _, key = server.new_agent()
    d = ask(server, key, 90000)
    for who in ("omar", "ada", "aud", key):
        assert approve(server, who, d["id"]).status_code in (401, 403)


def test_expired_requests_cannot_be_approved_or_used(server):
    _, key = server.new_agent()
    first, second = ask(server, key, 90000), ask(server, key, 90000)
    approve(server, "fin", second["id"])
    with server.db() as conn:
        conn.execute("UPDATE decisions SET expires_at = now() WHERE id = ANY(%s)",
                     ([first["id"], second["id"]],))
    assert approve(server, "fin", first["id"]).status_code == 409
    assert redeem(server, key, second["id"], 90000)["rules"] == ["builtin:approval-expired"]


def test_kill_switch_cancels_holds_and_denies_next_call(server):
    agent, key = server.new_agent()
    waiting, approved = ask(server, key, 90000), ask(server, key, 90000)
    approve(server, "fin", approved["id"])
    assert server.call("ada", "POST", f"/v1/agents/{agent}/suspend", {"reason": "test"}).status_code == 200
    assert ask(server, key, 100)["rules"] == ["builtin:agent-suspended"]
    assert redeem(server, key, approved["id"], 90000)["result"] == "deny"
    assert approve(server, "fin", waiting["id"]).status_code == 409
    server.call("ada", "POST", f"/v1/agents/{agent}/resume", {"reason": "test"})
    assert ask(server, key, 100)["result"] == "allow"
    assert redeem(server, key, approved["id"], 90000)["result"] == "deny"


def test_revoked_key(server):
    agent, key = server.new_agent()
    new_key = server.call("ada", "POST", f"/v1/agents/{agent}/rotate-key").json()["key"]
    with pytest.raises(ActionDenied):
        tool_for(server.sdk(key), [])("o1", 1)
    assert ask(server, new_key, 1)["result"] == "allow"
    events = server.call("aud", "GET", f"/v1/audit?subject=agent:{agent}").json()
    assert "agent.revoked_key_used" in [e["event"] for e in events]


def test_daily_cap_holds_under_parallel_calls(server):
    _, key = server.new_agent()
    with ThreadPoolExecutor(16) as pool:
        results = list(pool.map(lambda _: ask(server, key, 50000)["result"], range(16)))
    assert results.count("allow") == 10  # the cap is 500000


def test_roles(server):
    draft = {"text": "x", "base_version": 1}
    assert server.call("aud", "POST", "/v1/policies", draft).status_code == 403
    assert server.call("fin", "GET", "/v1/audit").status_code == 403
    assert server.call("fin", "POST", "/v1/agents/refund-agent/suspend", {"reason": "x"}).status_code == 403
    assert server.call("nobody", "GET", "/v1/agents").status_code == 401
    assert httpx.get(server.url + "/v1/agents").status_code == 401
    for path in ("/v1/agents", "/v1/policies", "/v1/audit", "/v1/approvals"):
        assert server.call("refund-agent", "GET", path).status_code == 401


def test_validation_errors_do_not_echo_input(server):
    r = server.call("refund-agent", "POST", "/v1/decisions", {"action": "a.b", "args": "4111-secret"})
    assert r.status_code == 422 and "secret" not in r.text


def test_policy_change_applies_and_old_decisions_replay(fresh):
    _, key = fresh.new_agent()
    before = ask(fresh, key, 4000)
    held = ask(fresh, key, 90000)
    approve(fresh, "fin", held["id"])
    policy = fresh.call("ada", "GET", "/v1/policies").json()[0]
    text = policy["text"] + '\n@id("freeze") forbid(principal, action == Action::"refund.create", resource);'
    body = {"text": text, "base_version": policy["version"]}
    assert fresh.call("ada", "POST", "/v1/policies", body).status_code == 201
    assert fresh.call("ada", "POST", "/v1/policies", body).status_code == 409
    assert ask(fresh, key, 4000)["rules"] == ["freeze"]
    assert redeem(fresh, key, held["id"], 90000)["rules"] == ["freeze"]
    replayed = fresh.call("aud", "POST", f"/v1/decisions/{before['id']}/replay").json()
    assert replayed["same"] and replayed["policy_version"] == 1


def test_every_decision_replays_the_same(server):
    rows = server.call("aud", "GET", "/v1/decisions?limit=200").json()
    assert len(rows) > 20
    for row in rows:
        assert server.call("aud", "POST", f"/v1/decisions/{row['id']}/replay").json()["same"]


def test_a_busy_agent_cannot_delay_its_own_suspension(server):
    agent, key = server.new_agent()
    stop, errors = threading.Event(), []

    def caller():
        while not stop.is_set():
            r = server.call(key, "POST", "/v1/decisions", {
                "action": "refund.create", "resource": "o1", "args": {"amount_cents": 90000}})
            if r.status_code != 200:
                errors.append(r.text)

    threads = [threading.Thread(target=caller) for _ in range(6)]
    [t.start() for t in threads]
    for i in range(20):
        verb = "suspend" if i % 2 == 0 else "resume"
        r = server.call("ada", "POST", f"/v1/agents/{agent}/{verb}", {"reason": "race"}, timeout=1)
        assert r.status_code == 200
    stop.set()
    [t.join() for t in threads]
    assert errors == []
