import json
from pathlib import Path

import pytest

from agenttrust.engine import PolicyError, compile_policy, evaluate, redact

DEFAULT = compile_policy((Path(__file__).parent.parent / "policies/default.cedar").read_text())


def data(args=None, tier="trusted", action="refund.create", kind="write", **usage):
    return {
        "agent": {"id": "a", "tier": tier, "environment": "test", "status": "active",
                  "allowed_tools": [action]},
        "action": {"name": action, "kind": kind},
        "resource": "order-1",
        "args": args if args is not None else {"amount_cents": 4000},
        "usage": {"calls_after": 1, "amount_after": 4000, **usage},
    }


def result(d, policy=DEFAULT):
    return evaluate(policy, d)[0]


def test_small_refund_allowed_and_large_one_held():
    assert result(data()).result == "allow"
    assert result(data({"amount_cents": 50000})).result == "allow"
    held = result(data({"amount_cents": 50001}))
    assert (held.result, held.labels) == ("hold", ["finance-lead"])


def test_two_groups_are_both_named():
    held = result(data({"amount_cents": 90000}, tier="supervised"))
    assert (held.result, held.labels) == ("hold", ["finance-lead", "operations"])


def test_hold_is_not_offered_when_approval_could_not_help():
    assert result(data({"amount_cents": 90000}, tier="untrusted")).rules == ["builtin:no-permit"]
    over_cap = result(data({"amount_cents": 90000}, amount_after=600000))
    assert (over_cap.result, over_cap.rules) == ("deny", ["daily-refund-cap"])


@pytest.mark.parametrize("args", [
    {}, {"amount_cents": None}, {"amount_cents": "1"}, {"amount_cents": 10**30},
    {"amount_cents": 1.5}, {"amount_cents": 0.123456789}, {"amount_cents": [1]},
])
def test_a_rule_that_cannot_be_checked_denies(args):
    verdict = result(data(args))
    assert (verdict.result, verdict.rules) == ("deny", ["builtin:policy-error"])


@pytest.mark.parametrize("args", [
    {"amount_cents": {"__extn": {"fn": "decimal", "arg": "1.0"}}},
    {"amount_cents": 1, "x": [{"__entity": {"type": "Agent", "id": "b"}}]},
    {"amount_cents": 1, "x": [None]},
])
def test_policy_engine_escapes_are_refused(args):
    assert result(data(args)).rules == ["builtin:invalid-arguments"]


def test_an_argument_cannot_claim_approval():
    assert result(data({"amount_cents": 90000, "approved": True})).result == "hold"


def test_log_only_rule_reports_but_does_not_block():
    verdict, shadow = evaluate(DEFAULT, data(calls_after=101))
    assert verdict.result == "allow"
    assert shadow == {"result": "deny", "rules": ["many-writes-in-a-day"], "enforced": False}


def test_redaction_reaches_nested_values():
    assert redact({"a": [{"card": "1"}], "card": 2}, {"card"}) == {
        "a": [{"card": "[redacted]"}], "card": "[redacted]"}


def test_input_survives_storage():
    d = data({"amount_cents": 100, "rate": 100.0, "big": 1e16, "small": 1e-7})
    assert evaluate(DEFAULT, json.loads(json.dumps(d))) == evaluate(DEFAULT, d)


@pytest.mark.parametrize("text, message", [
    ("permit(", "could not read"),
    ("", "no rules"),
    ("permit(principal, action, resource);", "needs an @id"),
    ('@id("a") permit(principal, action, resource); @id("a") forbid(principal, action, resource);',
     "already used"),
    ('@id("a") @approval("x") permit(principal, action, resource);', "belongs on a forbid"),
    ('@id("a") @mode("off") permit(principal, action, resource);', "only supported"),
])
def test_bad_policies_are_refused(text, message):
    with pytest.raises(PolicyError, match=message):
        compile_policy(text)
