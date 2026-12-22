"""Turns one described action into allow, deny or hold.

`evaluate` is a pure function of the compiled policy and its input. A stored decision can
therefore be replayed later and must give the same answer.
"""

import json
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation

import cedarpy

RESERVED_KEYS = {"__entity", "__extn", "__expr"}  # Cedar's JSON escapes; an agent must not send them


class PolicyError(ValueError):
    """The policy text cannot be used."""


class InvalidArguments(ValueError):
    """The arguments cannot be shown to policy safely."""


@dataclass(frozen=True)
class Policy:
    enforced: cedarpy.PolicySet
    everything: cedarpy.PolicySet | None  # set only when log-only rules exist
    approval_labels: dict[str, str]  # rule id -> approver group
    log_only: frozenset[str]


@dataclass(frozen=True)
class Verdict:
    result: str  # allow, deny or hold
    rules: list[str]
    reason: str
    labels: list[str]


def compile_policy(text: str) -> Policy:
    try:
        parsed = json.loads(cedarpy.policies_to_json_str(text))
    except ValueError as exc:
        raise PolicyError(f"Cedar could not read the policy: {exc}") from exc
    if parsed.get("templates") or parsed.get("templateLinks"):
        raise PolicyError("Policy templates are not supported.")
    rules = parsed["staticPolicies"]
    if not rules:
        raise PolicyError("The policy has no rules.")

    labels: dict[str, str] = {}
    log_only: set[str] = set()
    seen: set[str] = set()
    for rule in rules.values():
        notes = rule.get("annotations", {})
        rule_id = notes.get("id")
        if not rule_id:
            raise PolicyError("Every rule needs an @id.")
        if rule_id in seen or rule_id.startswith("builtin:"):
            raise PolicyError(f'The rule id "{rule_id}" is already used or reserved.')
        seen.add(rule_id)
        if "approval" in notes:
            if rule["effect"] != "forbid":
                raise PolicyError(f'"{rule_id}": @approval belongs on a forbid rule.')
            if not notes["approval"]:
                raise PolicyError(f'"{rule_id}": @approval needs an approver group.')
            labels[rule_id] = notes["approval"]
        if "mode" in notes:
            if notes["mode"] != "log":
                raise PolicyError(f'"{rule_id}": the only supported @mode is "log".')
            log_only.add(rule_id)

    everything = cedarpy.PolicySet.from_str(text)
    if not log_only:
        return Policy(everything, None, labels, frozenset())
    kept = {k: r for k, r in rules.items() if r["annotations"]["id"] not in log_only}
    if not kept:
        raise PolicyError("At least one rule must be enforced.")
    enforced_text = cedarpy.policies_from_json_str(json.dumps({**parsed, "staticPolicies": kept}))
    return Policy(
        cedarpy.PolicySet.from_str(enforced_text), everything, labels, frozenset(log_only)
    )


def to_cedar(value, depth: int = 0):
    """Convert a JSON argument for Cedar, refusing anything that could change its meaning."""
    if depth > 10:
        raise InvalidArguments("Arguments are nested too deeply.")
    if isinstance(value, dict):
        if RESERVED_KEYS & value.keys():
            raise InvalidArguments("Arguments use a name reserved by the policy engine.")
        # Cedar has no null, so a null argument is the same as an absent one.
        return {k: to_cedar(v, depth + 1) for k, v in value.items() if v is not None}
    if isinstance(value, list):
        if any(v is None for v in value):
            raise InvalidArguments("Lists may not contain null.")
        return [to_cedar(v, depth + 1) for v in value]
    if isinstance(value, float):
        try:
            number = Decimal(repr(value))
            if number.as_tuple().exponent >= -4 and abs(number) < Decimal("9e14"):
                return {"__extn": {"fn": "decimal", "arg": f"{number:.4f}"}}
        except InvalidOperation:
            pass
        # Too precise for Cedar. As text, a numeric comparison fails and the action is denied.
        return repr(value)
    return value


def redact(value, names: set[str]):
    if isinstance(value, dict):
        return {k: "[redacted]" if k in names else redact(v, names) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v, names) for v in value]
    return value


def _ask(policies: cedarpy.PolicySet, data: dict, args, approved: bool):
    agent, action = data["agent"], data["action"]
    principal = {"type": "Agent", "id": agent["id"]}
    action_uid = {"type": "Action", "id": action["name"]}
    request = {
        "principal": principal,
        "action": action_uid,
        "resource": {"type": "Resource", "id": data["resource"]},
        "context": {"args": args, "approved": approved, "usage": data["usage"]},
    }
    entities = [
        {
            "uid": principal,
            "attrs": {"tier": agent["tier"], "environment": agent["environment"]},
            "parents": [],
        },
        {"uid": action_uid, "attrs": {}, "parents": [{"type": "Action", "id": action["kind"]}]},
    ]
    answer = cedarpy.is_authorized(request, policies, entities)
    names = answer.diagnostics.id_annotations_by_reason
    rules = sorted(names.get(r, r) for r in answer.diagnostics.reasons)
    return answer, rules


def _decide(policies: cedarpy.PolicySet, labels: dict[str, str], data: dict, args) -> Verdict:
    answer, rules = _ask(policies, data, args, approved=False)
    # Cedar skips a rule that fails to evaluate. A skipped forbid would let the action through,
    # so any evaluation error is a denial.
    if answer.diagnostics.errors:
        return _builtin("policy-error", f"A rule could not be checked: {answer.diagnostics.errors[0]}")
    if answer.allowed:
        return Verdict("allow", rules, f"Permitted by {', '.join(rules)}.", [])
    if not rules:
        return _builtin("no-permit", "No rule permits this action.")
    hard = [r for r in rules if r not in labels]
    if hard:
        return Verdict("deny", hard, f"Forbidden by {', '.join(hard)}.", [])

    # Only approvable rules blocked it. Cedar does not say whether a permit also matched,
    # so ask again as if approved before bothering a person.
    second, second_rules = _ask(policies, data, args, approved=True)
    if second.allowed_without_errors:
        groups = sorted({labels[r] for r in rules})
        return Verdict("hold", rules, f"Needs approval from {' and '.join(groups)}.", groups)
    if second_rules:
        return Verdict("deny", second_rules, f"Forbidden by {', '.join(second_rules)}.", [])
    return _builtin("no-permit", "No rule permits this action, even with approval.")


def _builtin(name: str, reason: str) -> Verdict:
    return Verdict("deny", [f"builtin:{name}"], reason, [])


def evaluate(policy: Policy, data: dict) -> tuple[Verdict, dict | None]:
    """Return the enforced verdict, and what log-only rules would have done if that differs.

    data = {agent: {id, tier, environment, status, allowed_tools}, action: {name, kind | null},
            resource, args (already redacted), usage: {calls_after, amount_after?}}
    """
    agent, action = data["agent"], data["action"]
    if agent["status"] != "active":
        return _builtin("agent-suspended", "This agent is suspended."), None
    if action["kind"] is None:
        return _builtin("unknown-action", "This action is not in the catalogue."), None
    if action["name"] not in agent["allowed_tools"]:
        return _builtin("tool-not-listed", "This tool is not on the agent's allowed list."), None
    try:
        args = to_cedar(data["args"])
    except InvalidArguments as exc:
        return _builtin("invalid-arguments", str(exc)), None

    verdict = _decide(policy.enforced, policy.approval_labels, data, args)
    shadow = None
    if policy.everything is not None:
        would = _decide(policy.everything, policy.approval_labels, data, args)
        if would.result != verdict.result:
            shadow = {"result": would.result, "rules": would.rules, "enforced": False}
    return verdict, shadow
