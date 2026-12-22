"""Guard a tool function so it runs only after AgentTrust allows it.

    trust = AgentTrust("http://localhost:8700", key)

    @trust.guard("refund.create", resource="order_id")
    def create_refund(order_id: str, amount_cents: int): ...
"""

import asyncio
import copy
import functools
import inspect
import json
import logging
import time

import httpx

__all__ = ["ActionDenied", "ActionHeld", "AgentTrust", "AgentTrustError", "DecisionUnavailable"]

log = logging.getLogger("agenttrust_sdk")


class AgentTrustError(Exception):
    """The tool did not run."""


class ActionDenied(AgentTrustError):
    def __init__(self, reason: str, rules: list[str], decision_id: str | None = None):
        super().__init__(reason)
        self.reason, self.rules, self.decision_id = reason, rules, decision_id


class ActionHeld(AgentTrustError):
    """Still waiting for a person when the wait ended."""

    def __init__(self, decision_id: str, approvers: list[str]):
        super().__init__(f"Waiting for approval from {' and '.join(approvers)} ({decision_id}).")
        self.decision_id, self.approvers = decision_id, approvers


class DecisionUnavailable(AgentTrustError):
    """No valid answer from the service, so the tool must not run."""


class AgentTrust:
    def __init__(
        self,
        url: str,
        key: str,
        *,
        timeout: float = 5.0,
        approval_wait: float = 900.0,
        poll_seconds: float = 1.0,
        on_hold=None,
        transport: httpx.BaseTransport | None = None,
    ):
        """approval_wait=0 raises ActionHeld at once. on_hold(decision) is called when waiting starts."""
        self._http = httpx.Client(
            base_url=url,
            headers={"Authorization": f"Bearer {key}"},
            timeout=timeout,
            transport=transport,
        )
        self._wait, self._poll, self._on_hold = approval_wait, poll_seconds, on_hold

    def close(self) -> None:
        self._http.close()

    def guard(self, action: str, *, resource: str | None = None):
        """Decorate a sync or async tool. `resource` names the argument that identifies the target."""

        def decorate(tool):
            signature = inspect.signature(tool)
            if resource is not None and resource not in signature.parameters:
                raise TypeError(f"{tool.__name__} has no argument called {resource!r}")

            def prepare(args, kwargs):
                bound = signature.bind(*args, **kwargs)
                bound.apply_defaults()
                # Run on private copies, so the caller cannot change them after the decision.
                bound.arguments = copy.deepcopy(bound.arguments)
                sent = dict(bound.arguments)
                for name, parameter in signature.parameters.items():
                    if parameter.kind is parameter.VAR_KEYWORD:
                        extra = sent.pop(name, {})
                        if clash := extra.keys() & sent.keys():
                            raise TypeError(f"Ambiguous arguments: {sorted(clash)}")
                        sent.update(extra)
                try:
                    sent = json.loads(json.dumps(sent, allow_nan=False))
                except (TypeError, ValueError) as exc:
                    raise TypeError(f"{action} arguments must be plain JSON values: {exc}") from exc
                body = {"action": action, "args": sent}
                if resource is not None:
                    body["resource"] = str(bound.arguments[resource])
                return bound, body

            if inspect.iscoroutinefunction(tool):

                @functools.wraps(tool)
                async def guarded(*args, **kwargs):
                    bound, body = prepare(args, kwargs)
                    decision_id = await asyncio.to_thread(self._authorize, body, _trace_id())
                    try:
                        result = await tool(*bound.args, **bound.kwargs)
                    except BaseException as exc:
                        await asyncio.shield(
                            asyncio.to_thread(self._report, decision_id, "error", exc)
                        )
                        raise
                    await asyncio.to_thread(self._report, decision_id, "success")
                    return result

            else:

                @functools.wraps(tool)
                def guarded(*args, **kwargs):
                    bound, body = prepare(args, kwargs)
                    decision_id = self._authorize(body, _trace_id())
                    try:
                        result = tool(*bound.args, **bound.kwargs)
                    except BaseException as exc:
                        self._report(decision_id, "error", exc)
                        raise
                    self._report(decision_id, "success")
                    return result

            return guarded

        return decorate

    # --- protocol ---

    def _authorize(self, body: dict, trace_id: str | None) -> str:
        """Return the decision id if the tool may run now. Every other path raises."""
        decision = self._call("POST", "/v1/decisions", {**body, "trace_id": trace_id})
        if decision["result"] == "allow":
            return decision["id"]
        if decision["result"] != "hold":
            raise ActionDenied(decision["reason"], decision["rules"], decision["id"])

        if self._on_hold:
            self._on_hold(decision)
        deadline = time.monotonic() + self._wait
        while decision["state"] == "pending":
            if time.monotonic() >= deadline:
                raise ActionHeld(decision["id"], decision["approvers"])
            time.sleep(self._poll)
            decision = self._call("GET", f"/v1/decisions/{decision['id']}")
        if decision["state"] != "approved":
            raise ActionDenied(
                f"The request was {decision['state']}.", decision["rules"], decision["id"]
            )
        final = self._call("POST", f"/v1/decisions/{decision['id']}/redeem", body)
        if final["result"] != "allow":
            raise ActionDenied(final["reason"], final["rules"], decision["id"])
        return decision["id"]

    def _call(self, method: str, path: str, body: dict | None = None) -> dict:
        try:
            response = self._http.request(method, path, json=body)
            data = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise DecisionUnavailable(f"AgentTrust did not answer: {exc}") from exc
        if response.status_code == 401:
            raise ActionDenied(data.get("detail", "Key refused."), ["builtin:key-refused"])
        if response.status_code != 200:
            raise DecisionUnavailable(f"AgentTrust answered {response.status_code}: {data}")
        if not isinstance(data, dict) or not {"id", "result", "rules", "reason"} <= data.keys():
            raise DecisionUnavailable("AgentTrust sent an answer this SDK does not understand.")
        return data

    def _report(self, decision_id: str, outcome: str, error: BaseException | None = None) -> None:
        # The tool has already run. A lost report must not hide its result from the caller.
        body = {"outcome": outcome, "error_type": type(error).__name__ if error else None}
        try:
            self._http.post(f"/v1/decisions/{decision_id}/outcome", json=body).raise_for_status()
        except httpx.HTTPError as exc:
            log.warning("Could not record the outcome of %s: %s", decision_id, exc)


def _trace_id() -> str | None:
    try:
        from opentelemetry import trace
    except ImportError:
        return None
    context = trace.get_current_span().get_span_context()
    return f"{context.trace_id:032x}" if context.is_valid else None
