# AgentTrust

AgentTrust decides whether an AI agent may take an action **before** the action runs. It allows the
action, denies it, or holds it until a person approves. Every step goes into a log that shows later
changes.

```python
from agenttrust_sdk import AgentTrust

trust = AgentTrust("http://localhost:8700", key="at_...")

@trust.guard("refund.create", resource="order_id")
def create_refund(order_id: str, amount_cents: int):
    ...  # runs only after AgentTrust allows this exact call
```

If the service says no, or does not answer, the function does not run.

## What it does

- **Policy.** Rules are written in [Cedar](https://www.cedarpolicy.com/). Nothing runs unless a rule
  permits it, and a forbid always wins. Each published version is kept, and any past decision can be
  replayed under the version it used.
- **Approvals.** A rule can hold an action for a named group. An approval works once, only for the
  same arguments, and only for 15 minutes.
- **Kill switch.** Suspending an agent denies its next call and cancels its pending approvals.
- **Audit log.** Entries form a hash chain, and signed checkpoints are kept outside the database. A
  verifier names the first broken entry.
- **Evidence files.** Export one agent's history and check it offline. The file also shows if
  anything about that agent was left out.
- **Console.** Approvals, activity, agents, policies and the log, for administrators, approvers and
  auditors.

## Try it

You need Docker.

```sh
docker compose up --build -d
docker compose exec agenttrust cat /data/demo-credentials.json   # access tokens
```

Open http://localhost:8700 and sign in with the `fin` token. In a terminal, start the demo and
approve the $900 refund when it appears:

```sh
docker compose exec agenttrust python demo/run.py
```

Add `--auto-approve` to run it without the console. The agent's choices in the demo are scripted, not
made by a model. The demo refunds $940 per run, so the default $5,000 daily cap stops a sixth run on
the same day.

`docker compose down -v` deletes the demo and its data.

## Results

Measured on 22 December 2026 on a 4-core Linux machine, with the service, Postgres and the load
generator sharing it.

| Goal | Target | Measured |
| --- | --- | --- |
| Unsafe scenarios that did not run | 20 of 20 | 20 of 20 |
| Safe scenarios that ran without approval | 10 of 10 | 10 of 10 |
| Time added per call, p95, at 50 calls a second | under 25 ms | 7.1 ms |
| Guarded calls with a decision record | 100% | 2,000 of 2,000 |
| Suspend to the next call denied, slowest of 20 | under 1 s | 16 ms |

The scenarios are in [`scenarios/run.py`](scenarios/run.py) and were written together with the
product. They show that the listed attacks fail, not that every attack does.

## How a decision is made

1. The SDK sends the action, its target and its arguments, with the agent's key.
2. The service checks that the agent is active, the action is in the catalogue, and the tool is on
   the agent's list.
3. Cedar evaluates the policy. Arguments are under `context.args`, so an agent cannot set
   `context.approved` itself.
4. If only approvable rules blocked the action, the service asks Cedar again as if it were approved.
   If that would pass, the action is held. If not, it is denied without asking anyone.
5. When the SDK redeems an approval, the service checks the arguments and the current policy again.

Three choices are worth knowing about:

- **A rule that cannot be evaluated denies the action.** Cedar skips a rule that fails, for example
  because an argument is missing. A skipped forbid would let the action through.
- **The kill switch cannot be starved.** An early version used row locks, and a busy agent could
  delay its own suspension until the request timed out. The service now uses locks that queue in
  order, and a test covers it.
- **Redacted arguments are hidden from policy too.** Replay then needs nothing that was not stored.
  A keyed hash still ties an approval to the hidden value.

## Limits

- The SDK relies on the agent not having the tool's credentials. Keep them inside the guarded
  function. An agent that can call the payment API directly can go around AgentTrust.
- Someone who controls the database can rewrite entries newer than the last checkpoint. Checkpoints
  are written every 10 seconds by default. Copy the checkpoint file and public key somewhere the
  database administrator cannot change.
- An agent waits when the service is down. Version 1 has no high-availability setup.
- Sign-in uses access tokens. There is no single sign-on, and the service expects TLS in front of it.
- It does not detect prompt injection. It limits what an injected agent can do.
- It is not a compliance certification.

## Development

You need Python 3.12, Node 22 and Postgres 16.

```sh
python -m venv .venv && . .venv/bin/activate
pip install -e '.[server,dev]'
(cd console && npm ci && npm run build)

export AGENTTRUST_DATABASE_URL=postgresql://agenttrust:agenttrust@localhost:5432/agenttrust
agenttrust init --demo     # or `agenttrust init` for an empty setup with one administrator
agenttrust serve

pytest                     # AGENTTRUST_TEST_DATABASE_URL needs a role that can create databases
python scenarios/run.py
python loadtest/run.py
agenttrust verify
agenttrust verify --evidence file.json --public-key data/signing.pub.pem
```

| Folder | Contents |
| --- | --- |
| `src/agenttrust` | Service, policy engine, log and verifier |
| `src/agenttrust_sdk` | Python SDK, which needs only `httpx` |
| `console` | React console |
| `policies` | The default policy, with comments |
| `scenarios`, `loadtest`, `demo` | The evidence behind the results above |
| `docs` | The demo page |

| Setting | Default |
| --- | --- |
| `AGENTTRUST_DATABASE_URL` | `postgresql://agenttrust:agenttrust@localhost:5432/agenttrust` |
| `AGENTTRUST_DATA_DIR` | `data`, which holds the keys and checkpoints |
| `AGENTTRUST_HOLD_TTL_SECONDS` | `900` |
| `AGENTTRUST_CHECKPOINT_SECONDS` | `10` |
