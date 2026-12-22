"""HTTP interface. Agents use keys that start `at_`, people use tokens that start `atu_`."""

import logging
import threading
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from . import audit, service
from .canonical import sha256
from .config import Settings
from .db import make_pool
from .engine import PolicyError, compile_policy
from .service import ServiceError
from .verify import verify_database

log = logging.getLogger("agenttrust")
Tier = Literal["untrusted", "supervised", "trusted"]
Text = Annotated[str, Field(min_length=1, max_length=500)]


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ActionRequest(Body):
    action: Annotated[str, Field(min_length=1, max_length=200)]
    resource: Annotated[str, Field(max_length=500)] = "any"
    args: dict[str, Any] = {}


class DecisionRequest(ActionRequest):
    trace_id: Annotated[str, Field(pattern="^[0-9a-f]{32}$")] | None = None


class Outcome(Body):
    outcome: Literal["success", "error"]
    error_type: Annotated[str, Field(max_length=200)] | None = None


class NewAgent(Body):
    id: str
    name: Text
    owner: Text
    purpose: Text
    environment: Text
    tier: Tier = "untrusted"
    allowed_tools: list[str] = []


class AgentChanges(Body):
    name: Text | None = None
    owner: Text | None = None
    purpose: Text | None = None
    environment: Text | None = None
    tier: Tier | None = None
    allowed_tools: list[str] | None = None


class Reason(Body):
    reason: Text


class Review(Body):
    approve: bool
    reason: Text


class PolicyDraft(Body):
    text: Annotated[str, Field(max_length=200_000)]
    note: Annotated[str, Field(max_length=500)] = ""
    base_version: int = 0


class ActionType(Body):
    name: str
    kind: Literal["read", "write", "sensitive"]
    description: Annotated[str, Field(max_length=500)] = ""
    redact: list[str] = []
    amount_field: str | None = None


def create_app(settings: Settings) -> FastAPI:
    pool = make_pool(settings.database_url)
    checkpointer = audit.Checkpointer(settings.data_dir)
    hash_key = (settings.data_dir / "args.key").read_bytes()
    public_key = audit.load_public_key(settings.data_dir / "signing.pub.pem")
    stop = threading.Event()

    def housekeeping():
        # Runs at startup and once more at shutdown, so a short-lived service is still checkpointed.
        stopping = False
        while not stopping:
            stopping = stop.is_set()
            try:
                with pool.connection() as conn:
                    service.expire_holds(conn)
                with pool.connection() as conn:
                    checkpointer.write(conn)
            except Exception:
                log.exception("Housekeeping failed and will be retried")
            if not stopping:
                stop.wait(settings.checkpoint_seconds)

    @asynccontextmanager
    async def lifespan(_app):
        worker = threading.Thread(target=housekeeping, daemon=True)
        worker.start()
        yield
        stop.set()
        worker.join(timeout=5)
        pool.close()

    app = FastAPI(title="AgentTrust", version="0.1.0", lifespan=lifespan)

    @app.exception_handler(ServiceError)
    def service_error(_request, exc: ServiceError):
        return JSONResponse({"detail": exc.message}, exc.status)

    @app.exception_handler(PolicyError)
    def policy_error(_request, exc: PolicyError):
        return JSONResponse({"detail": str(exc)}, 422)

    @app.exception_handler(RequestValidationError)
    def invalid(_request, exc: RequestValidationError):
        # The default handler echoes the input, which could be a secret argument.
        first = exc.errors()[0]
        where = ".".join(str(p) for p in first["loc"] if p != "body")
        return JSONResponse({"detail": f"{where}: {first['msg']}".lstrip(": ")}, 422)

    @app.middleware("http")
    async def headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if not request.url.path.startswith(("/docs", "/openapi")):
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
            )
        if request.url.path.startswith("/v1/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    def bearer(authorization: Annotated[str, Header()] = "") -> str:
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise ServiceError(401, "Send a bearer token.")
        return token

    Token = Annotated[str, Depends(bearer)]

    @app.get("/healthz")
    def health():
        with pool.connection() as conn:
            conn.execute("SELECT 1")
        return {"status": "ok"}

    # --- for agents ---

    def as_agent(conn, token: str) -> dict:
        agent = service.authenticate_agent(conn, token)
        if agent["revoked_at"] is not None:
            service.reject_revoked_key(conn, agent)
            conn.commit()  # keep the record even though the request fails
            raise ServiceError(401, "This agent key was revoked.")
        return agent

    def agent_view(row: dict) -> dict:
        expired = row["state"] in ("pending", "approved") and row["expires_at"] <= audit.now()
        return {
            "id": row["id"],
            "result": row["result"],
            "state": "expired" if expired else row["state"],
            "rules": row["rules"],
            "reason": row["reason"],
            "approvers": row["labels"],
            "expires_at": row["expires_at"],
        }

    @app.post("/v1/decisions")
    def decide(body: DecisionRequest, token: Token):
        with pool.connection() as conn:
            agent = as_agent(conn, token)
            row = service.decide(
                conn, hash_key, settings.hold_ttl_seconds, agent, body.action, body.resource,
                body.args, body.trace_id,
            )
        return agent_view(row)

    @app.post("/v1/decisions/{decision_id}/redeem")
    def redeem(decision_id: str, body: ActionRequest, token: Token):
        with pool.connection() as conn:
            agent = as_agent(conn, token)
            verdict = service.redeem(
                conn, hash_key, agent, decision_id, body.action, body.resource, body.args
            )
        return {
            "id": decision_id, "result": verdict.result, "rules": verdict.rules,
            "reason": verdict.reason,
        }

    @app.post("/v1/decisions/{decision_id}/outcome", status_code=204)
    def outcome(decision_id: str, body: Outcome, token: Token):
        with pool.connection() as conn:
            agent = as_agent(conn, token)
            service.record_outcome(conn, agent, decision_id, body.outcome, body.error_type)

    # --- for people ---

    def find_user(token: str) -> dict:
        with pool.connection() as conn:
            user = conn.execute(
                "SELECT id, name, role, groups FROM users WHERE token_hash = %s", (sha256(token),)
            ).fetchone()
        if user is None:
            raise ServiceError(401, "Unknown access token.")
        return user

    def person(*roles: str):
        def check(token: Token) -> dict:
            user = find_user(token)
            if roles and user["role"] not in roles:
                raise ServiceError(403, f"This needs the {' or '.join(roles)} role.")
            return user

        return Annotated[dict, Depends(check)]

    Anyone, Admin, Approver = person(), person("admin"), person("approver")
    AuditReader = person("admin", "auditor")

    @app.get("/v1/me")
    def me(user: Anyone):
        return user

    @app.get("/v1/agents")
    def agents(_user: Anyone):
        with pool.connection() as conn:
            return conn.execute(
                "SELECT a.*, (SELECT max(created_at) FROM decisions d WHERE d.agent_id = a.id)"
                " AS last_seen FROM agents a ORDER BY a.name"
            ).fetchall()

    @app.post("/v1/agents", status_code=201)
    def add_agent(body: NewAgent, user: Admin):
        with pool.connection() as conn:
            row, key = service.register_agent(conn, f"user:{user['id']}", body.model_dump())
        return {**row, "key": key}

    @app.patch("/v1/agents/{agent_id}")
    def change_agent(agent_id: str, body: AgentChanges, user: Admin):
        with pool.connection() as conn:
            changes = body.model_dump(exclude_none=True)
            return service.update_agent(conn, f"user:{user['id']}", agent_id, changes)

    @app.post("/v1/agents/{agent_id}/suspend")
    def suspend(agent_id: str, body: Reason, user: Admin):
        with pool.connection() as conn:
            return service.set_suspended(conn, f"user:{user['id']}", agent_id, True, body.reason)

    @app.post("/v1/agents/{agent_id}/resume")
    def resume(agent_id: str, body: Reason, user: Admin):
        with pool.connection() as conn:
            return service.set_suspended(conn, f"user:{user['id']}", agent_id, False, body.reason)

    @app.post("/v1/agents/{agent_id}/rotate-key")
    def rotate(agent_id: str, user: Admin):
        with pool.connection() as conn:
            return {"key": service.rotate_key(conn, f"user:{user['id']}", agent_id)}

    @app.get("/v1/actions")
    def actions(_user: Anyone):
        with pool.connection() as conn:
            return conn.execute("SELECT * FROM actions ORDER BY name").fetchall()

    @app.put("/v1/actions")
    def save_action(body: ActionType, user: Admin):
        with pool.connection() as conn:
            return service.save_action(conn, f"user:{user['id']}", body.model_dump())

    @app.get("/v1/policies")
    def policies(_user: Anyone):
        with pool.connection() as conn:
            return conn.execute("SELECT * FROM policy_versions ORDER BY version DESC").fetchall()

    @app.post("/v1/policies/check")
    def check_policy(body: PolicyDraft, _user: Admin):
        policy = compile_policy(body.text)
        return {"approval_rules": policy.approval_labels, "log_only": sorted(policy.log_only)}

    @app.post("/v1/policies", status_code=201)
    def publish(body: PolicyDraft, user: Admin):
        with pool.connection() as conn:
            return service.publish_policy(
                conn, f"user:{user['id']}", body.text, body.note, body.base_version
            )

    DECISION_VIEW = (
        "SELECT d.id, d.agent_id, a.name AS agent_name, a.purpose, a.tier, d.action, d.resource,"
        " d.input->'args' AS args, d.args_hash, d.policy_version, d.result, d.rules, d.reason,"
        " d.shadow, d.trace_id, d.labels, d.outcome, d.created_at, d.expires_at,"
        " CASE WHEN d.state IN ('pending', 'approved') AND d.expires_at <= now() THEN 'expired'"
        "      ELSE d.state END AS state,"
        " coalesce((SELECT json_agg(json_build_object('label', p.label, 'user', u.name,"
        "   'approved', p.approved, 'reason', p.reason, 'at', p.created_at) ORDER BY p.created_at)"
        "   FROM approvals p JOIN users u ON u.id = p.user_id WHERE p.decision_id = d.id), '[]')"
        "   AS approvals"
        " FROM decisions d JOIN agents a ON a.id = d.agent_id"
    )

    @app.get("/v1/decisions")
    def decisions(
        _user: Anyone, agent: str | None = None, result: str | None = None,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
    ):
        with pool.connection() as conn:
            return conn.execute(
                DECISION_VIEW + " WHERE (%(agent)s::text IS NULL OR d.agent_id = %(agent)s)"
                " AND (%(result)s::text IS NULL OR d.result = %(result)s)"
                " ORDER BY d.created_at DESC LIMIT %(limit)s",
                {"agent": agent, "result": result, "limit": limit},
            ).fetchall()

    @app.get("/v1/decisions/{decision_id}")
    def decision(decision_id: str, token: Token):
        """An agent may read its own decision, and any signed-in person may read all of them."""
        with pool.connection() as conn:
            if token.startswith("at_"):
                agent = as_agent(conn, token)
                row = conn.execute(
                    "SELECT * FROM decisions WHERE id = %s AND agent_id = %s",
                    (decision_id, agent["id"]),
                ).fetchone()
                if row:
                    return agent_view(row)
            elif find_user(token):
                row = conn.execute(DECISION_VIEW + " WHERE d.id = %s", (decision_id,)).fetchone()
                if row:
                    return row
        raise ServiceError(404, "There is no such decision.")

    @app.post("/v1/decisions/{decision_id}/replay")
    def replay(decision_id: str, _user: Anyone):
        with pool.connection() as conn:
            return service.replay(conn, decision_id)

    @app.get("/v1/approvals")
    def approvals(_user: Anyone):
        with pool.connection() as conn:
            return conn.execute(
                DECISION_VIEW + " WHERE d.state = 'pending' AND d.expires_at > now()"
                " ORDER BY d.created_at"
            ).fetchall()

    @app.post("/v1/approvals/{decision_id}")
    def review(decision_id: str, body: Review, user: Approver):
        with pool.connection() as conn:
            row = service.review(conn, user, decision_id, body.approve, body.reason)
        return {"id": row["id"], "state": row["state"]}

    @app.get("/v1/audit")
    def audit_entries(
        _user: AuditReader, before: int | None = None, subject: str | None = None,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
    ):
        with pool.connection() as conn:
            return conn.execute(
                "SELECT seq, subject, event, content::json AS content, hash FROM audit_log"
                " WHERE (%(before)s::bigint IS NULL OR seq < %(before)s)"
                " AND (%(subject)s::text IS NULL OR subject = %(subject)s)"
                " ORDER BY seq DESC LIMIT %(limit)s",
                {"before": before, "subject": subject, "limit": limit},
            ).fetchall()

    @app.get("/v1/audit/verify")
    def verify(_user: AuditReader):
        with pool.connection() as conn:
            conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            conn.execute("SELECT 1")  # take the snapshot before reading the checkpoint file
            head = conn.execute("SELECT seq FROM audit_head").fetchone()["seq"]
            known = [
                c for c in audit.read_checkpoints(checkpointer.path) if c["seq"] <= head
            ]
            return verify_database(conn, known, public_key)

    @app.get("/v1/evidence")
    def evidence(
        _user: AuditReader, agent: str, start: datetime, end: datetime
    ):
        if start.tzinfo is None or end.tzinfo is None or start > end:
            raise HTTPException(422, "Give a start and end with time zones, start first.")
        with pool.connection() as conn:
            bundle = audit.export_evidence(conn, checkpointer, agent, start, end)
        name = f"agenttrust-{sha256(agent)[:8]}-evidence.json"
        return JSONResponse(bundle, headers={"Content-Disposition": f'attachment; filename="{name}"'})

    if settings.console_dir:
        console = settings.console_dir
        app.mount("/assets", StaticFiles(directory=console / "assets"), name="assets")

        @app.get("/", include_in_schema=False)
        def index():
            return FileResponse(console / "index.html")

    return app
