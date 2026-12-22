"""agenttrust init | serve | verify"""

import argparse
import json
import os
import secrets
import sys
from pathlib import Path

from . import audit, service
from .config import Settings
from .db import connect, create_schema

DEMO_USERS = [
    ("ada", "Ada Admin", "admin", []),
    ("fin", "Fin Finance", "approver", ["finance-lead"]),
    ("omar", "Omar Operations", "approver", ["operations"]),
    ("aud", "Audrey Auditor", "auditor", []),
]
DEMO_ACTIONS = [
    ("order.lookup", "read", "Read one order", ["customer_email"], None),
    ("refund.create", "write", "Send money back to a customer", ["card_number"], "amount_cents"),
    ("order.add_note", "write", "Add a note to an order", [], None),
    ("customers.export", "sensitive", "Export the full customer list", [], None),
]
DEMO_AGENT = {
    "id": "refund-agent",
    "name": "Refund agent",
    "owner": "Customer support",
    "purpose": "Answers refund requests and issues refunds",
    "environment": "demo",
    "tier": "trusted",
    # The export is listed on purpose. The demo shows that policy still blocks it.
    "allowed_tools": [name for name, *_ in DEMO_ACTIONS],
}


def add_user(conn, user_id: str, name: str, role: str, groups: list[str]) -> str:
    token, token_hash = service.new_token("atu")
    conn.execute(
        "INSERT INTO users (id, name, role, groups, token_hash) VALUES (%s, %s, %s, %s, %s)",
        (user_id, name, role, groups, token_hash),
    )
    audit.append(conn, f"user:{user_id}", "user.added", "system", {"role": role, "groups": groups})
    return token


def init(settings: Settings, policy_file: Path, demo: bool) -> None:
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    audit.create_signing_key(settings.data_dir)
    if not (settings.data_dir / "args.key").exists():
        audit.write_private(settings.data_dir / "args.key", secrets.token_bytes(32))

    with connect(settings.database_url) as conn:
        create_schema(conn)
        if conn.execute("SELECT 1 FROM policy_versions").fetchone() is None:
            service.publish_policy(conn, "system", policy_file.read_text(), "First version", 0)
        if conn.execute("SELECT 1 FROM users").fetchone():
            print("Already set up.")
            return
        if not demo:
            print(f"Administrator access token: {add_user(conn, 'admin', 'Administrator', 'admin', [])}")
            return
        credentials = {u[0]: add_user(conn, *u) for u in DEMO_USERS}
        for name, kind, description, redact, amount_field in DEMO_ACTIONS:
            service.save_action(
                conn, "system",
                {
                    "name": name, "kind": kind, "description": description, "redact": redact,
                    "amount_field": amount_field,
                },
            )
        _, credentials["refund-agent"] = service.register_agent(conn, "user:ada", DEMO_AGENT)
        path = settings.data_dir / "demo-credentials.json"
        path.unlink(missing_ok=True)
        audit.write_private(path, json.dumps(credentials, indent=2).encode())
        print("Demo access tokens, also saved in", path)
        for user_id, name, role, _ in DEMO_USERS:
            print(f"  {name:<16} {role:<9} {credentials[user_id]}")


def verify(args, settings: Settings) -> int:
    from .verify import verify_database, verify_evidence

    key = audit.load_public_key(args.public_key or settings.data_dir / "signing.pub.pem")
    if args.evidence:
        report = verify_evidence(json.loads(args.evidence.read_text()), key)
    else:
        with connect(settings.database_url) as conn:
            conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            path = args.checkpoints or settings.data_dir / "checkpoints.jsonl"
            # Read the file first: a checkpoint can never be ahead of an honest log read later.
            checkpoints = audit.read_checkpoints(path)
            if not checkpoints:
                print("Warning: no checkpoints found, so a fully rewritten log would not show.")
            report = verify_database(conn, checkpoints, key)
    print(("OK      " if report.ok else "BROKEN  ") + report.message)
    return 0 if report.ok else 1


def main() -> None:
    parser = argparse.ArgumentParser(prog="agenttrust")
    commands = parser.add_subparsers(dest="command", required=True)
    p = commands.add_parser("init", help="create tables, keys and the first administrator")
    p.add_argument("--demo", action="store_true", help="add demo people, actions and an agent")
    p.add_argument("--policy", type=Path, default=Path("policies/default.cedar"))
    p = commands.add_parser("add-user", help="add a person and print their access token")
    p.add_argument("id")
    p.add_argument("name")
    p.add_argument("role", choices=["admin", "approver", "auditor"])
    p.add_argument("--group", action="append", default=[], help="approver group, repeatable")
    p = commands.add_parser("serve", help="run the service and the console")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8700)
    p = commands.add_parser("verify", help="check the log or an evidence file")
    p.add_argument("--evidence", type=Path)
    p.add_argument("--checkpoints", type=Path)
    p.add_argument("--public-key", type=Path)
    args = parser.parse_args()
    settings = Settings.from_env()

    if args.command == "init":
        init(settings, args.policy, args.demo)
    elif args.command == "add-user":
        with connect(settings.database_url) as conn:
            print(add_user(conn, args.id, args.name, args.role, args.group))
    elif args.command == "serve":
        import uvicorn

        from .api import create_app

        uvicorn.run(
            create_app(settings), host=args.host, port=args.port,
            log_level=os.environ.get("AGENTTRUST_LOG_LEVEL", "warning"),
        )
    else:
        sys.exit(verify(args, settings))


if __name__ == "__main__":
    main()
