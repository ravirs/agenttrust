"""Each test session gets its own database and a real server. Set AGENTTRUST_TEST_DATABASE_URL to
a role that may create databases."""

import json
import os
import secrets
import socket
import threading
import time
from pathlib import Path

import httpx
import psycopg
import pytest
import uvicorn
from psycopg.conninfo import make_conninfo

from agenttrust.api import create_app
from agenttrust.cli import init
from agenttrust.config import Settings
from agenttrust.db import connect
from agenttrust_sdk import AgentTrust

ADMIN_URL = os.environ.get(
    "AGENTTRUST_TEST_DATABASE_URL", "postgresql://agenttrust:agenttrust@localhost:5432/agenttrust"
)
ROOT = Path(__file__).parent.parent


class Server:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.tokens = json.loads((settings.data_dir / "demo-credentials.json").read_text())
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        self.url = f"http://127.0.0.1:{port}"
        config = uvicorn.Config(create_app(settings), port=port, log_level="warning")
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(target=self._server.run, daemon=True)
        self._thread.start()
        while not self._server.started:
            time.sleep(0.02)

    def stop(self):
        self._server.should_exit = True
        self._thread.join()

    def db(self):
        return connect(self.settings.database_url)

    def call(self, who: str, method: str, path: str, body=None, **kw) -> httpx.Response:
        token = self.tokens.get(who, who)
        return httpx.request(
            method, self.url + path, json=body, headers={"Authorization": f"Bearer {token}"}, **kw
        )

    def new_agent(self, tier="trusted", tools=None) -> tuple[str, str]:
        agent_id = f"t-{secrets.token_hex(4)}"
        r = self.call("ada", "POST", "/v1/agents", {
            "id": agent_id, "name": agent_id, "owner": "tests", "purpose": "testing",
            "environment": "test", "tier": tier,
            "allowed_tools": tools or ["order.lookup", "refund.create", "customers.export"],
        })
        assert r.status_code == 201, r.text
        return agent_id, r.json()["key"]

    def sdk(self, key: str, **kw) -> AgentTrust:
        return AgentTrust(self.url, key, **{"poll_seconds": 0.02, "approval_wait": 5, **kw})


def start_server(tmp: Path, **overrides):
    name = f"at_test_{secrets.token_hex(4)}"
    admin = psycopg.connect(ADMIN_URL, autocommit=True)
    admin.execute(f"CREATE DATABASE {name}")
    values = {
        "database_url": make_conninfo(ADMIN_URL, dbname=name), "data_dir": tmp, "checkpoint_seconds": 3600,
        "hold_ttl_seconds": 900, "console_dir": None,
    }
    settings = Settings(**{**values, **overrides})
    init(settings, ROOT / "policies/default.cedar", demo=True)
    server = Server(settings)

    def cleanup():
        server.stop()
        admin.execute(f"DROP DATABASE {name} WITH (FORCE)")
        admin.close()

    return server, cleanup


@pytest.fixture(scope="session")
def server(tmp_path_factory):
    s, cleanup = start_server(tmp_path_factory.mktemp("data"))
    yield s
    cleanup()


@pytest.fixture
def fresh(tmp_path):
    """A private server, for tests that damage the log or change the policy."""
    s, cleanup = start_server(tmp_path)
    yield s
    cleanup()
