"""The hash-chained log, its signed checkpoints and the evidence export.

    content_hash = sha256(content)
    hash         = sha256(previous hash : sha256(subject) : content_hash)

Splitting the hash this way lets an evidence file prove that nothing about one agent was left
out, while other agents' entries appear only as hashes.
"""

import json
import os
import threading
from base64 import b64decode, b64encode
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .canonical import dumps, sha256

GENESIS = "0" * 64


def now() -> datetime:
    return datetime.now(UTC)


def link(prev_hash: str, subject_tag: str, content_hash: str) -> str:
    return sha256(f"{prev_hash}:{subject_tag}:{content_hash}")


def append(conn, subject: str, event: str, actor: str, body: dict) -> int:
    """Add an entry in the caller's transaction. Call it last: it holds the chain lock."""
    head = conn.execute("SELECT seq, hash FROM audit_head FOR UPDATE").fetchone()
    seq = head["seq"] + 1
    content = dumps(
        {
            "seq": seq,
            "time": now().isoformat(timespec="microseconds"),
            "subject": subject,
            "event": event,
            "actor": actor,
            "body": body,
        }
    )
    content_hash = sha256(content)
    new_hash = link(head["hash"], sha256(subject), content_hash)
    conn.execute(
        "INSERT INTO audit_log (seq, subject, event, content, content_hash, prev_hash, hash)"
        " VALUES (%s, %s, %s, %s, %s, %s, %s)",
        (seq, subject, event, content, content_hash, head["hash"], new_hash),
    )
    conn.execute("UPDATE audit_head SET seq = %s, hash = %s", (seq, new_hash))
    return seq


# --- checkpoints -----------------------------------------------------------------------------


def write_private(path: Path, data: bytes) -> None:
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(data)


def create_signing_key(data_dir: Path) -> None:
    if (data_dir / "signing.pem").exists():
        return
    key = Ed25519PrivateKey.generate()
    write_private(
        data_dir / "signing.pem",
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )
    (data_dir / "signing.pub.pem").write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )


def load_public_key(path: Path) -> Ed25519PublicKey:
    return serialization.load_pem_public_key(path.read_bytes())


class Checkpointer:
    """Signs the newest hash into a file outside the database."""

    def __init__(self, data_dir: Path):
        self.path = data_dir / "checkpoints.jsonl"
        self._key = serialization.load_pem_private_key(
            (data_dir / "signing.pem").read_bytes(), password=None
        )
        self._lock = threading.Lock()

    def latest(self) -> dict | None:
        found = read_checkpoints(self.path)
        return found[-1] if found else None

    def write(self, conn) -> dict | None:
        with self._lock:
            head = conn.execute("SELECT seq, hash FROM audit_head").fetchone()
            last = self.latest()
            if head["seq"] == 0 or (last and last["seq"] >= head["seq"]):
                return last
            body = {"seq": head["seq"], "hash": head["hash"], "time": now().isoformat()}
            signature = b64encode(self._key.sign(dumps(body).encode())).decode()
            with self.path.open("a") as f:
                f.write(dumps({**body, "signature": signature}) + "\n")
                f.flush()
                os.fsync(f.fileno())
            return {**body, "signature": signature}


def read_checkpoints(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def checkpoint_is_signed(checkpoint: dict, key: Ed25519PublicKey) -> bool:
    body = {k: checkpoint.get(k) for k in ("seq", "hash", "time")}
    try:
        key.verify(b64decode(checkpoint["signature"]), dumps(body).encode())
        return True
    except (InvalidSignature, KeyError, ValueError):
        return False


# --- evidence --------------------------------------------------------------------------------


def export_evidence(conn, checkpointer: Checkpointer, agent_id: str, start, end) -> dict:
    """One agent's entries for a period, with the hashes that tie them to a signed checkpoint."""
    checkpoint = checkpointer.write(conn)
    subject = f"agent:{agent_id}"
    bounds = conn.execute(
        "SELECT min(seq) AS lo, max(seq) AS hi FROM audit_log"
        " WHERE (content::json->>'time')::timestamptz BETWEEN %s AND %s",
        (start, end),
    ).fetchone()
    entries, versions = [], set()
    if checkpoint and bounds["lo"] is not None:
        rows = conn.execute(
            "SELECT * FROM audit_log WHERE seq BETWEEN %s AND %s ORDER BY seq",
            (bounds["lo"], checkpoint["seq"]),
        )
        for row in rows:
            entry = {
                "seq": row["seq"],
                "subject_tag": sha256(row["subject"]),
                "content_hash": row["content_hash"],
            }
            if row["subject"] == subject:
                entry["content"] = row["content"]
                body = json.loads(row["content"])["body"]
                if "policy_version" in body:
                    versions.add(body["policy_version"])
            entries.append(entry)
    first = conn.execute(
        "SELECT prev_hash FROM audit_log WHERE seq = %s", (bounds["lo"],)
    ).fetchone()
    policies = conn.execute(
        "SELECT version, text, sha256 FROM policy_versions WHERE version = ANY(%s) ORDER BY version",
        (list(versions),),
    ).fetchall()
    return {
        "format": "agenttrust-evidence-1",
        "agent": agent_id,
        "from": start.isoformat(),
        "to": end.isoformat(),
        "previous_hash": first["prev_hash"] if first else GENESIS,
        "entries": entries,
        "policies": policies,
        "checkpoint": checkpoint,
    }
