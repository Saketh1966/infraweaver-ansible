"""SQLite WAL state store for host snapshots, playbook runs & SHA-256 audit chain."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any

from infraweaver.models import HostState, utc_now_iso


class InfraWeaverStore:
    """Persistent configuration drift & Ansible convergence audit store."""

    def __init__(self, db_path: str = "data/infraweaver.db") -> None:
        self.db_path = db_path
        self._mem_conn: sqlite3.Connection | None = None
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        if self.db_path == ":memory:":
            if self._mem_conn is None:
                self._mem_conn = sqlite3.connect(":memory:", check_same_thread=False)
                self._mem_conn.row_factory = sqlite3.Row
            return self._mem_conn
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _close(self, conn: sqlite3.Connection) -> None:
        if self.db_path != ":memory:":
            conn.close()

    def _init_schema(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS host_states (
                    host_id TEXT PRIMARY KEY,
                    host_group TEXT NOT NULL,
                    env_tier TEXT NOT NULL,
                    facts_json TEXT NOT NULL,
                    service_restarts INTEGER NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS play_runs (
                    run_id TEXT PRIMARY KEY,
                    summary_json TEXT NOT NULL,
                    recorded_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS audit_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    host_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            conn.commit()
        finally:
            self._close(conn)

    def reset(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(
                """
                DELETE FROM host_states;
                DELETE FROM play_runs;
                DELETE FROM audit_events;
                """
            )
            conn.commit()
        finally:
            self._close(conn)

    def upsert_hosts(self, hosts: list[HostState]) -> None:
        conn = self._connect()
        try:
            conn.executemany(
                """
                INSERT INTO host_states (
                    host_id, host_group, env_tier, facts_json, service_restarts, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(host_id) DO UPDATE SET
                    facts_json=excluded.facts_json,
                    service_restarts=excluded.service_restarts,
                    updated_at=excluded.updated_at
                """,
                [
                    (
                        h.host_id,
                        h.host_group,
                        h.env_tier,
                        json.dumps(h.facts, sort_keys=True),
                        h.service_restarts,
                        h.updated_at,
                    )
                    for h in hosts
                ],
            )
            conn.commit()
        finally:
            self._close(conn)

    def list_hosts(self) -> list[HostState]:
        conn = self._connect()
        try:
            rows = conn.execute("SELECT * FROM host_states ORDER BY host_id").fetchall()
            return [
                HostState(
                    host_id=r["host_id"],
                    host_group=r["host_group"],
                    env_tier=r["env_tier"],
                    facts=json.loads(r["facts_json"]),
                    service_restarts=r["service_restarts"],
                    updated_at=r["updated_at"],
                )
                for r in rows
            ]
        finally:
            self._close(conn)

    def save_play_run(self, run_id: str, payload: dict[str, Any]) -> None:
        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT INTO play_runs (run_id, summary_json, recorded_at)
                VALUES (?, ?, ?)
                ON CONFLICT(run_id) DO UPDATE SET
                    summary_json=excluded.summary_json,
                    recorded_at=excluded.recorded_at
                """,
                (run_id, json.dumps(payload), utc_now_iso()),
            )
            conn.commit()
        finally:
            self._close(conn)

    def append_audit_event(
        self, host_id: str, event_type: str, actor: str, payload: dict[str, Any]
    ) -> str:
        conn = self._connect()
        try:
            last = conn.execute(
                "SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = last["event_hash"] if last else "GENESIS_0000000000"
            created_at = utc_now_iso()
            payload_json = json.dumps(payload, sort_keys=True)
            raw = f"{prev_hash}|{host_id}|{event_type}|{actor}|{payload_json}|{created_at}"
            event_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
            conn.execute(
                """
                INSERT INTO audit_events (
                    host_id, event_type, actor, payload_json, prev_hash, event_hash, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (host_id, event_type, actor, payload_json, prev_hash, event_hash, created_at),
            )
            conn.commit()
            return event_hash
        finally:
            self._close(conn)

    def verify_audit_chain(self) -> bool:
        conn = self._connect()
        try:
            rows = conn.execute("SELECT * FROM audit_events ORDER BY seq ASC").fetchall()
            expected_prev = "GENESIS_0000000000"
            for r in rows:
                if r["prev_hash"] != expected_prev:
                    return False
                raw = (
                    f"{r['prev_hash']}|{r['host_id']}|{r['event_type']}|"
                    f"{r['actor']}|{r['payload_json']}|{r['created_at']}"
                )
                if hashlib.sha256(raw.encode("utf-8")).hexdigest() != r["event_hash"]:
                    return False
                expected_prev = r["event_hash"]
            return True
        finally:
            self._close(conn)

    def list_audit_events(self, limit: int = 100) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM audit_events ORDER BY seq DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            self._close(conn)
