# -*- coding: utf-8 -*-
"""Isolated SQLite WAL storage for LLM Upstream Radar.

All persisted records are scrubbed of any plaintext API keys before insert.
"""
from __future__ import annotations

import json
import pathlib
import sqlite3
import threading
import time
import uuid
from typing import Any

from detectors import fmt_time, scrub_obj

RETENTION_DAYS = 14


class RadarStore:
    def __init__(self, db_path: pathlib.Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        conn.execute("PRAGMA busy_timeout = 5000")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS runs (
                    id TEXT PRIMARY KEY,
                    run_type TEXT NOT NULL,
                    trigger_source TEXT NOT NULL,
                    started_at INTEGER NOT NULL,
                    finished_at INTEGER,
                    status TEXT NOT NULL,
                    overall_level TEXT NOT NULL,
                    critical_count INTEGER NOT NULL DEFAULT 0,
                    warn_count INTEGER NOT NULL DEFAULT 0,
                    info_count INTEGER NOT NULL DEFAULT 0,
                    summary_json TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_runs_type_started ON runs(run_type, started_at DESC);

                CREATE TABLE IF NOT EXISTS alerts (
                    id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    ts INTEGER NOT NULL,
                    severity TEXT NOT NULL,
                    category TEXT NOT NULL,
                    code TEXT NOT NULL,
                    sources_json TEXT NOT NULL,
                    base_url TEXT NOT NULL,
                    key_mask TEXT NOT NULL,
                    model TEXT NOT NULL,
                    title TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    metrics_json TEXT,
                    evidence_id TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts DESC);
                CREATE INDEX IF NOT EXISTS idx_alerts_run ON alerts(run_id);

                CREATE TABLE IF NOT EXISTS probe_results (
                    id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    ts INTEGER NOT NULL,
                    family TEXT NOT NULL,
                    base_url TEXT NOT NULL,
                    key_mask TEXT NOT NULL,
                    sources_json TEXT NOT NULL,
                    model TEXT NOT NULL,
                    status TEXT NOT NULL,
                    summary_json TEXT NOT NULL,
                    evidence_id TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_probe_run ON probe_results(run_id);

                CREATE TABLE IF NOT EXISTS passive_snapshots (
                    id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    ts INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_passive_ts ON passive_snapshots(ts DESC);

                CREATE TABLE IF NOT EXISTS fingerprint_runs (
                    id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    ts INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_fp_ts ON fingerprint_runs(ts DESC);

                CREATE TABLE IF NOT EXISTS evidence_blobs (
                    id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    ts INTEGER NOT NULL,
                    severity TEXT NOT NULL,
                    target_label TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_ev_ts ON evidence_blobs(ts DESC);
                """
            )

    def start_run(self, run_type: str, trigger_source: str) -> str:
        run_id = f"run_{int(time.time())}_{uuid.uuid4().hex[:8]}"
        now = int(time.time())
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO runs (id, run_type, trigger_source, started_at, status, overall_level) "
                "VALUES (?, ?, ?, ?, 'running', 'PENDING')",
                (run_id, run_type, trigger_source, now),
            )
        return run_id

    def finish_run(self, run_id: str, status: str, alerts: list[dict], summary: dict | None = None) -> None:
        now = int(time.time())
        crit = sum(1 for a in alerts if a.get("severity") == "CRITICAL")
        warn = sum(1 for a in alerts if a.get("severity") == "WARN")
        info = sum(1 for a in alerts if a.get("severity") == "INFO")
        overall = "ERROR" if status == "error" else ("CRITICAL" if crit > 0 else ("WARN" if warn > 0 else "OK"))
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE runs SET finished_at=?, status=?, overall_level=?, critical_count=?, warn_count=?, info_count=?, summary_json=? WHERE id=?",
                (now, status, overall, crit, warn, info, json.dumps(scrub_obj(summary or {}), ensure_ascii=False), run_id),
            )
        self._prune_old()

    def save_evidence(self, run_id: str, severity: str, target_label: str, payload: dict) -> str:
        ev_id = f"ev_{int(time.time())}_{uuid.uuid4().hex[:8]}"
        now = int(time.time())
        clean = json.dumps(scrub_obj(payload), ensure_ascii=False)
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO evidence_blobs (id, run_id, ts, severity, target_label, payload_json) VALUES (?, ?, ?, ?, ?, ?)",
                (ev_id, run_id, now, severity, target_label, clean),
            )
        return ev_id

    def save_alerts(self, run_id: str, alerts: list[dict]) -> None:
        if not alerts:
            return
        now = int(time.time())
        rows = [
            (
                f"al_{uuid.uuid4().hex[:12]}",
                run_id,
                now,
                str(a.get("severity") or "INFO"),
                str(a.get("category") or "general"),
                str(a.get("code") or "UNKNOWN"),
                json.dumps(scrub_obj(a.get("sources") or []), ensure_ascii=False),
                str(a.get("baseUrl") or ""),
                str(a.get("keyMask") or ""),
                str(a.get("model") or ""),
                str(scrub_obj(a.get("title") or "")),
                str(scrub_obj(a.get("detail") or "")),
                json.dumps(scrub_obj(a.get("metrics") or {}), ensure_ascii=False),
                a.get("evidenceId"),
            )
            for a in alerts
        ]
        with self._lock, self._connect() as conn:
            conn.executemany(
                "INSERT INTO alerts (id, run_id, ts, severity, category, code, sources_json, base_url, key_mask, model, title, detail, metrics_json, evidence_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                rows,
            )

    def save_probe_result(self, run_id: str, res: dict, evidence_id: str | None = None) -> None:
        pid = f"pr_{uuid.uuid4().hex[:12]}"
        now = int(time.time())
        clean = dict(res)
        clean.pop("rawEvidence", None)
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO probe_results (id, run_id, ts, family, base_url, key_mask, sources_json, model, status, summary_json, evidence_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    pid,
                    run_id,
                    now,
                    str(res.get("family") or "openai-responses"),
                    str(res.get("baseUrl") or ""),
                    str(res.get("keyMask") or ""),
                    json.dumps(res.get("sources") or [], ensure_ascii=False),
                    str(res.get("model") or ""),
                    str(res.get("status") or "OK"),
                    json.dumps(scrub_obj(clean), ensure_ascii=False),
                    evidence_id,
                ),
            )

    def save_passive_snapshot(self, run_id: str, payload: dict) -> None:
        sid = f"ps_{int(time.time())}_{uuid.uuid4().hex[:6]}"
        now = int(time.time())
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO passive_snapshots (id, run_id, ts, payload_json) VALUES (?, ?, ?, ?)",
                (sid, run_id, now, json.dumps(scrub_obj(payload), ensure_ascii=False)),
            )

    def save_fingerprint_run(self, run_id: str, payload: dict) -> None:
        fid = f"fp_{int(time.time())}_{uuid.uuid4().hex[:6]}"
        now = int(time.time())
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO fingerprint_runs (id, run_id, ts, payload_json) VALUES (?, ?, ?, ?)",
                (fid, run_id, now, json.dumps(scrub_obj(payload), ensure_ascii=False)),
            )

    def _prune_old(self) -> None:
        cutoff = int(time.time()) - RETENTION_DAYS * 86400
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM passive_snapshots WHERE ts < ?", (cutoff,))
            conn.execute("DELETE FROM probe_results WHERE ts < ?", (cutoff,))
            conn.execute("DELETE FROM alerts WHERE ts < ?", (cutoff,))
            conn.execute("DELETE FROM fingerprint_runs WHERE ts < ?", (cutoff,))
            conn.execute("DELETE FROM evidence_blobs WHERE ts < ?", (cutoff,))
            conn.execute("DELETE FROM runs WHERE started_at < ?", (cutoff,))

    def get_latest_passive(self) -> dict | None:
        with self._connect() as conn:
            row = conn.execute("SELECT run_id, ts, payload_json FROM passive_snapshots ORDER BY ts DESC LIMIT 1").fetchone()
            if not row:
                return None
            obj = json.loads(row["payload_json"])
            obj["runId"] = row["run_id"]
            obj["savedAt"] = fmt_time(row["ts"])
            return obj

    def get_latest_active_probes(self) -> dict:
        with self._connect() as conn:
            run_row = conn.execute(
                "SELECT id, started_at, finished_at, overall_level, critical_count, warn_count FROM runs "
                "WHERE run_type IN ('active', 'full') AND status='done' ORDER BY started_at DESC LIMIT 1"
            ).fetchone()
            if not run_row:
                return {"run": None, "probes": []}
            probes = []
            for r in conn.execute(
                "SELECT id, ts, family, base_url, key_mask, sources_json, model, status, summary_json, evidence_id "
                "FROM probe_results WHERE run_id=? ORDER BY family ASC, base_url ASC",
                (run_row["id"],),
            ).fetchall():
                item = json.loads(r["summary_json"])
                item["probeId"] = r["id"]
                item["tsStr"] = fmt_time(r["ts"])
                item["evidenceId"] = r["evidence_id"]
                probes.append(item)
            return {
                "run": {
                    "id": run_row["id"],
                    "startedAt": fmt_time(run_row["started_at"]),
                    "finishedAt": fmt_time(run_row["finished_at"]) if run_row["finished_at"] else None,
                    "overallLevel": run_row["overall_level"],
                    "criticalCount": run_row["critical_count"],
                    "warnCount": run_row["warn_count"],
                },
                "probes": probes,
            }

    def get_latest_fingerprint(self) -> dict | None:
        with self._connect() as conn:
            row = conn.execute("SELECT run_id, ts, payload_json FROM fingerprint_runs ORDER BY ts DESC LIMIT 1").fetchone()
            if not row:
                return None
            obj = json.loads(row["payload_json"])
            obj["runId"] = row["run_id"]
            obj["savedAt"] = fmt_time(row["ts"])
            return obj

    def list_runs(self, limit: int = 40) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, run_type, trigger_source, started_at, finished_at, status, overall_level, critical_count, warn_count, info_count, summary_json "
                "FROM runs ORDER BY started_at DESC LIMIT ?",
                (max(1, min(200, limit)),),
            ).fetchall()
            return [
                {
                    "id": r["id"],
                    "runType": r["run_type"],
                    "triggerSource": r["trigger_source"],
                    "startedAt": fmt_time(r["started_at"]),
                    "finishedAt": fmt_time(r["finished_at"]) if r["finished_at"] else None,
                    "durationSec": (r["finished_at"] - r["started_at"]) if r["finished_at"] else None,
                    "status": r["status"],
                    "overallLevel": r["overall_level"],
                    "criticalCount": r["critical_count"],
                    "warnCount": r["warn_count"],
                    "infoCount": r["info_count"],
                    "summary": json.loads(r["summary_json"]) if r["summary_json"] else {},
                }
                for r in rows
            ]

    def list_alerts(self, limit: int = 120, severity: str | None = None, category: str | None = None) -> list[dict]:
        clauses = []
        params: list[Any] = []
        if severity and severity in ("CRITICAL", "WARN", "INFO"):
            clauses.append("severity = ?")
            params.append(severity)
        if category:
            clauses.append("category = ?")
            params.append(category)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(max(1, min(300, limit)))
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT id, run_id, ts, severity, category, code, sources_json, base_url, key_mask, model, title, detail, metrics_json, evidence_id "
                f"FROM alerts {where} ORDER BY ts DESC LIMIT ?",
                params,
            ).fetchall()
            return [
                {
                    "id": r["id"],
                    "runId": r["run_id"],
                    "ts": r["ts"],
                    "tsStr": fmt_time(r["ts"]),
                    "severity": r["severity"],
                    "category": r["category"],
                    "code": r["code"],
                    "sources": json.loads(r["sources_json"]),
                    "baseUrl": r["base_url"],
                    "keyMask": r["key_mask"],
                    "model": r["model"],
                    "title": r["title"],
                    "detail": r["detail"],
                    "metrics": json.loads(r["metrics_json"]) if r["metrics_json"] else {},
                    "evidenceId": r["evidence_id"],
                }
                for r in rows
            ]

    def get_evidence(self, ev_id: str) -> dict | None:
        with self._connect() as conn:
            r = conn.execute(
                "SELECT id, run_id, ts, severity, target_label, payload_json FROM evidence_blobs WHERE id=?",
                (ev_id,),
            ).fetchone()
            if not r:
                return None
            return {
                "id": r["id"],
                "runId": r["run_id"],
                "tsStr": fmt_time(r["ts"]),
                "severity": r["severity"],
                "targetLabel": r["target_label"],
                "payload": json.loads(r["payload_json"]),
            }
