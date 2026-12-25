# -*- coding: utf-8 -*-
"""LLM Upstream Radar — Zero-Dependency HTTP Service & Multi-Cadence Scheduler.

Authentication modes (via environment variables):
- Proxy Basic Auth mode (recommended behind Nginx): Nginx verifies .htpasswd and
  sets `X-Radar-Auth-User $remote_user` (set `RADAR_TRUST_PROXY_USER=1`).
- Built-in Basic Auth mode: set `RADAR_BASIC_USER` and `RADAR_BASIC_PASS`.
- API Key header mode: set `RADAR_API_KEY` (checked via `x-api-key` / `Bearer`).
- Local development mode: if none of the above are set AND bound to `127.0.0.1`,
  dashboard access works directly on localhost.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import pathlib
import socket
import threading
import time
import traceback
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from detectors import (
    audit_claude_target_standard,
    audit_responses_target_standard,
    discover_sources,
    fmt_time,
    mask_key,
    run_deep_fingerprint_audit,
    run_passive_audit,
    scrub_obj,
)
from storage import RadarStore

APP_DIR = pathlib.Path(__file__).resolve().parent
STATIC_INDEX = APP_DIR / "static" / "index.html"
DATA_DIR = pathlib.Path(os.environ.get("RADAR_DATA_DIR", str(APP_DIR / "data")))
DB_PATH = DATA_DIR / "radar.db"
BIND_HOST = os.environ.get("RADAR_HOST", "127.0.0.1")
BIND_PORT = int(os.environ.get("RADAR_PORT", "8088"))

TRUST_PROXY_USER = os.environ.get("RADAR_TRUST_PROXY_USER", "0") == "1"
BASIC_USER = os.environ.get("RADAR_BASIC_USER", "").strip()
BASIC_PASS = os.environ.get("RADAR_BASIC_PASS", "").strip()
API_KEY = os.environ.get("RADAR_API_KEY", "").strip()

PASSIVE_INTERVAL_SEC = int(os.environ.get("RADAR_PASSIVE_INTERVAL", "300"))
ACTIVE_INTERVAL_SEC = int(os.environ.get("RADAR_ACTIVE_INTERVAL", "7200"))
FINGERPRINT_INTERVAL_SEC = int(os.environ.get("RADAR_FINGERPRINT_INTERVAL", "43200"))

STORE: RadarStore | None = None
COORDINATOR: JobCoordinator | None = None


class JobCoordinator:
    def __init__(self, store: RadarStore) -> None:
        self.store = store
        self._lock = threading.Lock()
        self._active_jobs: dict[str, dict] = {}
        self._last_passive_ts = 0.0
        self._last_active_ts = 0.0
        self._last_fp_ts = 0.0
        self._load_last_run_times()

    def _load_last_run_times(self) -> None:
        try:
            latest_p = self.store.get_latest_passive()
            if latest_p and latest_p.get("checkedAtEpoch"):
                self._last_passive_ts = float(latest_p["checkedAtEpoch"])
            if self.store.get_latest_active_probes().get("run"):
                self._last_active_ts = time.time() - 600
            if self.store.get_latest_fingerprint():
                self._last_fp_ts = time.time() - 600
        except Exception:
            pass

    def get_jobs_snapshot(self) -> dict:
        with self._lock:
            now = time.time()
            return {
                "running": list(self._active_jobs.values()),
                "intervalsSec": {
                    "passive": PASSIVE_INTERVAL_SEC,
                    "active": ACTIVE_INTERVAL_SEC,
                    "fingerprint": FINGERPRINT_INTERVAL_SEC,
                },
                "nextScheduled": {
                    "passive": fmt_time(max(now, self._last_passive_ts + PASSIVE_INTERVAL_SEC)),
                    "active": fmt_time(max(now, self._last_active_ts + ACTIVE_INTERVAL_SEC)),
                    "fingerprint": fmt_time(max(now, self._last_fp_ts + FINGERPRINT_INTERVAL_SEC)),
                },
            }

    def trigger(self, mode: str, trigger_source: str, source_name: str | None = None, include_cache_burst: bool = True) -> dict:
        job_key = f"{mode}:{source_name or 'all'}"
        with self._lock:
            if job_key in self._active_jobs:
                return {"started": False, "alreadyRunning": True, "job": self._active_jobs[job_key]}
            run_id = self.store.start_run(mode, trigger_source)
            job = {
                "jobKey": job_key,
                "runId": run_id,
                "mode": mode,
                "sourceName": source_name,
                "triggerSource": trigger_source,
                "startedAt": fmt_time(),
                "stage": "initializing",
            }
            self._active_jobs[job_key] = job

        t = threading.Thread(
            target=self._execute_job,
            args=(job_key, run_id, mode, source_name, include_cache_burst),
            daemon=True,
        )
        t.start()
        return {"started": True, "alreadyRunning": False, "job": job}

    def _set_stage(self, job_key: str, stage: str) -> None:
        with self._lock:
            if job_key in self._active_jobs:
                self._active_jobs[job_key]["stage"] = stage

    def _execute_job(self, job_key: str, run_id: str, mode: str, source_name: str | None, include_cache_burst: bool) -> None:
        all_alerts: list[dict] = []
        summary: dict[str, Any] = {"mode": mode, "sourceName": source_name}
        try:
            if mode in ("passive", "full"):
                self._set_stage(job_key, "Analyzing passive traffic logs (BPT / 24h cache-shaving histogram / errors)...")
                p_res = run_passive_audit(lookback_hours=4.0, cache_window_hours=24.0)
                self.store.save_passive_snapshot(run_id, p_res)
                p_alerts = p_res.get("alerts") or []
                for a in p_alerts:
                    if a.get("severity") == "CRITICAL":
                        ev_id = self.store.save_evidence(
                            run_id,
                            "CRITICAL",
                            f"passive:{','.join(a.get('sources') or ['unknown'])}",
                            {
                                "alert": a,
                                "checkedAt": p_res.get("checkedAt"),
                                "matchingHistograms": [
                                    h for h in (p_res.get("cacheHistograms") or [])
                                    if h["sourceName"] in (a.get("sources") or [])
                                ],
                                "matchingPassiveRows": [
                                    r for r in (p_res.get("passiveRows") or [])
                                    if r["sourceName"] in (a.get("sources") or [])
                                ],
                            },
                        )
                        a["evidenceId"] = ev_id
                all_alerts.extend(p_alerts)
                summary["passiveSources"] = len(p_res.get("passiveRows") or [])
                summary["cacheHistograms"] = len(p_res.get("cacheHistograms") or [])
                with self._lock:
                    self._last_passive_ts = time.time()

            if mode in ("active", "single", "full"):
                disc = discover_sources(include_disabled=bool(source_name))
                openai_targets = disc["openaiTargets"]
                claude_targets = disc["claudeTargets"]
                if source_name:
                    openai_targets = [t for t in openai_targets if source_name in t["sources"]]
                    claude_targets = [t for t in claude_targets if source_name in t["sources"]]

                probed_count = 0
                for idx, t in enumerate(openai_targets, 1):
                    self._set_stage(job_key, f"Probing OpenAI Responses [{idx}/{len(openai_targets)}] {t['sources'][0]} ({t['keyMask']})...")
                    res = audit_responses_target_standard(t, include_cache_burst=include_cache_burst)
                    ev_id = None
                    if res.get("rawEvidence"):
                        ev_id = self.store.save_evidence(run_id, res["status"], f"{t['sources'][0]} ({t['keyMask']})", res["rawEvidence"])
                    self.store.save_probe_result(run_id, res, evidence_id=ev_id)
                    for a in res.get("alerts") or []:
                        all_alerts.append({
                            **a,
                            "baseUrl": res["baseUrl"],
                            "keyMask": res["keyMask"],
                            "sources": res["sources"],
                            "model": res["model"],
                            "evidenceId": ev_id,
                        })
                    probed_count += 1

                for idx, t in enumerate(claude_targets, 1):
                    self._set_stage(job_key, f"Probing Claude [{idx}/{len(claude_targets)}] {t['sources'][0]} ({t['keyMask']})...")
                    res = audit_claude_target_standard(t)
                    ev_id = None
                    if res.get("rawEvidence"):
                        ev_id = self.store.save_evidence(run_id, res["status"], f"claude:{t['sources'][0]} ({t['keyMask']})", res["rawEvidence"])
                    self.store.save_probe_result(run_id, res, evidence_id=ev_id)
                    for a in res.get("alerts") or []:
                        all_alerts.append({
                            **a,
                            "baseUrl": res["baseUrl"],
                            "keyMask": res["keyMask"],
                            "sources": res["sources"],
                            "model": res["model"],
                            "evidenceId": ev_id,
                        })
                    probed_count += 1

                summary["activeProbedKeys"] = probed_count
                if not source_name:
                    with self._lock:
                        self._last_active_ts = time.time()

            if mode in ("fingerprint", "full"):
                disc = discover_sources(include_disabled=bool(source_name))
                openai_targets = disc["openaiTargets"]
                if source_name:
                    openai_targets = [t for t in openai_targets if source_name in t["sources"]]
                self._set_stage(job_key, f"Running Deep Fingerprint Matrix (JSD + Reasoning + CRT + MaxTokens) on {len(openai_targets)} key(s)...")
                fp_res = run_deep_fingerprint_audit(openai_targets, samples_per_prompt=8)
                self.store.save_fingerprint_run(run_id, fp_res)
                fp_alerts = fp_res.get("alerts") or []
                for a in fp_alerts:
                    if a.get("severity") in ("CRITICAL", "WARN"):
                        ev_id = self.store.save_evidence(
                            run_id,
                            a["severity"],
                            f"fingerprint:{','.join(a.get('sources') or ['matrix'])}",
                            {"alert": a, "jsdMatrix": fp_res.get("jsdMatrix"), "details": fp_res.get("details")},
                        )
                        a["evidenceId"] = ev_id
                all_alerts.extend(fp_alerts)
                summary["fingerprintTargets"] = len(fp_res.get("labels") or [])
                if not source_name:
                    with self._lock:
                        self._last_fp_ts = time.time()

            self.store.save_alerts(run_id, all_alerts)
            self.store.finish_run(run_id, "done", all_alerts, summary)
        except Exception as ex:
            err_alert = {
                "severity": "WARN",
                "category": "system",
                "code": "RADAR_JOB_ERROR",
                "title": f"巡检任务异常 ({mode})",
                "detail": f"{type(ex).__name__}: {ex}",
                "sources": [source_name] if source_name else [],
                "baseUrl": "",
                "keyMask": "",
                "model": "",
                "metrics": {"traceback": traceback.format_exc()[-800:]},
            }
            all_alerts.append(err_alert)
            self.store.save_alerts(run_id, [err_alert])
            self.store.finish_run(run_id, "error", all_alerts, {"error": str(ex)})
        finally:
            with self._lock:
                self._active_jobs.pop(job_key, None)

    def scheduler_loop(self) -> None:
        time.sleep(2)
        self.trigger("passive", "startup")
        time.sleep(6)
        disc = discover_sources(include_disabled=False)
        has_targets = bool(disc["openaiTargets"] or disc["claudeTargets"])
        if has_targets and not self.store.get_latest_active_probes().get("run"):
            self.trigger("active", "startup")
        with self._lock:
            if self._last_fp_ts == 0.0:
                self._last_fp_ts = time.time() - FINGERPRINT_INTERVAL_SEC + 180

        while True:
            time.sleep(15)
            now = time.time()
            with self._lock:
                due_passive = (now - self._last_passive_ts) >= PASSIVE_INTERVAL_SEC
                due_active = (now - self._last_active_ts) >= ACTIVE_INTERVAL_SEC
                due_fp = (now - self._last_fp_ts) >= FINGERPRINT_INTERVAL_SEC
            if due_passive:
                self.trigger("passive", "schedule")
            if due_active:
                self.trigger("active", "schedule")
            if due_fp:
                self.trigger("fingerprint", "schedule")


def init_runtime() -> None:
    global STORE, COORDINATOR
    if STORE is None:
        STORE = RadarStore(DB_PATH)
    if COORDINATOR is None:
        COORDINATOR = JobCoordinator(STORE)


def _validate_public_https_url(raw_url: str) -> str:
    u = urllib.parse.urlparse(raw_url.strip())
    if u.scheme != "https" or not u.hostname:
        raise ValueError("Only https:// public upstream URLs are allowed")
    host = u.hostname.lower()
    if host in ("localhost", "127.0.0.1", "::1") or host.endswith(".local"):
        raise ValueError("Loopback / local hosts are not allowed")
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except Exception as ex:
        raise ValueError(f"DNS resolution failed: {ex}")
    for _, _, _, _, sockaddr in infos:
        ip = ipaddress.ip_address(sockaddr[0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
            raise ValueError(f"Private or reserved IP not allowed ({ip})")
    return raw_url.strip().rstrip("/")


class RadarHTTPHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        pass

    def _auth_enabled(self) -> bool:
        return bool(TRUST_PROXY_USER or (BASIC_USER and BASIC_PASS) or API_KEY)

    def _check_auth(self) -> tuple[bool, str]:
        if not self._auth_enabled():
            if BIND_HOST in ("127.0.0.1", "localhost", "::1"):
                return True, "local"
            return False, ""

        if TRUST_PROXY_USER and self.headers.get("X-Radar-Auth-User", "").strip():
            return True, self.headers.get("X-Radar-Auth-User", "").strip()

        if API_KEY:
            cand = self.headers.get("x-api-key", "").strip()
            if not cand:
                auth = self.headers.get("Authorization", "").strip()
                if auth.lower().startswith("bearer "):
                    cand = auth[7:].strip()
            if cand and hmac.compare_digest(cand.encode("utf-8"), API_KEY.encode("utf-8")):
                return True, "api-key"

        if BASIC_USER and BASIC_PASS:
            auth = self.headers.get("Authorization", "").strip()
            if auth.lower().startswith("basic "):
                try:
                    decoded = base64.b64decode(auth[6:].strip()).decode("utf-8")
                    u, p = decoded.split(":", 1)
                    if hmac.compare_digest(u.encode("utf-8"), BASIC_USER.encode("utf-8")) and hmac.compare_digest(
                        p.encode("utf-8"), BASIC_PASS.encode("utf-8")
                    ):
                        return True, u
                except Exception:
                    pass

        return False, ""

    def _send_unauthorized(self) -> None:
        extra = {}
        if BASIC_USER and BASIC_PASS:
            extra["WWW-Authenticate"] = 'Basic realm="LLM Upstream Radar"'
        self._send_bytes(HTTPStatus.UNAUTHORIZED, "application/json; charset=utf-8", b'{"error":"unauthorized"}', extra)

    def _send_bytes(self, status: int, content_type: str, body: bytes, extra_headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Robots-Tag", "noindex, nofollow")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, payload: Any, download_name: str | None = None) -> None:
        raw = json.dumps(scrub_obj(payload), ensure_ascii=False, indent=2).encode("utf-8")
        extra = {}
        if download_name:
            extra["Content-Disposition"] = f'attachment; filename="{download_name}"'
        self._send_bytes(status, "application/json; charset=utf-8", raw, extra)

    def _read_json_body(self, max_bytes: int = 32768) -> dict:
        cl = int(self.headers.get("Content-Length") or "0")
        if cl <= 0:
            return {}
        if cl > max_bytes:
            raise ValueError("request body too large")
        return json.loads(self.rfile.read(cl).decode("utf-8"))

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/health":
            self._send_json(HTTPStatus.OK, {"status": "ok", "service": "llm-upstream-radar", "time": fmt_time()})
            return

        ok, _ = self._check_auth()
        if not ok:
            self._send_unauthorized()
            return

        if path in ("/", "/index.html"):
            self._send_bytes(HTTPStatus.OK, "text/html; charset=utf-8", STATIC_INDEX.read_bytes())
            return

        if path == "/api/overview":
            disc = discover_sources(include_disabled=True)
            passive = STORE.get_latest_passive()
            active = STORE.get_latest_active_probes()
            fp = STORE.get_latest_fingerprint()
            recent_alerts = STORE.list_alerts(limit=80)
            recent_runs = STORE.list_runs(limit=25)
            jobs = COORDINATOR.get_jobs_snapshot()

            cutoff_6h = int(time.time()) - 6 * 3600
            active_alerts_6h = [a for a in recent_alerts if a["ts"] >= cutoff_6h]
            crit_6h = sum(1 for a in active_alerts_6h if a["severity"] == "CRITICAL")
            warn_6h = sum(1 for a in active_alerts_6h if a["severity"] == "WARN")
            overall = "CRITICAL" if crit_6h > 0 else ("WARN" if warn_6h > 0 else "OK")

            self._send_json(HTTPStatus.OK, {
                "serverTime": fmt_time(),
                "overallStatus": overall,
                "criticalCount6h": crit_6h,
                "warnCount6h": warn_6h,
                "enabledSourcesCount": len(disc["enabledNames"]),
                "totalSourcesCount": len(disc["catalog"]),
                "catalog": disc["catalog"],
                "jobs": jobs,
                "passive": passive,
                "active": active,
                "fingerprint": fp,
                "recentAlerts": recent_alerts,
                "recentRuns": recent_runs,
            })
            return

        if path == "/api/jobs":
            self._send_json(HTTPStatus.OK, COORDINATOR.get_jobs_snapshot())
            return

        if path == "/api/runs":
            lim = int((qs.get("limit") or ["40"])[0])
            self._send_json(HTTPStatus.OK, {"runs": STORE.list_runs(limit=lim)})
            return

        if path == "/api/alerts":
            lim = int((qs.get("limit") or ["120"])[0])
            sev = (qs.get("severity") or [None])[0]
            cat = (qs.get("category") or [None])[0]
            self._send_json(HTTPStatus.OK, {"alerts": STORE.list_alerts(limit=lim, severity=sev, category=cat)})
            return

        if path.startswith("/api/evidence/"):
            ev_id = path.split("/api/evidence/", 1)[1].strip("/")
            ev = STORE.get_evidence(ev_id)
            if not ev:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "evidence not found"})
                return
            download = (qs.get("download") or ["0"])[0] == "1"
            fname = f"upstream_radar_{ev_id}.json" if download else None
            self._send_json(HTTPStatus.OK, ev, download_name=fname)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        ok, who = self._check_auth()
        if not ok:
            self._send_unauthorized()
            return

        try:
            body = self._read_json_body()
        except Exception as ex:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"invalid JSON: {ex}"})
            return

        if path == "/api/trigger":
            mode = str(body.get("mode") or "active").strip().lower()
            if mode not in ("passive", "active", "fingerprint", "full", "single"):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "unsupported mode"})
                return
            source_name = body.get("sourceName")
            if source_name is not None:
                source_name = str(source_name).strip() or None
            include_cache = bool(body.get("includeCacheBurst", True))
            res = COORDINATOR.trigger(mode, f"manual:{who}", source_name=source_name, include_cache_burst=include_cache)
            self._send_json(HTTPStatus.OK, res)
            return

        if path == "/api/adhoc-test":
            try:
                base_url = _validate_public_https_url(str(body.get("baseUrl") or ""))
                api_key = str(body.get("apiKey") or "").strip()
                if len(api_key) < 8:
                    raise ValueError("Please enter a valid upstream API key")
                model = str(body.get("model") or "gpt-5.4").strip()
                include_cache = bool(body.get("includeCacheBurst", True))
                family = str(body.get("family") or "openai-responses").strip().lower()
            except Exception as ex:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(ex)})
                return

            target = {
                "fingerprint": hashlib.sha256((base_url + "|" + api_key).encode("utf-8")).hexdigest()[:12],
                "baseUrl": base_url,
                "key": api_key,
                "keyMask": mask_key(api_key),
                "candidateModels": [model],
                "model": model,
                "sources": ["adhoc-candidate"],
                "channelGroups": [family],
                "userAgent": "llm-upstream-radar/1.0",
            }
            if family in ("claude", "anthropic"):
                res = audit_claude_target_standard(target)
            else:
                res = audit_responses_target_standard(target, include_cache_burst=include_cache)
            self._send_json(HTTPStatus.OK, res)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})


def main() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    init_runtime()
    sched_thread = threading.Thread(target=COORDINATOR.scheduler_loop, daemon=True)
    sched_thread.start()
    httpd = ThreadingHTTPServer((BIND_HOST, BIND_PORT), RadarHTTPHandler)
    httpd.daemon_threads = True
    print(f"[llm-upstream-radar] listening on http://{BIND_HOST}:{BIND_PORT} (db={DB_PATH})", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
