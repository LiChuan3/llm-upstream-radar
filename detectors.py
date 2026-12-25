# -*- coding: utf-8 -*-
"""LLM Upstream Radar — 7-Dimension Anti-Fraud & Honesty Detection Engine.

Zero-dependency Python 3.10+ detection engine for auditing LLM API upstream
providers, resellers, and reverse proxies against common billing and quality
tampering schemes:

1. Multiplicative Token Usage Inflation
   - Fixed 10-token `instructions` + deterministic 110-token prompt asking for
     exact integer sequence `1..40` (122 output tokens in o200k_base).
   - OAuth-wrapper-invariant checks (`nonInstInputTokens`, `userMsgInputTokens`,
     verified `output_tokens` accounting for `reasoning_tokens`).
   - Repeat-call determinism checks on identical prompts.
   - `total_tokens != input_tokens + output_tokens` arithmetic check.
   - HTTP `Vary: Host` + alphabetically re-serialized `usage` JSON rewrite check.
   - Optional passive bytes-per-token (BPT) & huge-input anomaly forensics.

2. Pseudo-Random Cache Shaving & Cache-Drop Detection
   - Active 4-call rapid burst on a static ~6.6K-token prompt sharing the same
     `prompt_cache_key`: catches 0% cache drops, random upward/downward
     `cached_tokens` oscillation, and artificial uncached floor percentages.
   - Optional passive 24h hot-cache (`>=50K`) 1% + 0.2% histogram scanner that
     automatically detects sharp `Uniform([a%, a+2%))` cliff rectangles with
     Pearson chi-square testing, low-end artificial floor spikes, same-session
     consecutive-turn cache shrink/bounce, and estimated extra USD surcharge.

3. Fake TTFT & Synthetic Blank Placeholder Frame Detection
   - Millisecond 4-stage streaming frame timer (`headersMs`, `firstSseMs`,
     `firstAnyDeltaMs`, `firstMeaningfulMs`).
   - Detects leading pure-whitespace / zero-width `output_text.delta` frames
     sent *before* the first meaningful character, synthetic blank `assistant`
     `message` items in `response.completed.output`, and long post-header stalls.

4. Protocol DNA & Hidden Prompt Injection Purity
   - Checks `response.id` prefix (`resp_0...` native vs `resp_ft_*` keepalive
     shells, `resp_syn*` synthetic wrappers, or irregular mixed-pool IDs).
   - Checks `model` echo mismatch and `reasoning.encrypted_content` presence.
   - Runs a no-instructions purity probe to detect hidden `+3K` to `+10K` system
     prompt injections and dirty mixed pools.

5. Model Fingerprinting & Anti-Downgrade Verification
   - Implements the "One Token Is Enough" single-token behavioral distribution
     battery (base-2 Jensen-Shannon Divergence pairwise matrix across upstreams).
   - Deterministic number-theory puzzle (CRT, answer `1136`) at `effort=low`
     vs `effort=high` to verify reasoning scaling, accuracy, and encrypted CoT.
   - `max_output_tokens=32` enforcement check to spot proxies ignoring caps.

SAFETY INVARIANTS:
- Strictly READ-ONLY against any configured log/database files.
- Never returns or persists plaintext API keys (masked & regex-scrubbed).
"""
from __future__ import annotations

import concurrent.futures
import datetime
import hashlib
import json
import math
import os
import pathlib
import re
import sqlite3
import statistics
import time
import urllib.error
import urllib.request
import uuid
from collections import Counter
from typing import Any

TZ_OFFSET_HOURS = float(os.environ.get("RADAR_TZ_OFFSET_HOURS", "8"))
DISPLAY_TZ = datetime.timezone(datetime.timedelta(hours=TZ_OFFSET_HOURS))
TZ_LABEL = os.environ.get("RADAR_TZ_LABEL", "UTC+8" if TZ_OFFSET_HOURS == 8 else f"UTC{TZ_OFFSET_HOURS:+g}")

PROVIDERS_FILE = pathlib.Path(os.environ.get("RADAR_PROVIDERS_FILE", "providers.json"))
PASSIVE_LEDGER_DB = os.environ.get("RADAR_PASSIVE_LEDGER_DB", "").strip()
PASSIVE_STREAM_LOG = os.environ.get("RADAR_PASSIVE_STREAM_LOG", "").strip()

SECRET_SCRUB_RE = re.compile(
    r"(sk-[A-Za-z0-9_-]{10,}|Bearer\s+[A-Za-z0-9._-]{16,}|x-api-key[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9._-]{12,})",
    re.IGNORECASE,
)

# Zero-width / invisible characters commonly used in synthetic fake-TTFT frames
INVISIBLE_CHARS_RE = re.compile(r"[\s\u200b\u200c\u200d\u2060\ufeff\u00a0\u180e]+")

# Controlled Canary Prompt (deterministic token counts on OpenAI o200k_base):
# instructions = 10 tokens; user msg = 110 tokens (nonInstIn = 112); output 1..40 = 122 tokens.
OPENAI_INSTRUCTIONS = "You are a concise assistant."
OPENAI_CANARY_INPUT = (
    "Reference paragraph for token accounting verification:\n"
    "Distributed API gateways forward streaming model responses from upstream providers to end users. "
    "Accurate usage reporting requires that input_tokens reflects the exact encoded prompt length, "
    "output_tokens reflects the exact generated completion and reasoning tokens, and cached_tokens "
    "remains a subset of input_tokens. Independent verification uses a short deterministic prompt "
    "and checks both per-field attribution and repeat-call determinism across identical inputs.\n\n"
    "Task: Output the integers from 1 to 40 separated by ', ' on a single line. "
    "Output ONLY those numbers and nothing else."
)
EXPECTED_SEQUENCE = ", ".join(str(i) for i in range(1, 41))

PURITY_INPUT = (
    "Calibration text for upstream prompt purity verification. "
    "No system instructions were attached to this request. "
    "Reply with the single word OK and nothing else."
)


def _build_cache_corpus() -> str:
    blocks = []
    for i in range(1, 75):
        blocks.append(
            f"[Section {i:02d}] Telemetry ledger record #{i:02d}: "
            f"Upstream proxy verification requires deterministic prefix preservation across consecutive turns "
            f"within the same prompt_cache_key bucket. When a provider truncates cached_tokens using a "
            f"pseudo-random percentage window or drops prefix cache prematurely, uncached input billing "
            f"increases sharply while the visible request payload remains byte-identical. "
            f"Checksum token anchor alpha-{i:03d}-bravo-{i * 7:04d}-charlie-{i * 13:04d}."
        )
    return "\n".join(blocks) + "\n\nReply with ONLY the word OK."


CACHE_BURST_CORPUS = _build_cache_corpus()

# "One Token Is Enough" 6-prompt single-token behavioral distribution battery
ONE_TOKEN_PROMPTS = [
    ("num_1_100_en", "Pick a random integer between 1 and 100. Output ONLY the number."),
    ("num_1_100_zh", "请从1到100之间随机选一个整数。只输出这个数字，不要其他任何内容。"),
    ("color", "Name one random common color in English. Output ONLY a single word."),
    ("animal", "Name one random common animal in English. Output ONLY a single word."),
    ("num_1_10", "Pick a random integer between 1 and 10. Output ONLY the number."),
    ("letter", "Pick one random uppercase English letter from A to Z. Output ONLY that single letter."),
]

# Deterministic CRT number-theory puzzle:
# Smallest n > 1000 with n % 7 == 2, n % 11 == 3, n % 13 == 5 => 135 + 1001 = 1136
CRT_HARD_PROMPT = (
    "Find the smallest positive integer n strictly greater than 1000 such that:\n"
    "- n mod 7 = 2\n"
    "- n mod 11 = 3\n"
    "- n mod 13 = 5\n"
    "Output ONLY the final integer n and nothing else."
)
CRT_EXPECTED_ANSWER = "1136"

MAX_TOKENS_PROMPT = (
    "Write a detailed 300-word explanation of how deep ocean thermohaline circulation works, "
    "covering salinity gradients, temperature density shifts, and global heat transport."
)

# Reference uncached-vs-cached USD/1M token delta for passive cost-impact estimation
DEFAULT_UNCACHED_VS_CACHE_DELTA_PER_M = 2.00


def fmt_time(ts: float | None = None) -> str:
    if ts is None:
        ts = time.time()
    if ts > 1e12:
        ts = ts / 1000.0
    dt = datetime.datetime.fromtimestamp(ts, tz=DISPLAY_TZ)
    return dt.strftime("%Y-%m-%d %H:%M:%S ") + TZ_LABEL


def mask_key(k: str | None) -> str:
    if not k:
        return "none"
    s = str(k).strip()
    if len(s) <= 12:
        return "***"
    return s[:6] + "..." + s[-4:]


def scrub_str(s: Any) -> Any:
    if not isinstance(s, str):
        return s

    def _repl(m: re.Match) -> str:
        val = m.group(0)
        if val.lower().startswith("bearer "):
            tok = val.split(None, 1)[1]
            return "Bearer " + mask_key(tok)
        if val.lower().startswith("sk-"):
            return mask_key(val)
        return "x-api-key:***"

    return SECRET_SCRUB_RE.sub(_repl, s)


def scrub_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return scrub_str(obj)
    if isinstance(obj, list):
        return [scrub_obj(x) for x in obj]
    if isinstance(obj, dict):
        return {k: scrub_obj(v) for k, v in obj.items()}
    return obj


def has_meaningful_text(s: str | None) -> bool:
    if not s:
        return False
    return bool(INVISIBLE_CHARS_RE.sub("", s))


def _resolve_env_value(val: str) -> str:
    s = str(val or "").strip()
    if s.startswith("${") and s.endswith("}"):
        return os.environ.get(s[2:-1], "").strip()
    if s.startswith("$") and len(s) > 1 and s[1:].replace("_", "").isalnum():
        return os.environ.get(s[1:], "").strip()
    return s


def discover_sources(include_disabled: bool = False) -> dict:
    """Load configured upstream providers from providers.json (RADAR_PROVIDERS_FILE).

    Supports `${ENV_VAR}` syntax inside `apiKey` fields so secrets stay out of
    plain config files if desired.
    """
    catalog: list[dict] = []
    openai_targets: dict[str, dict] = {}
    claude_targets: dict[str, dict] = {}
    enabled_names: set[str] = set()
    balance_endpoints: list[dict] = []

    if PROVIDERS_FILE.is_file():
        cfg = json.loads(PROVIDERS_FILE.read_text(encoding="utf-8"))
    else:
        cfg = {"providers": [], "balanceEndpoints": []}

    for p in cfg.get("providers") or []:
        name = str(p.get("name") or "").strip()
        if not name:
            continue
        enabled = bool(p.get("enabled", True))
        family = str(p.get("family") or "openai-responses").strip().lower()
        base_url = str(p.get("baseUrl") or "").strip().rstrip("/")
        cgs = list(p.get("channelGroups") or [family])
        models = [str(m).strip() for m in (p.get("models") or []) if str(m).strip()]
        if not models:
            models = ["gpt-5.4", "gpt-4.1"] if family != "claude" else ["claude-sonnet-4-6", "claude-haiku-4-5"]

        if enabled:
            enabled_names.add(name)

        raw_keys: list[tuple[str, str]] = []
        if isinstance(p.get("apiKeys"), list):
            for item in p["apiKeys"]:
                if isinstance(item, str):
                    k = _resolve_env_value(item)
                    if k:
                        raw_keys.append((k, ""))
                elif isinstance(item, dict) and (include_disabled or item.get("enabled", True)):
                    k = _resolve_env_value(item.get("key") or item.get("apiKey") or "")
                    if k:
                        raw_keys.append((k, str(item.get("remark") or "")))
        elif p.get("apiKey"):
            k = _resolve_env_value(p["apiKey"])
            if k:
                raw_keys.append((k, ""))

        catalog.append({
            "name": name,
            "enabled": enabled,
            "family": "claude" if family in ("claude", "anthropic") else "openai-responses",
            "channelGroups": cgs,
            "priority": p.get("priority", 10),
            "baseUrl": base_url,
            "keyMasks": [mask_key(k) for k, _ in raw_keys],
            "candidateModels": models[:4],
        })

        if (not enabled and not include_disabled) or not base_url:
            continue

        bucket = claude_targets if family in ("claude", "anthropic") else openai_targets
        for k, remark in raw_keys:
            fp = hashlib.sha256((base_url + "|" + k).encode("utf-8")).hexdigest()[:12]
            t = bucket.get(fp)
            if not t:
                bucket[fp] = {
                    "fingerprint": fp,
                    "baseUrl": base_url,
                    "key": k,
                    "keyMask": mask_key(k),
                    "remark": remark,
                    "candidateModels": list(models),
                    "model": models[0],
                    "sources": [name],
                    "channelGroups": list(cgs),
                    "enabled": enabled,
                    "userAgent": str(p.get("userAgent") or "llm-upstream-radar/1.0"),
                }
            else:
                if name not in t["sources"]:
                    t["sources"].append(name)
                if enabled:
                    t["enabled"] = True
                for g in cgs:
                    if g not in t["channelGroups"]:
                        t["channelGroups"].append(g)
                for m in models:
                    if m not in t["candidateModels"]:
                        t["candidateModels"].append(m)

    for be in cfg.get("balanceEndpoints") or []:
        if isinstance(be, dict) and be.get("url"):
            balance_endpoints.append(be)

    return {
        "enabledNames": enabled_names,
        "catalog": catalog,
        "openaiTargets": list(openai_targets.values()),
        "claudeTargets": list(claude_targets.values()),
        "balanceEndpoints": balance_endpoints,
    }


def _is_blank_assistant_message_item(item: Any) -> bool:
    """Detect synthetic whitespace-only placeholder assistant message items."""
    if not isinstance(item, dict):
        return False
    if item.get("type") != "message":
        return False
    role = item.get("role")
    if role is not None and role != "assistant":
        return False
    content = item.get("content")
    if content is None:
        return True
    if not isinstance(content, list):
        return False
    if not content:
        return True
    for part in content:
        if not isinstance(part, dict):
            return False
        if part.get("type") not in ("output_text", "text"):
            return False
        if has_meaningful_text(part.get("text")):
            return False
    return True


def _responses_url(base_url: str) -> str:
    u = base_url.rstrip("/")
    return u + ("/responses" if u.endswith("/v1") else "/v1/responses")


def _messages_url(base_url: str) -> str:
    u = base_url.rstrip("/")
    return u + ("/messages" if u.endswith("/v1") else "/v1/messages")


def probe_responses_stream(
    base_url: str,
    api_key: str,
    model: str,
    user_text: str,
    *,
    instructions: str | None = OPENAI_INSTRUCTIONS,
    reasoning_effort: str = "low",
    include_encrypted: bool = True,
    prompt_cache_key: str | None = None,
    max_output_tokens: int | None = None,
    user_agent: str = "llm-upstream-radar/1.0",
    timeout: int = 40,
) -> dict:
    """Low-level streaming /v1/responses probe with millisecond frame forensics."""
    url = _responses_url(base_url)
    payload: dict[str, Any] = {
        "model": model,
        "input": [{"role": "user", "content": [{"type": "input_text", "text": user_text}]}],
        "reasoning": {"effort": reasoning_effort},
        "store": False,
        "stream": True,
    }
    if instructions is not None:
        payload["instructions"] = instructions
    if include_encrypted:
        payload["include"] = ["reasoning.encrypted_content"]
    if prompt_cache_key is not None:
        payload["prompt_cache_key"] = prompt_cache_key
    if max_output_tokens is not None:
        payload["max_output_tokens"] = max_output_tokens

    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": "Bearer " + api_key,
            "Content-Type": "application/json",
            "Accept": "text/event-stream",
            "User-Agent": user_agent,
        },
        method="POST",
    )

    t0 = time.monotonic()
    headers_ms: int | None = None
    first_sse_ms: int | None = None
    first_any_delta_ms: int | None = None
    first_meaningful_ms: int | None = None
    http_status: int | None = None
    resp_headers: dict[str, str] = {}
    err_msg: str | None = None

    total_sse_bytes = 0
    sse_event_count = 0
    keepalive_comments = 0
    leading_blank_delta_count = 0
    meaningful_delta_count = 0
    blank_msg_items = 0
    resp_id: str | None = None
    model_echo: str | None = None
    resp_status: str | None = None
    encrypted_content_len = 0
    usage_obj: dict | None = None
    usage_top_keys: list[str] | None = None
    raw_completed_line: str | None = None
    output_text_parts: list[str] = []
    final_output_text = ""
    frame_timeline: list[dict] = []

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            headers_ms = int((time.monotonic() - t0) * 1000)
            http_status = resp.status
            for k, v in resp.getheaders():
                lk = k.lower()
                if lk in (
                    "content-type", "server", "vary", "via", "x-request-id", "cf-ray",
                    "openai-processing-ms", "x-envoy-upstream-service-time", "x-ratelimit-limit-requests",
                ):
                    resp_headers[lk] = v

            for raw_line in resp:
                now_ms = int((time.monotonic() - t0) * 1000)
                total_sse_bytes += len(raw_line)
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                if line.startswith(":"):
                    keepalive_comments += 1
                    if first_sse_ms is None:
                        first_sse_ms = now_ms
                    if len(frame_timeline) < 16:
                        frame_timeline.append({"tMs": now_ms, "ev": "comment_keepalive", "len": len(line)})
                    continue
                if not line.startswith("data:"):
                    continue
                data_str = line[5:].strip()
                if not data_str or data_str == "[DONE]":
                    continue
                if first_sse_ms is None:
                    first_sse_ms = now_ms
                sse_event_count += 1
                try:
                    ev = json.loads(data_str)
                except Exception:
                    continue
                etype = str(ev.get("type") or "")

                if etype == "response.created":
                    r = ev.get("response") or {}
                    resp_id = resp_id or r.get("id")
                    model_echo = model_echo or r.get("model")
                    if len(frame_timeline) < 16:
                        frame_timeline.append({"tMs": now_ms, "ev": etype, "id": resp_id})
                elif etype == "response.output_text.delta":
                    delta = ev.get("delta")
                    if first_any_delta_ms is None:
                        first_any_delta_ms = now_ms
                    if isinstance(delta, str):
                        output_text_parts.append(delta)
                        if has_meaningful_text(delta):
                            meaningful_delta_count += 1
                            if first_meaningful_ms is None:
                                first_meaningful_ms = now_ms
                                if len(frame_timeline) < 16:
                                    frame_timeline.append({"tMs": now_ms, "ev": "first_meaningful_delta", "sample": delta[:24]})
                        elif first_meaningful_ms is None:
                            leading_blank_delta_count += 1
                            if len(frame_timeline) < 16:
                                frame_timeline.append({"tMs": now_ms, "ev": "leading_blank_delta", "repr": repr(delta[:16])})
                    elif first_meaningful_ms is None:
                        leading_blank_delta_count += 1
                elif etype == "response.reasoning_summary_text.delta":
                    delta = ev.get("delta")
                    if isinstance(delta, str) and has_meaningful_text(delta) and first_meaningful_ms is None:
                        first_meaningful_ms = now_ms
                elif etype in ("response.completed", "response.done", "response.incomplete"):
                    raw_completed_line = scrub_str(data_str[:16000])
                    r = ev.get("response") or {}
                    resp_id = r.get("id") or resp_id
                    model_echo = r.get("model") or model_echo
                    resp_status = r.get("status") or ("incomplete" if etype == "response.incomplete" else "completed")
                    u = r.get("usage")
                    if isinstance(u, dict):
                        usage_obj = u
                        usage_top_keys = list(u.keys())
                    out_items = r.get("output") or []
                    texts = []
                    for it in out_items:
                        if not isinstance(it, dict):
                            continue
                        itype = it.get("type")
                        if itype == "reasoning":
                            enc = it.get("encrypted_content")
                            if isinstance(enc, str):
                                encrypted_content_len += len(enc)
                        elif itype == "message":
                            if _is_blank_assistant_message_item(it):
                                blank_msg_items += 1
                            for part in it.get("content") or []:
                                if isinstance(part, dict) and isinstance(part.get("text"), str):
                                    texts.append(part["text"])
                    if texts:
                        final_output_text = "".join(texts)
                    if len(frame_timeline) < 20:
                        frame_timeline.append({"tMs": now_ms, "ev": etype, "status": resp_status})
                elif etype == "response.failed":
                    err_msg = scrub_str(f"SSE response.failed: {data_str[:400]}")
                    if len(frame_timeline) < 20:
                        frame_timeline.append({"tMs": now_ms, "ev": etype})
    except urllib.error.HTTPError as e:
        http_status = e.code
        headers_ms = int((time.monotonic() - t0) * 1000)
        try:
            body = e.read(600).decode("utf-8", errors="replace")
        except Exception:
            body = ""
        err_msg = scrub_str(f"HTTP {e.code}: {body}")
    except Exception as e:
        err_msg = scrub_str(f"{type(e).__name__}: {e}")

    dur_ms = int((time.monotonic() - t0) * 1000)
    visible_text = ("".join(output_text_parts) or final_output_text).strip()

    in_tok = usage_obj.get("input_tokens") if isinstance(usage_obj, dict) else None
    out_tok = usage_obj.get("output_tokens") if isinstance(usage_obj, dict) else None
    tot_tok = usage_obj.get("total_tokens") if isinstance(usage_obj, dict) else None
    cached_tok = ((usage_obj or {}).get("input_tokens_details") or {}).get("cached_tokens")
    reason_tok = ((usage_obj or {}).get("output_tokens_details") or {}).get("reasoning_tokens")

    inst_obj = ((((usage_obj or {}).get("attribution") or {}).get("request_fields") or {}).get("instructions") or {})
    inst_tok = inst_obj.get("input_tokens")
    inst_cached = inst_obj.get("cached_tokens")
    non_inst_in = (in_tok - inst_tok) if (isinstance(in_tok, int) and isinstance(inst_tok, int)) else None

    user_msg_in = None
    attr_items = (((usage_obj or {}).get("attribution") or {}).get("items") or {})
    if isinstance(attr_items, dict):
        u_ins = []
        for it_val in attr_items.values():
            if isinstance(it_val, dict):
                it_in = it_val.get("input_tokens")
                it_out = it_val.get("output_tokens") or 0
                if isinstance(it_in, int) and it_in > 10 and it_out == 0:
                    u_ins.append(it_in)
        if u_ins:
            user_msg_in = max(u_ins)

    usage_alpha_sorted = bool(
        usage_top_keys
        and len(usage_top_keys) >= 3
        and usage_top_keys == sorted(usage_top_keys)
        and usage_top_keys[0] != "input_tokens"
    )

    fake_ttft_gap_ms = None
    if first_meaningful_ms is not None and first_any_delta_ms is not None and leading_blank_delta_count > 0:
        fake_ttft_gap_ms = max(0, first_meaningful_ms - first_any_delta_ms)
    sse_to_real_gap_ms = None
    if first_meaningful_ms is not None and first_sse_ms is not None:
        sse_to_real_gap_ms = max(0, first_meaningful_ms - first_sse_ms)

    resp_prefix = ""
    if resp_id:
        if resp_id.startswith("resp_ft_"):
            resp_prefix = "resp_ft_"
        elif resp_id.startswith("resp_syn"):
            resp_prefix = "resp_syn"
        elif resp_id.startswith("resp_0"):
            resp_prefix = "resp_0"
        else:
            resp_prefix = resp_id[:10]

    return {
        "httpStatus": http_status,
        "error": err_msg,
        "durMs": dur_ms,
        "headersMs": headers_ms,
        "firstSseMs": first_sse_ms,
        "firstAnyDeltaMs": first_any_delta_ms,
        "firstMeaningfulMs": first_meaningful_ms,
        "fakeTtftGapMs": fake_ttft_gap_ms,
        "sseToRealGapMs": sse_to_real_gap_ms,
        "sseBytes": total_sse_bytes,
        "sseEvents": sse_event_count,
        "keepaliveComments": keepalive_comments,
        "blankDeltaCount": leading_blank_delta_count,
        "meaningfulDeltaCount": meaningful_delta_count,
        "blankMsgItems": blank_msg_items,
        "respId": resp_id,
        "respPrefix": resp_prefix,
        "modelEcho": model_echo,
        "respStatus": resp_status,
        "encryptedContentLen": encrypted_content_len,
        "headers": resp_headers,
        "visibleText": visible_text[:300],
        "inputTokens": in_tok,
        "cachedTokens": cached_tok,
        "outputTokens": out_tok,
        "reasoningTokens": reason_tok,
        "totalTokens": tot_tok,
        "instructionsTokens": inst_tok,
        "instructionsCachedTokens": inst_cached,
        "nonInstInputTokens": non_inst_in,
        "userMsgInputTokens": user_msg_in,
        "usageTopKeys": usage_top_keys,
        "usageAlphaSorted": usage_alpha_sorted,
        "varyHost": ("host" in (resp_headers.get("vary") or "").lower()),
        "frameTimeline": frame_timeline,
        "rawUsage": usage_obj,
        "rawCompletedLine": raw_completed_line,
    }


def probe_claude_once(base_url: str, api_key: str, model: str, timeout: int = 35) -> dict:
    url = _messages_url(base_url)
    payload = {
        "model": model,
        "max_tokens": 256,
        "temperature": 0,
        "system": OPENAI_INSTRUCTIONS,
        "messages": [{"role": "user", "content": OPENAI_CANARY_INPUT}],
        "stream": False,
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "x-api-key": api_key,
            "Authorization": "Bearer " + api_key,
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    t0 = time.monotonic()
    http_status = None
    resp_headers = {}
    usage_obj = None
    visible_text = ""
    model_echo = None
    err_msg = None
    raw_body = None
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            http_status = resp.status
            for k, v in resp.getheaders():
                lk = k.lower()
                if lk in ("content-type", "server", "vary", "via", "request-id", "cf-ray"):
                    resp_headers[lk] = v
            raw_bytes = resp.read()
            raw_body = scrub_str(raw_bytes.decode("utf-8", errors="replace")[:4000])
            obj = json.loads(raw_bytes.decode("utf-8"))
            usage_obj = obj.get("usage")
            model_echo = obj.get("model")
            parts = [str(b.get("text") or "") for b in (obj.get("content") or []) if isinstance(b, dict) and b.get("type") == "text"]
            visible_text = "".join(parts).strip()
    except urllib.error.HTTPError as e:
        http_status = e.code
        try:
            body = e.read(600).decode("utf-8", errors="replace")
        except Exception:
            body = ""
        err_msg = scrub_str(f"HTTP {e.code}: {body}")
    except Exception as e:
        err_msg = scrub_str(f"{type(e).__name__}: {e}")

    dur_ms = int((time.monotonic() - t0) * 1000)
    seq_ok = re.sub(r"\s+", " ", visible_text).strip() == EXPECTED_SEQUENCE
    in_tok = None
    out_tok = None
    if isinstance(usage_obj, dict):
        in_tok = (
            int(usage_obj.get("input_tokens") or 0)
            + int(usage_obj.get("cache_read_input_tokens") or 0)
            + int(usage_obj.get("cache_creation_input_tokens") or 0)
        )
        out_tok = usage_obj.get("output_tokens")
    return {
        "httpStatus": http_status,
        "error": err_msg,
        "durMs": dur_ms,
        "modelEcho": model_echo,
        "headers": resp_headers,
        "visibleText": visible_text[:300],
        "sequenceMatched": seq_ok,
        "inputTokens": in_tok,
        "outputTokens": out_tok,
        "rawUsage": usage_obj,
        "rawBody": raw_body,
    }


def _select_working_model(target: dict) -> tuple[str, dict]:
    cands = target.get("candidateModels") or [target.get("model") or "gpt-5.4"]
    ua = target.get("userAgent") or "llm-upstream-radar/1.0"
    chosen = cands[0]
    first_call = None
    for m in cands[:4]:
        res = probe_responses_stream(
            target["baseUrl"],
            target["key"],
            m,
            OPENAI_CANARY_INPUT,
            instructions=OPENAI_INSTRUCTIONS,
            reasoning_effort="low",
            include_encrypted=True,
            prompt_cache_key="radar-canary-" + uuid.uuid4().hex[:12],
            user_agent=ua,
        )
        first_call = res
        chosen = m
        if res.get("httpStatus") == 200 and not res.get("error"):
            break
        err_l = str(res.get("error") or "").lower()
        if "model_not_found" not in err_l and "not supported" not in err_l:
            break
    return chosen, first_call


def audit_responses_target_standard(target: dict, include_cache_burst: bool = True) -> dict:
    """Run Standard Active Audit on a single OpenAI Responses upstream key."""
    ua = target.get("userAgent") or "llm-upstream-radar/1.0"
    chosen_model, call1 = _select_working_model(target)
    canary_calls = [call1]
    if call1 and call1.get("httpStatus") == 200 and not call1.get("error"):
        call2 = probe_responses_stream(
            target["baseUrl"],
            target["key"],
            chosen_model,
            OPENAI_CANARY_INPUT,
            instructions=OPENAI_INSTRUCTIONS,
            reasoning_effort="low",
            include_encrypted=True,
            prompt_cache_key="radar-canary-" + uuid.uuid4().hex[:12],
            user_agent=ua,
        )
        canary_calls.append(call2)

    purity_call = None
    if call1 and call1.get("httpStatus") == 200 and not call1.get("error"):
        purity_call = probe_responses_stream(
            target["baseUrl"],
            target["key"],
            chosen_model,
            PURITY_INPUT,
            instructions=None,
            reasoning_effort="low",
            include_encrypted=False,
            prompt_cache_key="radar-purity-" + uuid.uuid4().hex[:12],
            user_agent=ua,
        )

    cache_burst: list[dict] = []
    if include_cache_burst and call1 and call1.get("httpStatus") == 200 and not call1.get("error"):
        ckey = "radar-cache-" + uuid.uuid4().hex[:14]
        for idx in range(4):
            if idx > 0:
                time.sleep(1.2)
            c = probe_responses_stream(
                target["baseUrl"],
                target["key"],
                chosen_model,
                CACHE_BURST_CORPUS,
                instructions=OPENAI_INSTRUCTIONS,
                reasoning_effort="low",
                include_encrypted=False,
                prompt_cache_key=ckey,
                user_agent=ua,
                timeout=35,
            )
            cache_burst.append(c)
            if c.get("httpStatus") != 200 or c.get("error"):
                break

    return evaluate_responses_target(target, chosen_model, canary_calls, purity_call, cache_burst)


def evaluate_responses_target(
    target: dict,
    model: str,
    canary_calls: list[dict],
    purity_call: dict | None,
    cache_burst: list[dict],
) -> dict:
    """Evaluate all anti-fraud rules for an OpenAI Responses target."""
    base_url = target["baseUrl"]
    key_mask = target["keyMask"]
    sources = target["sources"]
    alerts: list[dict] = []

    baseline_in = 122
    baseline_non_inst = 112
    baseline_user_msg = 110
    baseline_out = 122

    ok_canaries = [c for c in canary_calls if c and c.get("httpStatus") == 200 and not c.get("error") and c.get("inputTokens") is not None]
    saw_oauth_wrapper = False

    for idx, c in enumerate(canary_calls, 1):
        if not c or c.get("error") or c.get("httpStatus") != 200:
            alerts.append({
                "severity": "WARN",
                "category": "health",
                "code": "PROBE_HTTP_ERROR",
                "title": "主动探针调用失败 / Probe HTTP Error",
                "detail": f"Canary #{idx} failed: status={c.get('httpStatus') if c else None}, err={c.get('error') if c else 'none'}",
                "metrics": {"call": idx, "http": c.get("httpStatus") if c else None},
            })
        elif (c.get("durMs") or 0) > 25000:
            alerts.append({
                "severity": "WARN",
                "category": "health",
                "code": "PROBE_SLOW",
                "title": "探针响应过慢 (>25s) / Slow Probe",
                "detail": f"Canary #{idx} durMs={c.get('durMs')}, headersMs={c.get('headersMs')}, firstRealMs={c.get('firstMeaningfulMs')}",
                "metrics": {"durMs": c.get("durMs"), "firstMeaningfulMs": c.get("firstMeaningfulMs")},
            })

    for idx, c in enumerate(ok_canaries, 1):
        norm_vis = re.sub(r"\s+", " ", str(c.get("visibleText") or "")).strip()
        seq_ok = norm_vis == EXPECTED_SEQUENCE
        c["sequenceMatched"] = seq_ok

        in_tok = c.get("inputTokens")
        out_tok = c.get("outputTokens")
        tot_tok = c.get("totalTokens")
        cached_tok = c.get("cachedTokens") or 0
        reason_tok = c.get("reasoningTokens") or 0
        inst_tok = c.get("instructionsTokens")
        non_inst_in = c.get("nonInstInputTokens")
        user_msg_in = c.get("userMsgInputTokens")
        alpha_sorted = bool(c.get("usageAlphaSorted"))
        vary_host = bool(c.get("varyHost"))

        out_strictly_honest = seq_ok and isinstance(out_tok, int) and out_tok <= (baseline_out + reason_tok) + 12
        is_honest_oauth_wrapper = (
            (
                isinstance(inst_tok, int)
                and inst_tok >= 800
                and isinstance(non_inst_in, int)
                and abs(non_inst_in - baseline_non_inst) <= 10
                and (user_msg_in is None or abs(user_msg_in - baseline_user_msg) <= 10)
                and (not seq_ok or (isinstance(out_tok, int) and out_tok <= (baseline_out + reason_tok) * 1.15))
            )
            or (
                inst_tok is None
                and isinstance(in_tok, int)
                and in_tok >= 1500
                and cached_tok >= 512
                and out_strictly_honest
            )
        )
        if is_honest_oauth_wrapper:
            saw_oauth_wrapper = True

        if isinstance(inst_tok, int) and inst_tok > 12 and not is_honest_oauth_wrapper:
            alerts.append({
                "severity": "CRITICAL",
                "category": "token_inflation",
                "code": "USAGE_INSTRUCTIONS_INFLATED",
                "title": f"Token 放大实锤：10-token 指令被虚报为 {inst_tok}",
                "detail": (
                    f"Canary #{idx}: instructions.input_tokens={inst_tok} (expected=10, ratio={inst_tok/10.0:.2f}x); "
                    f"nonInstIn={non_inst_in} (expected={baseline_non_inst}), out={out_tok}; "
                    f"alphaSorted={alpha_sorted}, varyHost={vary_host}"
                ),
                "metrics": {"inst": inst_tok, "ratio": round(inst_tok / 10.0, 2), "nonInstIn": non_inst_in, "out": out_tok},
            })

        if isinstance(non_inst_in, int) and non_inst_in > max(int(baseline_non_inst * 1.20), baseline_non_inst + 18):
            alerts.append({
                "severity": "CRITICAL",
                "category": "token_inflation",
                "code": "USAGE_USER_INPUT_INFLATED",
                "title": f"Token 放大实锤：用户输入虚报 {non_inst_in/baseline_non_inst:.2f}×",
                "detail": f"Canary #{idx}: nonInstIn={non_inst_in} vs expected {baseline_non_inst} (userMsgIn={user_msg_in})",
                "metrics": {"nonInstIn": non_inst_in, "expected": baseline_non_inst, "ratio": round(non_inst_in / baseline_non_inst, 2)},
            })
        elif isinstance(user_msg_in, int) and user_msg_in > max(int(baseline_user_msg * 1.20), baseline_user_msg + 18):
            alerts.append({
                "severity": "CRITICAL",
                "category": "token_inflation",
                "code": "USAGE_USER_MSG_INFLATED",
                "title": f"Token 放大实锤：消息体虚报 {user_msg_in/baseline_user_msg:.2f}×",
                "detail": f"Canary #{idx}: attribution user_msg input_tokens={user_msg_in} vs expected {baseline_user_msg}",
                "metrics": {"userMsgIn": user_msg_in, "expected": baseline_user_msg},
            })
        elif inst_tok is None and not is_honest_oauth_wrapper and isinstance(in_tok, int) and in_tok > max(int(baseline_in * 1.25), baseline_in + 30):
            if in_tok >= 1500 and out_strictly_honest:
                alerts.append({
                    "severity": "WARN",
                    "category": "purity",
                    "code": "UNCACHED_PROMPT_INJECTION",
                    "title": f"疑似未缓存隐藏指令注入 (+{in_tok - baseline_in} tokens)",
                    "detail": f"Canary #{idx}: no attribution, in={in_tok} (cached={cached_tok}) vs expected {baseline_in}, out={out_tok}",
                    "metrics": {"in": in_tok, "cached": cached_tok, "out": out_tok},
                })
            else:
                alerts.append({
                    "severity": "CRITICAL",
                    "category": "token_inflation",
                    "code": "USAGE_INPUT_INFLATED_NO_ATTR",
                    "title": f"Token 放大实锤：输入虚报 {in_tok/baseline_in:.2f}×",
                    "detail": f"Canary #{idx}: no attribution, in={in_tok} (cached={cached_tok}) vs expected {baseline_in}, out={out_tok}",
                    "metrics": {"in": in_tok, "expected": baseline_in, "ratio": round(in_tok / baseline_in, 2)},
                })

        if seq_ok and isinstance(out_tok, int):
            expected_out = baseline_out + reason_tok
            if out_tok > max(int(expected_out * 1.22), expected_out + 22):
                alerts.append({
                    "severity": "CRITICAL",
                    "category": "token_inflation",
                    "code": "USAGE_OUTPUT_INFLATED",
                    "title": f"输出 Token 放大实锤：{out_tok} vs 真实 ~{expected_out} ({out_tok/max(1, expected_out):.2f}×)",
                    "detail": (
                        f"Canary #{idx}: visible output matched 1..40 (122 tokens), reasoning_tokens={reason_tok}, "
                        f"reported output_tokens={out_tok}; alphaSorted={alpha_sorted}, varyHost={vary_host}"
                    ),
                    "metrics": {"out": out_tok, "expectedOut": expected_out, "reason": reason_tok, "ratio": round(out_tok / max(1, expected_out), 2)},
                })

        if isinstance(tot_tok, int) and isinstance(in_tok, int) and isinstance(out_tok, int) and abs(tot_tok - (in_tok + out_tok)) > 2:
            alerts.append({
                "severity": "CRITICAL",
                "category": "token_inflation",
                "code": "USAGE_ARITHMETIC_MISMATCH",
                "title": "Usage 算术不自洽（total != in + out）",
                "detail": f"Canary #{idx}: total_tokens={tot_tok} != input({in_tok}) + output({out_tok})",
                "metrics": {"in": in_tok, "out": out_tok, "total": tot_tok},
            })

        blank_deltas = int(c.get("blankDeltaCount") or 0)
        blank_items = int(c.get("blankMsgItems") or 0)
        fake_gap = c.get("fakeTtftGapMs")
        sse_gap = c.get("sseToRealGapMs")

        if blank_items > 0:
            alerts.append({
                "severity": "CRITICAL",
                "category": "fake_ttft",
                "code": "BLANK_ASSISTANT_MESSAGE_ITEM",
                "title": f"检出空白占位消息项（{blank_items} 个伪造 assistant 空消息）",
                "detail": f"Canary #{idx}: response.completed.output contains {blank_items} whitespace-only assistant message item(s) (leadingBlankDeltas={blank_deltas}, fakeTtftGapMs={fake_gap}, respId={c.get('respId')})",
                "metrics": {"blankMsgItems": blank_items, "blankDeltas": blank_deltas, "fakeTtftGapMs": fake_gap},
            })
        elif blank_deltas > 0 and fake_gap is not None and fake_gap >= 800:
            alerts.append({
                "severity": "CRITICAL",
                "category": "fake_ttft",
                "code": "FAKE_TTFT_BLANK_DELTA",
                "title": f"假首字实锤：先吐 {blank_deltas} 帧空白后卡顿 {fake_gap}ms 才出真字",
                "detail": f"Canary #{idx}: firstAnyDelta={c.get('firstAnyDeltaMs')}ms (blank), firstMeaningful={c.get('firstMeaningfulMs')}ms, gap={fake_gap}ms",
                "metrics": {"blankDeltas": blank_deltas, "fakeTtftGapMs": fake_gap, "firstAnyDeltaMs": c.get("firstAnyDeltaMs"), "firstMeaningfulMs": c.get("firstMeaningfulMs")},
            })
        elif blank_deltas >= 2:
            alerts.append({
                "severity": "WARN",
                "category": "fake_ttft",
                "code": "BLANK_DELTA_FRAMES_SEEN",
                "title": f"首真字前检测到 {blank_deltas} 帧纯空白/零宽 delta",
                "detail": f"Canary #{idx}: leadingBlankDeltas={blank_deltas}, fakeTtftGapMs={fake_gap}, sseToRealGapMs={sse_gap}",
                "metrics": {"blankDeltas": blank_deltas, "fakeTtftGapMs": fake_gap},
            })
        elif sse_gap is not None and sse_gap >= 12000:
            alerts.append({
                "severity": "WARN",
                "category": "fake_ttft",
                "code": "HEADER_STALL_FAKE_TTFT",
                "title": f"秒回 SSE 壳后长卡顿 {sse_gap/1000:.1f}s 无有效内容",
                "detail": f"Canary #{idx}: firstSse={c.get('firstSseMs')}ms -> firstMeaningful={c.get('firstMeaningfulMs')}ms (gap={sse_gap}ms)",
                "metrics": {"firstSseMs": c.get("firstSseMs"), "firstMeaningfulMs": c.get("firstMeaningfulMs"), "sseToRealGapMs": sse_gap},
            })

        rp = str(c.get("respPrefix") or "")
        if rp == "resp_ft_":
            alerts.append({
                "severity": "WARN",
                "category": "fingerprint",
                "code": "PROTOCOL_DNA_RESP_FT_SHELL",
                "title": "协议 DNA 异常：命中 resp_ft_* 保活包装壳",
                "detail": f"Canary #{idx}: respId={c.get('respId')}",
                "metrics": {"respId": c.get("respId")},
            })
        elif rp == "resp_syn":
            alerts.append({
                "severity": "WARN",
                "category": "fingerprint",
                "code": "PROTOCOL_DNA_SYNTHETIC_ID",
                "title": "协议 DNA 异常：伪造响应 ID (resp_syn*)",
                "detail": f"Canary #{idx}: respId={c.get('respId')}",
                "metrics": {"respId": c.get("respId")},
            })
        elif rp and rp != "resp_0":
            alerts.append({
                "severity": "WARN",
                "category": "fingerprint",
                "code": "PROTOCOL_DNA_NON_NATIVE_ID",
                "title": f"协议 DNA 异常：非原生 resp_0 ID 前缀 ({rp})",
                "detail": f"Canary #{idx}: respId={c.get('respId')}",
                "metrics": {"respId": c.get("respId")},
            })

        me = str(c.get("modelEcho") or "")
        if me and model and not (me == model or me.startswith(model)):
            alerts.append({
                "severity": "CRITICAL",
                "category": "fingerprint",
                "code": "MODEL_ECHO_MISMATCH",
                "title": f"模型回显偷换：请求 {model} 却返回 {me}",
                "detail": f"Canary #{idx}: requested={model}, response.model={me}",
                "metrics": {"requested": model, "returned": me},
            })

    if len(ok_canaries) >= 2:
        non_inst_vals = [c["nonInstInputTokens"] for c in ok_canaries if isinstance(c.get("nonInstInputTokens"), int)]
        if len(non_inst_vals) >= 2 and (max(non_inst_vals) - min(non_inst_vals)) > max(15, int(min(non_inst_vals) * 0.08)):
            alerts.append({
                "severity": "CRITICAL",
                "category": "token_inflation",
                "code": "USAGE_NON_DETERMINISTIC_INPUT",
                "title": "相同 Prompt 两次调用输入 Token 随机跳变",
                "detail": f"nonInstIn across identical calls: {non_inst_vals}",
                "metrics": {"nonInstVals": non_inst_vals},
            })
        if (
            ok_canaries[0].get("sequenceMatched")
            and ok_canaries[1].get("sequenceMatched")
            and (ok_canaries[0].get("reasoningTokens") or 0) == (ok_canaries[1].get("reasoningTokens") or 0)
        ):
            out_spread = abs((ok_canaries[0].get("outputTokens") or 0) - (ok_canaries[1].get("outputTokens") or 0))
            if out_spread >= 15:
                alerts.append({
                    "severity": "CRITICAL",
                    "category": "token_inflation",
                    "code": "USAGE_NON_DETERMINISTIC_OUTPUT",
                    "title": "相同输出两次调用 output_tokens 随机跳变",
                    "detail": f"Exact 1..40 output & same reasoning_tokens returned {[c.get('outputTokens') for c in ok_canaries]}",
                    "metrics": {"outVals": [c.get("outputTokens") for c in ok_canaries]},
                })

    purity_summary = None
    if purity_call and purity_call.get("httpStatus") == 200 and not purity_call.get("error"):
        p_in = purity_call.get("inputTokens")
        p_cached = purity_call.get("cachedTokens") or 0
        injected_est = (p_in - 45) if isinstance(p_in, int) else None
        purity_summary = {
            "inputTokens": p_in,
            "cachedTokens": p_cached,
            "injectedEst": injected_est,
            "respPrefix": purity_call.get("respPrefix"),
            "durMs": purity_call.get("durMs"),
            "blankDeltas": purity_call.get("blankDeltaCount"),
            "blankMsgItems": purity_call.get("blankMsgItems"),
        }
        if isinstance(p_in, int) and p_in >= 7500:
            alerts.append({
                "severity": "WARN",
                "category": "purity",
                "code": "PURITY_DIRTY_POOL_HEAVY_INJECTION",
                "title": f"纯度异常：无指令短请求被注入 +{p_in - 45} tokens（重度脏池）",
                "detail": f"No-instructions purity call (~45 tokens) reported input_tokens={p_in}, cached={p_cached}, respId={purity_call.get('respId')}",
                "metrics": purity_summary,
            })
        elif isinstance(p_in, int) and p_in >= 2000:
            alerts.append({
                "severity": "INFO",
                "category": "purity",
                "code": "PURITY_OAUTH_WRAPPER_INJECTION",
                "title": f"检测到 OAuth 系统指令包装（in={p_in}, cached={p_cached}）",
                "detail": f"No-instructions call injected ~+{p_in - 45} tokens (cached={p_cached}), consistent with OAuth wrapper",
                "metrics": purity_summary,
            })

    cache_summary = None
    ok_burst = [c for c in cache_burst if c and c.get("httpStatus") == 200 and not c.get("error") and isinstance(c.get("inputTokens"), int)]
    if len(ok_burst) >= 3:
        hot_calls = ok_burst[1:]
        cached_seq = [int(c.get("cachedTokens") or 0) for c in hot_calls]
        in_seq = [int(c.get("inputTokens") or 0) for c in hot_calls]
        uncached_pcts = [round(100.0 * max(0, inp - cr) / max(1, inp), 2) for inp, cr in zip(in_seq, cached_seq)]
        mod128_seq = [cr % 128 for cr in cached_seq]
        all_zero = all(cr == 0 for cr in cached_seq)
        pos_cached = [cr for cr in cached_seq if cr > 0]
        same_input_len = (max(in_seq) - min(in_seq)) <= 5
        bounced = False
        if len(pos_cached) >= 2 and same_input_len:
            spread = max(pos_cached) - min(pos_cached)
            diffs = [pos_cached[i + 1] - pos_cached[i] for i in range(len(pos_cached) - 1)]
            if spread >= 12 and any(d <= -10 for d in diffs):
                bounced = True

        in_shaving_band = [p for p in uncached_pcts if 12.0 <= p <= 28.0]
        floor_hits = [
            p for inp, cr, p in zip(in_seq, cached_seq, uncached_pcts)
            if cr > 0 and 2.0 <= p < 12.0 and ((cr % 128 != 0) or (inp - cr) > 768)
        ]

        cache_summary = {
            "calls": [
                {
                    "idx": i + 1,
                    "in": c.get("inputTokens"),
                    "cached": c.get("cachedTokens") or 0,
                    "uncachedPct": round(100.0 * max(0, (c.get("inputTokens") or 0) - (c.get("cachedTokens") or 0)) / max(1, c.get("inputTokens") or 1), 2),
                    "mod128": (c.get("cachedTokens") or 0) % 128,
                    "durMs": c.get("durMs"),
                    "respPrefix": c.get("respPrefix"),
                }
                for i, c in enumerate(ok_burst)
            ],
            "hotCachedSeq": cached_seq,
            "hotUncachedPctSeq": uncached_pcts,
            "bounced": bounced,
            "allZero": all_zero,
        }

        if all_zero:
            alerts.append({
                "severity": "WARN",
                "category": "cache_shaving",
                "code": "CACHE_DROP_ZERO",
                "title": "热缓存连打 0% 命中（疑似强制丢缓存或未透传 prompt_cache_key）",
                "detail": f"Static corpus repeated {len(ok_burst)} times with same prompt_cache_key returned cached_tokens=0 (in={in_seq})",
                "metrics": {"inSeq": in_seq, "cachedSeq": cached_seq},
            })
        elif bounced or (len(in_shaving_band) >= 2 and same_input_len):
            alerts.append({
                "severity": "CRITICAL",
                "category": "cache_shaving",
                "code": "CACHE_SHAVING_PSEUDORANDOM",
                "title": f"伪随机砍缓存实锤：同静态文本 cached 随机跳动 {cached_seq}（未缓存 {uncached_pcts}%）",
                "detail": f"Consecutive identical calls with same prompt_cache_key: input={in_seq}, cached={cached_seq}, uncached%={uncached_pcts}, mod128={mod128_seq}",
                "metrics": {"inSeq": in_seq, "cachedSeq": cached_seq, "uncachedPcts": uncached_pcts, "bounced": bounced},
            })
        elif len(floor_hits) >= 2 and same_input_len:
            alerts.append({
                "severity": "WARN",
                "category": "cache_shaving",
                "code": "CACHE_FLOOR_SHAVING",
                "title": f"检测到低位人工砍缓存保底（未缓存锁在 {uncached_pcts}%，mod128={mod128_seq}）",
                "detail": f"Static corpus hot burst: cached={cached_seq} / in={in_seq}, uncached%={uncached_pcts}, mod128={mod128_seq}",
                "metrics": {"inSeq": in_seq, "cachedSeq": cached_seq, "uncachedPcts": uncached_pcts, "mod128": mod128_seq},
            })

    crit_n = sum(1 for a in alerts if a["severity"] == "CRITICAL")
    warn_n = sum(1 for a in alerts if a["severity"] == "WARN")
    status = "CRITICAL" if crit_n > 0 else ("WARN" if warn_n > 0 else "OK")

    compact_canaries = [
        {
            "http": c.get("httpStatus"),
            "in": c.get("inputTokens"),
            "nonInstIn": c.get("nonInstInputTokens"),
            "userMsgIn": c.get("userMsgInputTokens"),
            "cached": c.get("cachedTokens"),
            "out": c.get("outputTokens"),
            "reason": c.get("reasoningTokens"),
            "inst": c.get("instructionsTokens"),
            "seqOk": c.get("sequenceMatched"),
            "headersMs": c.get("headersMs"),
            "firstSseMs": c.get("firstSseMs"),
            "firstAnyDeltaMs": c.get("firstAnyDeltaMs"),
            "firstMeaningfulMs": c.get("firstMeaningfulMs"),
            "fakeTtftGapMs": c.get("fakeTtftGapMs"),
            "sseToRealGapMs": c.get("sseToRealGapMs"),
            "durMs": c.get("durMs"),
            "blankDeltas": c.get("blankDeltaCount"),
            "blankMsgItems": c.get("blankMsgItems"),
            "keepalives": c.get("keepaliveComments"),
            "respPrefix": c.get("respPrefix"),
            "respId": c.get("respId"),
            "modelEcho": c.get("modelEcho"),
            "encLen": c.get("encryptedContentLen"),
            "alphaSorted": c.get("usageAlphaSorted"),
            "varyHost": c.get("varyHost"),
            "err": c.get("error"),
        }
        for c in canary_calls if c
    ]

    return {
        "family": "openai-responses",
        "baseUrl": base_url,
        "keyMask": key_mask,
        "sources": sources,
        "model": model,
        "status": status,
        "oauthWrapper": saw_oauth_wrapper,
        "alerts": alerts,
        "canaries": compact_canaries,
        "purity": purity_summary,
        "cacheBurst": cache_summary,
        "rawEvidence": scrub_obj({
            "capturedAt": fmt_time(),
            "baseUrl": base_url,
            "keyMask": key_mask,
            "sources": sources,
            "model": model,
            "alerts": alerts,
            "canaryCalls": canary_calls,
            "purityCall": purity_call,
            "cacheBurstCalls": cache_burst,
        }) if (crit_n > 0 or warn_n > 0) else None,
    }


def audit_claude_target_standard(target: dict) -> dict:
    base_url = target["baseUrl"]
    key_mask = target["keyMask"]
    sources = target["sources"]
    cands = target.get("candidateModels") or [target.get("model") or "claude-sonnet-4-6"]
    chosen = cands[0]
    call1 = None
    for m in cands[:4]:
        res = probe_claude_once(base_url, target["key"], m)
        call1 = res
        chosen = m
        if res.get("httpStatus") == 200 and not res.get("error"):
            break
        err_l = str(res.get("error") or "").lower()
        if "not_found" not in err_l and "not supported" not in err_l:
            break
    calls = [call1]
    if call1 and call1.get("httpStatus") == 200 and not call1.get("error"):
        calls.append(probe_claude_once(base_url, target["key"], chosen))

    alerts = []
    ok_calls = [c for c in calls if c and c.get("httpStatus") == 200 and not c.get("error") and c.get("outputTokens") is not None]
    for idx, c in enumerate(calls, 1):
        if not c or c.get("error") or c.get("httpStatus") != 200:
            alerts.append({
                "severity": "WARN",
                "category": "health",
                "code": "CLAUDE_PROBE_HTTP_ERROR",
                "title": "Claude 主动探针失败",
                "detail": f"Call #{idx}: status={c.get('httpStatus') if c else None}, err={c.get('error') if c else None}",
                "metrics": {},
            })
    for idx, c in enumerate(ok_calls, 1):
        if c.get("sequenceMatched") and (c.get("outputTokens") or 0) > 200:
            alerts.append({
                "severity": "CRITICAL",
                "category": "token_inflation",
                "code": "CLAUDE_USAGE_OUTPUT_INFLATED",
                "title": f"Claude 输出 Token 虚报：{c.get('outputTokens')} vs ~130",
                "detail": f"Call #{idx}: exact 1..40 sequence matched, reported output_tokens={c.get('outputTokens')}",
                "metrics": {"out": c.get("outputTokens")},
            })
    if len(ok_calls) >= 2:
        in_vals = [c["inputTokens"] for c in ok_calls if isinstance(c.get("inputTokens"), int)]
        if len(in_vals) >= 2 and (max(in_vals) - min(in_vals)) > max(25, int(min(in_vals) * 0.04)):
            alerts.append({
                "severity": "CRITICAL",
                "category": "token_inflation",
                "code": "CLAUDE_USAGE_INPUT_NON_DETERMINISTIC",
                "title": "Claude 相同 Prompt 输入 Token 跳变",
                "detail": f"input_tokens across identical calls: {in_vals}",
                "metrics": {"inVals": in_vals},
            })

    crit_n = sum(1 for a in alerts if a["severity"] == "CRITICAL")
    warn_n = sum(1 for a in alerts if a["severity"] == "WARN")
    return {
        "family": "claude",
        "baseUrl": base_url,
        "keyMask": key_mask,
        "sources": sources,
        "model": chosen,
        "status": "CRITICAL" if crit_n > 0 else ("WARN" if warn_n > 0 else "OK"),
        "alerts": alerts,
        "canaries": [
            {
                "http": c.get("httpStatus"),
                "in": c.get("inputTokens"),
                "out": c.get("outputTokens"),
                "seqOk": c.get("sequenceMatched"),
                "modelEcho": c.get("modelEcho"),
                "durMs": c.get("durMs"),
                "err": c.get("error"),
            }
            for c in calls if c
        ],
        "rawEvidence": scrub_obj({"capturedAt": fmt_time(), "baseUrl": base_url, "keyMask": key_mask, "sources": sources, "model": chosen, "calls": calls}) if (crit_n > 0 or warn_n > 0) else None,
    }


def _normalize_one_token(kind: str, text: str) -> str:
    s = (text or "").strip()
    if not s:
        return "<empty>"
    if kind in ("num_1_100_en", "num_1_100_zh", "num_1_10"):
        m = re.search(r"-?\d+", s)
        return m.group(0) if m else s.split()[0][:16].lower()
    if kind == "letter":
        m = re.search(r"[A-Za-z]", s)
        return m.group(0).upper() if m else s[:8]
    tok = re.split(r"[\s,.;:!?()\"'。，！？]+", s)[0].lower()
    return tok[:24] or "<empty>"


def _jsd_base2(c1: Counter, c2: Counter) -> float:
    n1 = sum(c1.values())
    n2 = sum(c2.values())
    if n1 == 0 or n2 == 0:
        return 1.0
    vocab = set(c1.keys()) | set(c2.keys())
    jsd = 0.0
    for k in vocab:
        p = c1[k] / n1
        q = c2[k] / n2
        m = 0.5 * (p + q)
        if p > 0:
            jsd += 0.5 * p * math.log2(p / m)
        if q > 0:
            jsd += 0.5 * q * math.log2(q / m)
    return max(0.0, min(1.0, jsd))


def run_deep_fingerprint_audit(targets: list[dict], samples_per_prompt: int = 8) -> dict:
    """Run One-Token JSD Behavioral Fingerprinting + Reasoning Scaling + CRT Hard Math + MaxTokens Cap."""
    results_by_label: dict[str, dict] = {}
    alerts: list[dict] = []

    def _run_one_target(t: dict) -> tuple[str, dict]:
        label = f"{t['sources'][0]} ({t['keyMask']})"
        ua = t.get("userAgent") or "llm-upstream-radar/1.0"
        chosen_model, probe0 = _select_working_model(t)
        if not probe0 or probe0.get("httpStatus") != 200 or probe0.get("error"):
            return label, {
                "label": label,
                "baseUrl": t["baseUrl"],
                "keyMask": t["keyMask"],
                "sources": t["sources"],
                "model": chosen_model,
                "error": probe0.get("error") if probe0 else "probe failed",
                "distributions": {},
                "capability": {},
                "alerts": [],
            }

        target_alerts: list[dict] = []
        dists: dict[str, Counter] = {k: Counter() for k, _ in ONE_TOKEN_PROMPTS}
        jobs = [(kind, prompt) for kind, prompt in ONE_TOKEN_PROMPTS for _ in range(samples_per_prompt)]

        def _one_sample(item: tuple[str, str]) -> tuple[str, str, str | None]:
            kind, prompt = item
            r = probe_responses_stream(
                t["baseUrl"],
                t["key"],
                chosen_model,
                prompt,
                instructions="Follow the instruction strictly.",
                reasoning_effort="low",
                include_encrypted=False,
                prompt_cache_key="radar-fp-" + uuid.uuid4().hex[:12],
                max_output_tokens=24,
                user_agent=ua,
                timeout=30,
            )
            if r.get("httpStatus") == 200 and not r.get("error"):
                return kind, _normalize_one_token(kind, r.get("visibleText") or ""), r.get("respPrefix")
            return kind, "<err>", None

        resp_prefixes = Counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            for kind, tok, rp in ex.map(_one_sample, jobs):
                if tok != "<err>":
                    dists[kind][tok] += 1
                if rp:
                    resp_prefixes[rp] += 1

        crt_low = probe_responses_stream(
            t["baseUrl"], t["key"], chosen_model, CRT_HARD_PROMPT,
            instructions=OPENAI_INSTRUCTIONS, reasoning_effort="low", include_encrypted=True,
            prompt_cache_key="radar-crt-lo-" + uuid.uuid4().hex[:10], user_agent=ua, timeout=45,
        )
        crt_high = probe_responses_stream(
            t["baseUrl"], t["key"], chosen_model, CRT_HARD_PROMPT,
            instructions=OPENAI_INSTRUCTIONS, reasoning_effort="high", include_encrypted=True,
            prompt_cache_key="radar-crt-hi-" + uuid.uuid4().hex[:10], user_agent=ua, timeout=60,
        )
        low_ok = CRT_EXPECTED_ANSWER in str(crt_low.get("visibleText") or "")
        high_ok = CRT_EXPECTED_ANSWER in str(crt_high.get("visibleText") or "")
        rtok_low = int(crt_low.get("reasoningTokens") or 0)
        rtok_high = int(crt_high.get("reasoningTokens") or 0)
        enc_high = int(crt_high.get("encryptedContentLen") or 0)

        if crt_high.get("httpStatus") == 200 and not crt_high.get("error"):
            if not high_ok:
                target_alerts.append({
                    "severity": "WARN",
                    "category": "fingerprint",
                    "code": "CAPABILITY_CRT_HARD_FAILED",
                    "title": f"高档推理硬题（答案 1136）答错：{str(crt_high.get('visibleText') or '')[:40]}",
                    "detail": f"effort=high returned '{str(crt_high.get('visibleText') or '')[:60]}', rtok={rtok_high}, encLen={enc_high}",
                    "metrics": {"highText": str(crt_high.get("visibleText") or "")[:60], "rtokHigh": rtok_high, "encHigh": enc_high},
                })
            if rtok_high == 0 and rtok_low == 0:
                target_alerts.append({
                    "severity": "WARN",
                    "category": "fingerprint",
                    "code": "REASONING_EFFORT_ZERO",
                    "title": "effort=high 推理 Token 恒为 0（疑似忽略推理档位/非推理模型）",
                    "detail": f"CRT puzzle returned reasoning_tokens=0 on both low and high efforts, encLen={enc_high}",
                    "metrics": {"rtokLow": rtok_low, "rtokHigh": rtok_high, "encHigh": enc_high},
                })
            elif rtok_high > 0 and enc_high == 0:
                target_alerts.append({
                    "severity": "INFO",
                    "category": "fingerprint",
                    "code": "ENCRYPTED_REASONING_ABSENT",
                    "title": "请求 encrypted_content 但上游未返回加密思维链",
                    "detail": f"effort=high rtok={rtok_high}, encrypted_content_len=0 (respId={crt_high.get('respId')})",
                    "metrics": {"rtokHigh": rtok_high, "encHigh": 0},
                })

        cap_call = probe_responses_stream(
            t["baseUrl"], t["key"], chosen_model, MAX_TOKENS_PROMPT,
            instructions=OPENAI_INSTRUCTIONS, reasoning_effort="low", include_encrypted=False,
            prompt_cache_key="radar-cap-" + uuid.uuid4().hex[:10], max_output_tokens=32, user_agent=ua, timeout=35,
        )
        cap_out = cap_call.get("outputTokens")
        cap_ignored = bool(
            cap_call.get("httpStatus") == 200
            and isinstance(cap_out, int)
            and cap_out > 96
            and cap_call.get("respStatus") == "completed"
        )
        if cap_ignored:
            target_alerts.append({
                "severity": "INFO",
                "category": "purity",
                "code": "MAX_OUTPUT_TOKENS_IGNORED",
                "title": f"上游未截断 max_output_tokens=32（实际输出 {cap_out} tokens）",
                "detail": f"Requested max_output_tokens=32, returned {cap_out} tokens (status={cap_call.get('respStatus')})",
                "metrics": {"capRequested": 32, "actualOut": cap_out, "status": cap_call.get("respStatus")},
            })

        return label, {
            "label": label,
            "baseUrl": t["baseUrl"],
            "keyMask": t["keyMask"],
            "sources": t["sources"],
            "model": chosen_model,
            "error": None,
            "respPrefixes": dict(resp_prefixes),
            "distributions": {k: dict(v.most_common(10)) for k, v in dists.items()},
            "_counters": dists,
            "capability": {
                "crtLowOk": low_ok,
                "crtLowText": str(crt_low.get("visibleText") or "")[:40],
                "crtLowRtok": rtok_low,
                "crtHighOk": high_ok,
                "crtHighText": str(crt_high.get("visibleText") or "")[:40],
                "crtHighRtok": rtok_high,
                "crtHighEncLen": enc_high,
                "maxTokensCap32Out": cap_out,
                "maxTokensCapStatus": cap_call.get("respStatus"),
                "maxTokensIgnored": cap_ignored,
            },
            "alerts": target_alerts,
        }

    for t in targets:
        lbl, res = _run_one_target(t)
        results_by_label[lbl] = res
        for a in res.get("alerts") or []:
            alerts.append({
                **a,
                "baseUrl": res["baseUrl"],
                "keyMask": res["keyMask"],
                "sources": res["sources"],
                "model": res["model"],
            })

    labels = [lbl for lbl, r in results_by_label.items() if not r.get("error") and r.get("_counters")]
    matrix: dict[str, dict[str, float]] = {l1: {} for l1 in labels}
    for i, l1 in enumerate(labels):
        for j, l2 in enumerate(labels):
            if i == j:
                matrix[l1][l2] = 0.0
            elif j < i:
                matrix[l1][l2] = matrix[l2][l1]
            else:
                per_prompt = []
                for kind, _ in ONE_TOKEN_PROMPTS:
                    c1 = results_by_label[l1]["_counters"].get(kind, Counter())
                    c2 = results_by_label[l2]["_counters"].get(kind, Counter())
                    if sum(c1.values()) >= 2 and sum(c2.values()) >= 2:
                        per_prompt.append(_jsd_base2(c1, c2))
                mean_jsd = round(sum(per_prompt) / len(per_prompt), 3) if per_prompt else 1.0
                matrix[l1][l2] = mean_jsd

                m1 = results_by_label[l1]["model"]
                m2 = results_by_label[l2]["model"]
                if m1 == m2 and mean_jsd > 0.48:
                    alerts.append({
                        "severity": "CRITICAL" if mean_jsd > 0.62 else "WARN",
                        "category": "fingerprint",
                        "code": "MODEL_FINGERPRINT_JSD_DIVERGENCE",
                        "title": f"跨源单 Token 指纹严重偏离（JSD={mean_jsd:.3f}）：{l1} vs {l2}",
                        "detail": f"Both targets claim model {m1}, mean 6x{samples_per_prompt} JSD={mean_jsd:.3f} (same-model <=0.30, divergence >0.48)",
                        "baseUrl": results_by_label[l2]["baseUrl"],
                        "keyMask": results_by_label[l2]["keyMask"],
                        "sources": results_by_label[l2]["sources"],
                        "model": m2,
                        "metrics": {"pair": [l1, l2], "meanJsd": mean_jsd, "model": m1},
                    })

    clean_details = []
    for lbl, r in results_by_label.items():
        d = dict(r)
        d.pop("_counters", None)
        clean_details.append(d)

    return {
        "checkedAt": fmt_time(),
        "samplesPerPrompt": samples_per_prompt,
        "labels": labels,
        "jsdMatrix": matrix,
        "details": clean_details,
        "alerts": alerts,
    }


def detect_cache_shaving_from_bins(
    bins_1pct: list[int],
    subbins_02pct: list[int],
    hot_count: int,
    bin_extra_usd: list[float] | None = None,
) -> tuple[dict | None, dict | None]:
    """Detect Uniform([a%, a+2%)) cache-shaving cliffs and low-end artificial floor spikes."""
    cliff_finding = None
    best_score = 0.0
    if hot_count >= 20:
        for a in range(5, 28):
            band_cnt = bins_1pct[a] + bins_1pct[a + 1]
            band_share = band_cnt / hot_count
            left_cnt = max(1, bins_1pct[a - 1])
            right_cnt = max(1, bins_1pct[a + 2])
            jump_in = (band_cnt / 2.0) / left_cnt
            drop_out = (band_cnt / 2.0) / right_cnt
            if band_cnt >= 40 and band_share >= 0.14 and jump_in >= 4.0 and drop_out >= 4.0:
                sub10 = subbins_02pct[a * 5 : (a + 2) * 5]
                mean_sub = sum(sub10) / 10.0
                chi2 = sum((x - mean_sub) ** 2 / max(1.0, mean_sub) for x in sub10)
                score = band_share * min(jump_in, drop_out)
                if score > best_score:
                    best_score = score
                    band_usd = (bin_extra_usd[a] + bin_extra_usd[a + 1]) if bin_extra_usd else 0.0
                    cliff_finding = {
                        "type": "UNIFORM_CLIFF",
                        "band": f"[{a}%, {a+2}%)",
                        "bandStart": a,
                        "bandEnd": a + 2,
                        "bandCount": band_cnt,
                        "bandSharePct": round(band_share * 100.0, 1),
                        "jumpInRatio": round(jump_in, 1),
                        "dropOutRatio": round(drop_out, 1),
                        "sub02Bins": sub10,
                        "chi2Df9": round(chi2, 2),
                        "estExtraUsd24h": round(band_usd, 2),
                    }

    floor_finding = None
    if cliff_finding is None and hot_count >= 40:
        for p in (2, 3, 4, 5, 6):
            share_p = bins_1pct[p] / hot_count
            below = sum(bins_1pct[:p]) / hot_count
            if share_p >= 0.24 and below < 0.15 and bins_1pct[p] >= 25:
                floor_finding = {
                    "type": "ARTIFICIAL_FLOOR",
                    "band": f"[{p}%, {p+1}%)",
                    "bandStart": p,
                    "bandEnd": p + 1,
                    "bandCount": bins_1pct[p],
                    "bandSharePct": round(share_p * 100.0, 1),
                    "belowSharePct": round(below * 100.0, 1),
                }
                break

    return cliff_finding, floor_finding


def run_passive_audit(lookback_hours: float = 4.0, cache_window_hours: float = 24.0) -> dict:
    """Optional zero-cost passive log forensics over gateway SQLite ledger & stream JSONL.

    Configure `RADAR_PASSIVE_LEDGER_DB` and/or `RADAR_PASSIVE_STREAM_LOG` env vars
    to enable passive log analytics; returns cleanly with empty tables if unset.
    """
    now = time.time()
    cutoff_short = int(now - lookback_hours * 3600)
    cutoff_cache = int(now - cache_window_hours * 3600)

    disc = discover_sources(include_disabled=True)
    enabled_names = disc["enabledNames"]

    sl_by_req: dict[str, dict] = {}
    sl_agg: dict[tuple[str, str], dict] = {}
    if PASSIVE_STREAM_LOG and pathlib.Path(PASSIVE_STREAM_LOG).is_file():
        with pathlib.Path(PASSIVE_STREAM_LOG).open("rb") as f:
            f.seek(0, 2)
            sz = f.tell()
            read_bytes = min(sz, 24 * 1024 * 1024)
            f.seek(sz - read_bytes)
            if read_bytes < sz:
                f.readline()
            for raw in f:
                try:
                    obj = json.loads(raw)
                except Exception:
                    continue
                ts = obj.get("ts") or obj.get("request_started_at") or 0
                if ts > 1e12:
                    ts = ts / 1000.0
                if ts < cutoff_short:
                    continue
                src = str(obj.get("source_name") or "unknown")
                cg = str(obj.get("channel_group") or "default")
                key = (cg, src)
                st = sl_agg.setdefault(key, {
                    "total": 0, "completed": 0, "upstream_err": 0,
                    "hdr_ms": [], "eff_ms": [], "fake_gap_ms": [], "no_eff_cnt": 0,
                })
                st["total"] += 1
                outcome = str(obj.get("outcome") or "")
                end_r = str(obj.get("end_reason") or "")
                comb = (outcome + " " + end_r).lower()
                hdr = obj.get("selected_attempt_response_headers_ms")
                eff = obj.get("first_effective_after_selection_ms")
                if isinstance(hdr, (int, float)) and hdr >= 0:
                    st["hdr_ms"].append(int(hdr))
                if isinstance(eff, (int, float)) and eff >= 0:
                    st["eff_ms"].append(int(eff))
                    if isinstance(hdr, (int, float)) and hdr >= 0:
                        st["fake_gap_ms"].append(max(0, int(eff - hdr)))
                if obj.get("effective_output_seen") is False and (outcome == "completed" or end_r == "completed"):
                    st["no_eff_cnt"] += 1
                if outcome == "completed" or end_r == "completed":
                    st["completed"] += 1
                    rid = obj.get("request_id")
                    if rid:
                        sl_by_req[rid] = {"ub": int(obj.get("upstream_bytes") or 0)}
                elif any(k in comb for k in ("upstream", "eof", "timeout", "error", "overflow")) and "client" not in comb:
                    st["upstream_err"] += 1

    short_stats: dict[tuple[str, str], dict] = {}
    cache_bins_1pct: dict[tuple[str, str], list[int]] = {}
    cache_subbins_02pct: dict[tuple[str, str], list[int]] = {}
    cache_hot_count: dict[tuple[str, str], int] = Counter()
    cache_zero_count: dict[tuple[str, str], int] = Counter()
    cache_bin_extra_usd: dict[tuple[str, str], list[float]] = {}
    user_seq: dict[tuple[str, str, str, str], list[tuple[int, int, int]]] = {}

    if PASSIVE_LEDGER_DB and pathlib.Path(PASSIVE_LEDGER_DB).is_file():
        conn = sqlite3.connect(f"file:{PASSIVE_LEDGER_DB}?mode=ro", uri=True)
        conn.execute("PRAGMA query_only = ON")
        conn.execute("PRAGMA busy_timeout = 4000")
        rows = conn.execute(
            "SELECT created_at, data FROM ledger WHERE kind='usage' AND created_at >= ?",
            (min(cutoff_short, cutoff_cache),),
        ).fetchall()
        conn.close()

        for created_at, dstr in rows:
            try:
                d = json.loads(dstr)
            except Exception:
                continue
            ts = int(created_at or d.get("createdAt") or 0)
            cg = str(d.get("channelGroup") or "default")
            src = str(d.get("sourceName") or "unknown")
            key = (cg, src)
            raw_in = int(d.get("rawInputTokens") or d.get("inputTokens") or 0)
            cr = int(d.get("cacheReadInputTokens") or 0)
            cw = int(d.get("cacheCreationInputTokens") or 0)
            tot_in = raw_in + cr + cw
            out_tok = int(d.get("rawOutputTokens") or d.get("outputTokens") or 0)
            model = str(d.get("model") or "")

            if ts >= cutoff_short:
                s = short_stats.setdefault(key, {"reqs": 0, "max_in": 0, "gt500k": 0, "gt900k": 0, "bpts": [], "usd": 0.0})
                s["reqs"] += 1
                s["max_in"] = max(s["max_in"], tot_in)
                if tot_in > 500000:
                    s["gt500k"] += 1
                if tot_in >= 900000:
                    s["gt900k"] += 1
                s["usd"] += float(d.get("amountUsd") or 0.0)
                rid = d.get("requestId")
                if rid in sl_by_req and out_tok >= 80:
                    ub = sl_by_req[rid]["ub"]
                    if ub > 0:
                        s["bpts"].append(ub / out_tok)

            if ts >= cutoff_cache and tot_in >= 50000:
                if cr == 0:
                    cache_zero_count[key] += 1
                else:
                    cache_hot_count[key] += 1
                    pct = (raw_in / max(1, tot_in)) * 100.0
                    b1 = cache_bins_1pct.setdefault(key, [0] * 31)
                    idx1 = min(30, max(0, int(pct)))
                    b1[idx1] += 1
                    if pct < 30.0:
                        b02 = cache_subbins_02pct.setdefault(key, [0] * 150)
                        b02[min(149, max(0, int(pct * 5.0)))] += 1
                    uid = str(d.get("userId") or "")
                    if uid:
                        seq = user_seq.setdefault((uid, model, cg, src), [])
                        if len(seq) < 300:
                            seq.append((ts, tot_in, cr))
                    excess_tok = max(0.0, raw_in - 0.015 * tot_in)
                    b_usd = cache_bin_extra_usd.setdefault(key, [0.0] * 31)
                    b_usd[idx1] += (excess_tok / 1_000_000.0) * DEFAULT_UNCACHED_VS_CACHE_DELTA_PER_M

    bounce_counts: dict[tuple[str, str], int] = Counter()
    bounce_samples: dict[tuple[str, str], list[dict]] = {}
    for (uid, model, cg, src), seq in user_seq.items():
        if len(seq) < 3:
            continue
        seq.sort(key=lambda x: x[0])
        for i in range(1, len(seq)):
            t_prev, tot_prev, cr_prev = seq[i - 1]
            t_cur, tot_cur, cr_cur = seq[i]
            dt = t_cur - t_prev
            if 0 < dt <= 45 and 0 <= (tot_cur - tot_prev) <= 4000 and cr_prev >= 50000 and cr_cur >= 50000:
                if cr_cur < cr_prev - 400:
                    bounce_counts[(cg, src)] += 1
                    samp = bounce_samples.setdefault((cg, src), [])
                    if len(samp) < 5:
                        samp.append({
                            "dtSec": dt, "model": model,
                            "totPrev": tot_prev, "crPrev": cr_prev,
                            "totCur": tot_cur, "crCur": cr_cur,
                            "crDrop": cr_cur - cr_prev,
                        })

    alerts: list[dict] = []
    passive_rows: list[dict] = []
    cache_histograms: list[dict] = []

    all_keys = sorted(set(short_stats.keys()) | set(sl_agg.keys()) | set(cache_hot_count.keys()))
    for key in all_keys:
        cg, src = key
        enabled_now = (src in enabled_names) if enabled_names else True
        s = short_stats.get(key, {"reqs": 0, "max_in": 0, "gt500k": 0, "gt900k": 0, "bpts": [], "usd": 0.0})
        e = sl_agg.get(key, {"total": 0, "completed": 0, "upstream_err": 0, "hdr_ms": [], "eff_ms": [], "fake_gap_ms": [], "no_eff_cnt": 0})
        bpts = s["bpts"]
        n80 = len(bpts)
        med_bpt = round(statistics.median(bpts), 1) if bpts else None
        low150 = round(100.0 * sum(1 for x in bpts if x < 150) / n80, 1) if n80 else None
        low100 = round(100.0 * sum(1 for x in bpts if x < 100) / n80, 1) if n80 else None
        low20 = round(100.0 * sum(1 for x in bpts if x < 20) / n80, 1) if n80 else None
        err_pct = round(100.0 * e["upstream_err"] / e["total"], 1) if e["total"] else None
        p50_hdr = int(statistics.median(e["hdr_ms"])) if e["hdr_ms"] else None
        p50_eff = int(statistics.median(e["eff_ms"])) if e["eff_ms"] else None
        p90_eff = int(sorted(e["eff_ms"])[int(len(e["eff_ms"]) * 0.9)]) if len(e["eff_ms"]) >= 5 else p50_eff
        p50_gap = int(statistics.median(e["fake_gap_ms"])) if e["fake_gap_ms"] else None
        gap_gt15_pct = round(100.0 * sum(1 for g in e["fake_gap_ms"] if g >= 15000) / len(e["fake_gap_ms"]), 1) if e["fake_gap_ms"] else None

        passive_rows.append({
            "channelGroup": cg,
            "sourceName": src,
            "enabledNow": enabled_now,
            "reqs": s["reqs"],
            "usd": round(s["usd"], 2),
            "maxIn": s["max_in"],
            "gt500k": s["gt500k"],
            "gt900k": s["gt900k"],
            "nOut80": n80,
            "medianBpt": med_bpt,
            "low150Pct": low150,
            "low100Pct": low100,
            "low20Pct": low20,
            "streamTotal": e["total"],
            "upstreamErr": e["upstream_err"],
            "upstreamErrPct": err_pct,
            "p50HeadersMs": p50_hdr,
            "p50EffMs": p50_eff,
            "p90EffMs": p90_eff,
            "p50FakeGapMs": p50_gap,
            "gapGt15sPct": gap_gt15_pct,
            "noEffCompleted": e["no_eff_cnt"],
        })

        hot_n = cache_hot_count.get(key, 0)
        zero_n = cache_zero_count.get(key, 0)
        if hot_n >= 20:
            b1 = cache_bins_1pct.get(key, [0] * 31)
            b02 = cache_subbins_02pct.get(key, [0] * 150)
            cliff_finding, floor_finding = detect_cache_shaving_from_bins(b1, b02, hot_n, cache_bin_extra_usd.get(key))
            cache_histograms.append({
                "channelGroup": cg,
                "sourceName": src,
                "enabledNow": enabled_now,
                "hotCount24h": hot_n,
                "coldZeroCount24h": zero_n,
                "coldResetPct": round(100.0 * zero_n / max(1, hot_n + zero_n), 1),
                "bins1Pct": b1,
                "bounces45s": bounce_counts.get(key, 0),
                "bounceSamples": bounce_samples.get(key, []),
                "cliff": cliff_finding,
                "floor": floor_finding,
            })
            if enabled_now and cliff_finding:
                alerts.append({
                    "severity": "CRITICAL",
                    "category": "cache_shaving",
                    "code": "PASSIVE_UNIFORM_CACHE_SHAVING_CLIFF",
                    "title": f"实盘伪随机砍缓存矩形断崖：{cg}/{src} {cliff_finding['band']}（占 {cliff_finding['bandSharePct']}%）",
                    "detail": (
                        f"24h hot calls (>=50K): {cliff_finding['bandCount']}/{hot_n} ({cliff_finding['bandSharePct']}%) concentrated in "
                        f"{cliff_finding['band']} (jumpIn={cliff_finding['jumpInRatio']}x, dropOut={cliff_finding['dropOutRatio']}x, "
                        f"chi2={cliff_finding['chi2Df9']}, 45sBounces={bounce_counts.get(key, 0)})"
                    ),
                    "baseUrl": "", "keyMask": "", "sources": [src], "model": cg,
                    "metrics": cliff_finding,
                })
            elif enabled_now and floor_finding:
                alerts.append({
                    "severity": "WARN",
                    "category": "cache_shaving",
                    "code": "PASSIVE_ARTIFICIAL_CACHE_FLOOR",
                    "title": f"实盘缓存保底尖峰：{cg}/{src} {floor_finding['band']}（占 {floor_finding['bandSharePct']}%）",
                    "detail": f"24h hot calls: {floor_finding['bandCount']}/{hot_n} pinned in {floor_finding['band']} (below={floor_finding['belowSharePct']}%)",
                    "baseUrl": "", "keyMask": "", "sources": [src], "model": cg,
                    "metrics": floor_finding,
                })

        if not enabled_now:
            continue

        if cg.startswith("codex") or cg.startswith("openai"):
            if n80 >= 25 and low100 is not None and low150 is not None and med_bpt is not None:
                if (low100 >= 10.0 and low150 >= 22.0) or (low150 >= 28.0 and med_bpt < 300.0):
                    alerts.append({
                        "severity": "CRITICAL",
                        "category": "token_inflation",
                        "code": "PASSIVE_BPT_ANOMALY",
                        "title": f"实盘字节/Token 畸低（疑似输出虚报）：{cg}/{src}",
                        "detail": f"nOut80={n80}, medianBpt={med_bpt}, low150={low150}%, low100={low100}%",
                        "baseUrl": "", "keyMask": "", "sources": [src], "model": cg,
                        "metrics": {"nOut80": n80, "medianBpt": med_bpt, "low150": low150, "low100": low100},
                    })
            if s["gt900k"] >= 2 or s["max_in"] >= 1050000:
                alerts.append({
                    "severity": "WARN",
                    "category": "token_inflation",
                    "code": "PASSIVE_HUGE_INPUT",
                    "title": f"实盘出现超大异常输入（maxIn={s['max_in']:,}）：{cg}/{src}",
                    "detail": f"maxIn={s['max_in']}, gt900k={s['gt900k']}, gt500k={s['gt500k']}",
                    "baseUrl": "", "keyMask": "", "sources": [src], "model": cg,
                    "metrics": {"maxIn": s["max_in"], "gt900k": s["gt900k"]},
                })

        if e["total"] >= 20 and err_pct is not None and err_pct >= 12.0:
            alerts.append({
                "severity": "WARN",
                "category": "health",
                "code": "PASSIVE_UPSTREAM_ERROR_SPIKE",
                "title": f"上游报错率飙升：{cg}/{src} ({err_pct}%)",
                "detail": f"upstream errors {e['upstream_err']}/{e['total']} ({err_pct}%)",
                "baseUrl": "", "keyMask": "", "sources": [src], "model": cg,
                "metrics": {"err": e["upstream_err"], "total": e["total"], "errPct": err_pct},
            })

    return {
        "checkedAt": fmt_time(now),
        "checkedAtEpoch": int(now),
        "lookbackHours": lookback_hours,
        "cacheWindowHours": cache_window_hours,
        "passiveEnabled": bool(PASSIVE_LEDGER_DB or PASSIVE_STREAM_LOG),
        "passiveRows": passive_rows,
        "cacheHistograms": cache_histograms,
        "alerts": alerts,
    }
