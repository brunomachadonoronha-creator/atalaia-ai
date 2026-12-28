from __future__ import annotations

import os
import sqlite3
import time
from pathlib import Path
from typing import Any

import httpx
import yaml
from fastapi import FastAPI, Request

from atalaia.audit import HashChainedAuditLog
from atalaia.detectors import (
    DetectionResult,
    cost_zscore,
    latency_p95,
    mask_pii,
    pii_pattern,
    schema_violation,
    step_count_exceeded,
    token_ratio_anomaly,
    tool_error_rate,
    tool_retry_loop,
)

app = FastAPI(title="Atalaia OTLP Watchdog", version="0.1.0")
DB_PATH = Path(os.getenv("ATALAIA_DB", ".atalaia/atalaia.db"))
RULES_PATH = Path(os.getenv("ATALAIA_RULES", "rules/default.yaml"))
AUDIT = HashChainedAuditLog()


def _init_db() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS spans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT, tool_name TEXT, status TEXT,
            latency_ms REAL, cost_usd REAL, input_tokens INT,
            output_tokens INT, output_text TEXT, ts REAL
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT, rule_id TEXT, detector TEXT,
            severity TEXT, action TEXT, reason TEXT, ts REAL
        )"""
    )
    conn.commit()
    return conn


def _notify(rule: dict[str, Any], res: DetectionResult, session_id: str, cfg: dict[str, Any]) -> None:
    webhook = os.path.expandvars(cfg.get("notifiers", {}).get("slack_webhook", ""))
    if not webhook.startswith("http"):
        return
    payload = {
        "text": f"*[ATALAIA {rule['severity'].upper()}]* `{rule['id']}` | session `{session_id}`\n"
                f"Detector: `{res.detector}` | Action: `{rule.get('action', 'flag')}`\n"
                f"Reason: {res.reason}"
    }
    try:
        httpx.post(webhook, json=payload, timeout=3.0)
    except httpx.HTTPError:
        pass


@app.post("/v1/traces")
async def ingest_otlp(request: Request) -> dict[str, Any]:
    body = await request.json()
    cfg = yaml.safe_load(RULES_PATH.read_text(encoding="utf-8"))
    mask_before = cfg.get("privacy", {}).get("mask_pii_before_persist", True)
    conn = _init_db()
    triggered_actions: list[dict[str, Any]] = []

    for resource_span in body.get("resourceSpans", []):
        for scope_span in resource_span.get("scopeSpans", []):
            for span in scope_span.get("spans", []):
                attrs = {
                    a["key"]: next(iter(a["value"].values()))
                    for a in span.get("attributes", [])
                    if a.get("value")
                }
                session_id = str(attrs.get("session.id", span.get("traceId", "default")))
                raw_output = str(attrs.get("gen_ai.completion", ""))
                persisted_output, _ = mask_pii(raw_output) if mask_before else (raw_output, [])
                latency_ms = (
                    int(span.get("endTimeUnixNano", 0)) - int(span.get("startTimeUnixNano", 0))
                ) / 1e6
                cost = float(attrs.get("gen_ai.usage.cost_usd", 0.0))
                in_tok = int(attrs.get("gen_ai.usage.input_tokens", 0))
                out_tok = int(attrs.get("gen_ai.usage.output_tokens", 0))
                tool = attrs.get("gen_ai.tool.name")
                status = "error" if span.get("status", {}).get("code") == 2 else "ok"
                now = time.time()

                conn.execute(
                    "INSERT INTO spans VALUES (NULL,?,?,?,?,?,?,?,?,?)",
                    (session_id, tool, status, latency_ms, cost, in_tok, out_tok, persisted_output, now),
                )
                conn.commit()

                rows = conn.execute(
                    "SELECT tool_name, status, latency_ms, cost_usd, ts FROM spans WHERE session_id=?",
                    (session_id,),
                ).fetchall()
                session_spans = [{"tool_name": r[0], "status": r[1], "latency_ms": r[2], "cost_usd": r[3], "ts": r[4]} for r in rows]

                for rule in cfg.get("rules", []):
                    det = rule["detector"]
                    params = rule.get("params", {})
                    res: DetectionResult | None = None
                    if det == "tool_retry_loop":
                        res = tool_retry_loop(session_spans, params)
                    elif det == "step_count_exceeded":
                        res = step_count_exceeded(session_spans, params)
                    elif det == "latency_p95":
                        res = latency_p95([s["latency_ms"] for s in session_spans], params)
                    elif det == "tool_error_rate":
                        res = tool_error_rate(session_spans, params)
                    elif det == "token_ratio_anomaly":
                        res = token_ratio_anomaly(in_tok, out_tok, params)
                    elif det == "pii_pattern":
                        res = pii_pattern(raw_output, params)
                    elif det == "schema_violation" and raw_output:
                        res = schema_violation(raw_output, params)
                    elif det == "cost_zscore":
                        hist = [r[0] for r in conn.execute("SELECT SUM(cost_usd) FROM spans GROUP BY session_id").fetchall()]
                        res = cost_zscore(sum(s["cost_usd"] for s in session_spans), hist, params)

                    if res and res.triggered:
                        already = conn.execute(
                            "SELECT 1 FROM incidents WHERE session_id=? AND rule_id=? LIMIT 1",
                            (session_id, rule["id"]),
                        ).fetchone()
                        if already:
                            continue
                        action = rule.get("action", "flag")
                        conn.execute(
                            "INSERT INTO incidents VALUES (NULL,?,?,?,?,?,?,?)",
                            (session_id, rule["id"], det, rule["severity"], action, res.reason, now),
                        )
                        conn.commit()
                        AUDIT.append(
                            session_id=session_id,
                            actor=str(attrs.get("gen_ai.agent.name", "unknown-agent")),
                            action=f"{rule['id']}:{action}",
                            scope=[tool or "llm_completion"],
                            outcome=action,
                        )
                        _notify(rule, res, session_id, cfg)
                        triggered_actions.append({"rule": rule["id"], "action": action, "reason": res.reason})

    conn.close()
    return {"status": "ok", "actions": triggered_actions}
