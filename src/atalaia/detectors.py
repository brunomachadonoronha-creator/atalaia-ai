from __future__ import annotations

import json
import math
import re
import statistics
from collections import Counter
from dataclasses import dataclass
from typing import Any

PII_REGEX: dict[str, re.Pattern[str]] = {
    "cpf": re.compile(r"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b"),
    "cnpj": re.compile(r"\b\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}\b"),
    "cep": re.compile(r"\b\d{5}-?\d{3}\b"),
    "credit_card": re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
}


@dataclass
class DetectionResult:
    triggered: bool
    detector: str
    reason: str
    evidence: dict[str, Any]


def mask_pii(text: str, patterns: list[str] | None = None) -> tuple[str, list[str]]:
    active = patterns or list(PII_REGEX.keys())
    found: list[str] = []
    masked = text
    for name in active:
        regex = PII_REGEX.get(name)
        if regex and regex.search(masked):
            found.append(name)
            masked = regex.sub(f"[REDACTED_{name.upper()}]", masked)
    return masked, found


def tool_retry_loop(spans: list[dict[str, Any]], params: dict[str, Any]) -> DetectionResult:
    max_retries = int(params.get("max_retries", 3))
    window = float(params.get("window_seconds", 60))
    by_tool: dict[str, list[float]] = {}
    for s in spans:
        if tool := s.get("tool_name"):
            by_tool.setdefault(tool, []).append(float(s["ts"]))
    for tool, timestamps in by_tool.items():
        timestamps.sort()
        for i, t0 in enumerate(timestamps):
            count = sum(1 for t in timestamps[i:] if t - t0 <= window)
            if count > max_retries:
                return DetectionResult(True, "tool_retry_loop", f"{tool} retried {count}x in {window}s", {"tool": tool, "count": count})
    return DetectionResult(False, "tool_retry_loop", "ok", {})


def cost_zscore(session_cost: float, history_costs: list[float], params: dict[str, Any]) -> DetectionResult:
    threshold = float(params.get("threshold", 3.0))
    if len(history_costs) < 5:
        return DetectionResult(False, "cost_zscore", "insufficient baseline", {})
    mean = statistics.fmean(history_costs)
    stdev = statistics.pstdev(history_costs)
    if stdev == 0:
        return DetectionResult(False, "cost_zscore", "zero variance", {})
    z = (session_cost - mean) / stdev
    if z > threshold:
        return DetectionResult(True, "cost_zscore", f"Cost z-score {z:.2f} > {threshold}", {"cost": session_cost, "mean": mean, "zscore": z})
    return DetectionResult(False, "cost_zscore", "ok", {"zscore": z})


def latency_p95(latencies_ms: list[float], params: dict[str, Any]) -> DetectionResult:
    max_ms = float(params.get("max_ms", 4000))
    if not latencies_ms:
        return DetectionResult(False, "latency_p95", "no data", {})
    ordered = sorted(latencies_ms)
    idx = min(len(ordered) - 1, math.ceil(0.95 * len(ordered)) - 1)
    p95 = ordered[idx]
    if p95 > max_ms:
        return DetectionResult(True, "latency_p95", f"p95 latency {p95:.0f}ms > {max_ms:.0f}ms", {"p95_ms": p95})
    return DetectionResult(False, "latency_p95", "ok", {"p95_ms": p95})


def tool_error_rate(spans: list[dict[str, Any]], params: dict[str, Any]) -> DetectionResult:
    max_rate = float(params.get("max_rate", 0.2))
    min_calls = int(params.get("min_calls", 5))
    tool_spans = [s for s in spans if s.get("tool_name")]
    if len(tool_spans) < min_calls:
        return DetectionResult(False, "tool_error_rate", "below min_calls", {})
    errors = sum(1 for s in tool_spans if s.get("status") == "error")
    rate = errors / len(tool_spans)
    if rate > max_rate:
        return DetectionResult(True, "tool_error_rate", f"Tool error rate {rate:.1%} > {max_rate:.1%}", {"errors": errors, "total": len(tool_spans)})
    return DetectionResult(False, "tool_error_rate", "ok", {"rate": rate})


def token_ratio_anomaly(input_tokens: int, output_tokens: int, params: dict[str, Any]) -> DetectionResult:
    max_ratio = float(params.get("max_output_input_ratio", 5.0))
    ratio = output_tokens / max(input_tokens, 1)
    if ratio > max_ratio:
        return DetectionResult(True, "token_ratio_anomaly", f"Output/Input token ratio {ratio:.2f} > {max_ratio}", {"ratio": ratio})
    return DetectionResult(False, "token_ratio_anomaly", "ok", {"ratio": ratio})


def step_count_exceeded(spans: list[dict[str, Any]], params: dict[str, Any]) -> DetectionResult:
    max_steps = int(params.get("max_steps", 15))
    if len(spans) > max_steps:
        return DetectionResult(True, "step_count_exceeded", f"Session executed {len(spans)} steps > {max_steps}", {"steps": len(spans)})
    return DetectionResult(False, "step_count_exceeded", "ok", {"steps": len(spans)})


def pii_pattern(output_text: str, params: dict[str, Any]) -> DetectionResult:
    _, found = mask_pii(output_text, params.get("patterns"))
    if found:
        return DetectionResult(True, "pii_pattern", f"PII detected: {', '.join(found)}", {"types": found})
    return DetectionResult(False, "pii_pattern", "ok", {})


def schema_violation(output_text: str, params: dict[str, Any]) -> DetectionResult:
    required = set(params.get("required_keys", []))
    if not required:
        return DetectionResult(False, "schema_violation", "no schema", {})
    try:
        parsed = json.loads(output_text)
    except json.JSONDecodeError:
        return DetectionResult(True, "schema_violation", "Output is not valid JSON", {})
    if not isinstance(parsed, dict) or not required.issubset(parsed.keys()):
        missing = sorted(required - (set(parsed.keys()) if isinstance(parsed, dict) else set()))
        return DetectionResult(True, "schema_violation", f"Missing keys: {missing}", {"missing": missing})
    return DetectionResult(False, "schema_violation", "ok", {})


def drift_distribuicao_tools(
    baseline_tools: list[str],
    current_tools: list[str],
    params: dict[str, Any],
) -> DetectionResult:
    max_tvd = float(params.get("max_tvd", 0.35))
    if not baseline_tools or not current_tools:
        return DetectionResult(False, "drift_distribuicao_tools", "insufficient data", {})
    b_cnt, c_cnt = Counter(baseline_tools), Counter(current_tools)
    b_tot, c_tot = sum(b_cnt.values()), sum(c_cnt.values())
    vocab = set(b_cnt) | set(c_cnt)
    tvd = 0.5 * sum(abs(b_cnt[k] / b_tot - c_cnt[k] / c_tot) for k in vocab)
    if tvd > max_tvd:
        return DetectionResult(True, "drift_distribuicao_tools", f"Tool distribution drift TVD={tvd:.2f} > {max_tvd}", {"tvd": tvd})
    return DetectionResult(False, "drift_distribuicao_tools", "ok", {"tvd": tvd})
