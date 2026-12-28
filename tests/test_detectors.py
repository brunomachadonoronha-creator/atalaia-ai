from pathlib import Path
from atalaia.audit import HashChainedAuditLog
from atalaia.detectors import (
    cost_zscore,
    drift_distribuicao_tools,
    latency_p95,
    mask_pii,
    pii_pattern,
    schema_violation,
    step_count_exceeded,
    token_ratio_anomaly,
    tool_error_rate,
    tool_retry_loop,
)


def test_pii_masking_and_detection() -> None:
    text = "Cliente CPF 123.456.789-00 solicitou estorno."
    masked, found = mask_pii(text)
    assert "123.456.789-00" not in masked
    assert "cpf" in found
    assert pii_pattern(text, {"patterns": ["cpf"]}).triggered


def test_retry_loop_and_step_count() -> None:
    spans = [{"tool_name": "search", "status": "ok", "ts": 100.0 + i} for i in range(5)]
    assert tool_retry_loop(spans, {"max_retries": 3, "window_seconds": 60}).triggered
    assert step_count_exceeded(spans, {"max_steps": 4}).triggered


def test_cost_latency_and_ratios() -> None:
    assert cost_zscore(5.0, [0.1, 0.12, 0.09, 0.11, 0.1], {"threshold": 3.0}).triggered
    assert latency_p95([100, 200, 300, 5000], {"max_ms": 4000}).triggered
    assert token_ratio_anomaly(100, 600, {"max_output_input_ratio": 5.0}).triggered


def test_error_rate_schema_and_drift() -> None:
    spans = [{"tool_name": "db", "status": "error"} for _ in range(5)]
    assert tool_error_rate(spans, {"max_rate": 0.2, "min_calls": 5}).triggered
    assert schema_violation('{"status": "ok"}', {"required_keys": ["status", "answer"]}).triggered
    assert drift_distribuicao_tools(["a", "a", "a"], ["b", "b", "b"], {"max_tvd": 0.35}).triggered


def test_audit_hash_chain(tmp_path: Path) -> None:
    log = HashChainedAuditLog(tmp_path / "audit.jsonl")
    log.append(session_id="s1", actor="support-bot", action="flag", scope=["lookup_order"])
    log.append(session_id="s1", actor="support-bot", action="kill", scope=["lookup_order"])
    assert log.verify_chain()
