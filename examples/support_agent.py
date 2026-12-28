import time
import httpx

ENDPOINT = "http://127.0.0.1:4318/v1/traces"


def send_span(session_id: str, name: str, attributes: list[dict], duration_ms: int = 120) -> dict:
    start_ns = int(time.time() * 1e9)
    end_ns = start_ns + int(duration_ms * 1e6)
    payload = {
        "resourceSpans": [{
            "scopeSpans": [{
                "spans": [{
                    "traceId": session_id,
                    "name": name,
                    "startTimeUnixNano": str(start_ns),
                    "endTimeUnixNano": str(end_ns),
                    "attributes": attributes,
                    "status": {"code": 1},
                }]
            }]
        }]
    }
    resp = httpx.post(ENDPOINT, json=payload, timeout=5.0)
    resp.raise_for_status()
    return resp.json()


def run_demo_session() -> None:
    session_id = f"demo-{int(time.time())}"
    # 1. Simula retry storm (4 chamadas seguidas da mesma tool)
    for _ in range(4):
        send_span(
            session_id,
            "tool.lookup_order",
            [
                {"key": "session.id", "value": {"stringValue": session_id}},
                {"key": "gen_ai.agent.name", "value": {"stringValue": "support-bot-v1"}},
                {"key": "gen_ai.tool.name", "value": {"stringValue": "lookup_order"}},
                {"key": "gen_ai.usage.cost_usd", "value": {"doubleValue": 0.02}},
            ],
        )

    # 2. Simula vazamento de CPF no output do LLM
    res = send_span(
        session_id,
        "llm.final_response",
        [
            {"key": "session.id", "value": {"stringValue": session_id}},
            {"key": "gen_ai.agent.name", "value": {"stringValue": "support-bot-v1"}},
            {"key": "gen_ai.completion", "value": {"stringValue": "Pedido confirmado para o CPF 123.456.789-00."}},
            {"key": "gen_ai.usage.input_tokens", "value": {"intValue": 120}},
            {"key": "gen_ai.usage.output_tokens", "value": {"intValue": 45}},
        ],
    )
    print("🤖 Agente demo finalizado. Ações retornadas no último span:", res["actions"])


if __name__ == "__main__":
    run_demo_session()
