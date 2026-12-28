import sqlite3
import time
from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("atalaia")
DB = Path(".atalaia/atalaia.db")


@mcp.tool()
def listar_incidentes(limit: int = 10) -> list[dict]:
    conn = sqlite3.connect(DB)
    rows = conn.execute(
        "SELECT id, session_id, rule_id, severity, action, reason FROM incidents ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    conn.close()
    return [dict(zip(["id", "session_id", "rule_id", "severity", "action", "reason"], r)) for r in rows]


@mcp.tool()
def explicar_alerta(incident_id: int) -> dict:
    conn = sqlite3.connect(DB)
    inc = conn.execute("SELECT session_id, rule_id, reason FROM incidents WHERE id=?", (incident_id,)).fetchone()
    if not inc:
        return {"error": "Incidente não encontrado"}
    spans = conn.execute("SELECT tool_name, status, latency_ms, cost_usd FROM spans WHERE session_id=?", (inc[0],)).fetchall()
    conn.close()
    return {"session_id": inc[0], "rule_id": inc[1], "reason": inc[2], "spans": spans}


@mcp.tool()
def comparar_periodos(horas_recentes: int = 24) -> dict:
    now = time.time()
    cut1 = now - horas_recentes * 3600
    cut2 = now - 2 * horas_recentes * 3600
    conn = sqlite3.connect(DB)
    atual = conn.execute("SELECT COUNT(*) FROM incidents WHERE ts >= ?", (cut1,)).fetchone()[0]
    anterior = conn.execute("SELECT COUNT(*) FROM incidents WHERE ts >= ? AND ts < ?", (cut2, cut1)).fetchone()[0]
    conn.close()
    return {"periodo_atual": atual, "periodo_anterior": anterior, "delta": atual - anterior}
