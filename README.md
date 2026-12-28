# Atalaia

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/)
[![OTLP Compatible](https://img.shields.io/badge/OpenTelemetry-OTLP%2FHTTP-purple.svg)](https://opentelemetry.io/)

**The missing alerting, deterministic eval, and audit layer for open-source AI agents: MIT, single container, zero LLM-judge cost.**

*[Leia em Português](#português-br) | [Privacy & LGPD](PRIVACY.md)*

---

## Quickstart (3 commands)

```bash
pip install -e .
ATALAIA_SLACK_WEBHOOK="[https://hooks.slack.com/](https://hooks.slack.com/)..." atalaia run
python examples/support_agent.py
```

Point any OpenTelemetry / OpenInference SDK to `http://localhost:4318/v1/traces`. Your first production alert arrives in under 60 seconds.

---

## Why Atalaia?

| Feature | **Atalaia** | **Langfuse** | **Arize Phoenix** | **AgentOps** | **promptfoo** | **DeepEval** |
|---|---|---|---|---|---|---|
| **License** | **MIT (100%)** | MIT + EE | Elastic License 2.0 | MIT | MIT | Apache 2.0 |
| **Single-container / SQLite** | **Yes** | No (ClickHouse+Redis+S3) | Yes | Managed-first | CLI | CLI |
| **Free Production Threshold Alerts** | **Yes (Slack/Webhook)** | Limited / Paid | Paid (Arize AX) | Basic | No (CI only) | No (CI only) |
| **Deterministic Detectors Default** | **Yes (0 LLM calls)** | Post-hoc / LLM eval | LLM-judge heavy | Thin evals | Hybrid | Mostly LLM-judge |
| **Pre-Persist PII Masking (LGPD)** | **Yes (native)** | Custom | Custom | No | No | No |
| **Hash-Chained Audit Ledger** | **Yes (JSONL + SHA-256)** | No | No | No | No | No |
| **Built-in MCP Server** | **Yes** | No | No | No | No | No |

---

## Português (PT-BR)

**A camada de alertas, evals determinísticos e auditoria que faltava no open source de agentes: licença MIT, um único container, zero custo por avaliação.**

- **Alertas grátis para sempre:** latência p95, retry storm, custo anômalo (z-score), taxa de erro por tool e loop infinito.
- **LGPD-by-design:** CPF, CNPJ, CEP e cartões são mascarados *antes* de tocar o disco.
- **Trilha criptográfica:** cada ação entra em um log JSONL com cadeia de hashes SHA-256 (`atalaia audit --verify`).
