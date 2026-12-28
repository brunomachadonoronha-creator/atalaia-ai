# Privacy & LGPD-by-Design

Atalaia is built to run **100% locally** inside your own infrastructure.

- **Zero hidden telemetry:** Atalaia does not phone home or collect usage analytics.
- **Pre-persist PII masking:** CPF, CNPJ, CEP, and credit card numbers are redacted in memory before writing to SQLite.
- **Deterministic-first:** All 9 built-in detectors run locally without calling external LLM APIs.
- **Audit integrity:** Action logs are stored in `.atalaia/audit.jsonl` with SHA-256 hash chaining (`atalaia audit --verify`).
