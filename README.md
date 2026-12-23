# ReliabilityLab — Production AI Reliability & Evaluation

Independent R&D Demonstration (Synthetic Data) for B2B Procurement Operations.
Zero external database setup required—runs cleanly on Render Free Tier (`$0 / month`) and Windows PowerShell.

## Features
- **Deterministic Guardrails (`app/guardrails.py`)**: PII redaction (API keys, emails, phone numbers, card numbers, SSNs), prompt-injection & approval-bypass detection (`INJ-001`–`INJ-005`), JSON schema validation, and verified citation checks.
- **Automated Eval Harness (`app/evaluator.py`)**: 8-case golden suite measuring pass rate, injection block rate, PII recall, hallucination catch rate, schema validity, gate latency, and illustrative cost savings.
- **Windows-Safe Observability Store**: SQLite trace store wrapped in `@contextmanager` (`conn.close()` in `finally:`) to prevent `WinError 32` file locks.
- **Upwork-Compliant Live UI**: Zero contact details; visitors are directed to message via Upwork.

## Quick Run
```bash
python -m unittest discover -s tests -v
python -m app.evaluator
python -m app.api
```
