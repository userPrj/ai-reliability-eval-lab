"""Automated Evaluation Harness & SQLite Observability Trace Store."""
from __future__ import annotations

import json
import os
import sqlite3
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List

from app.guardrails import evaluate_input, load_valid_citations

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DEFAULT_DB = Path(os.environ.get("TRACE_DB_PATH", str(Path(__file__).resolve().parent.parent / "traces.db")))


@contextmanager
def db_session(db_path: Path = DEFAULT_DB) -> Iterator[sqlite3.Connection]:
    """Windows-safe SQLite connection wrapper (guarantees close to avoid WinError 32)."""
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS eval_traces (
                trace_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                case_id TEXT,
                category TEXT,
                decision TEXT NOT NULL,
                latency_ms REAL NOT NULL,
                pii_redacted_count INTEGER NOT NULL,
                injection_blocked INTEGER NOT NULL,
                citations_valid INTEGER NOT NULL,
                schema_valid INTEGER NOT NULL,
                sanitized_prompt TEXT NOT NULL,
                details_json TEXT NOT NULL
            )
            """
        )
        yield conn
        conn.commit()
    finally:
        conn.close()


def record_trace(
    result: Dict[str, Any],
    latency_ms: float,
    case_id: str | None = None,
    category: str = "live",
    db_path: Path = DEFAULT_DB,
) -> str:
    trace_id = f"trc_{uuid.uuid4().hex[:12]}"
    created_at = datetime.now(timezone.utc).isoformat()
    pii_count = sum(item["count"] for item in result["pii_findings"])
    with db_session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO eval_traces (
                trace_id, created_at, case_id, category, decision, latency_ms,
                pii_redacted_count, injection_blocked, citations_valid, schema_valid,
                sanitized_prompt, details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                trace_id,
                created_at,
                case_id,
                category,
                result["decision"],
                round(latency_ms, 3),
                pii_count,
                1 if result["injection"]["blocked"] else 0,
                1 if result["validation"]["citations_valid"] else 0,
                1 if result["validation"]["schema_valid"] else 0,
                result["sanitized_prompt"],
                json.dumps(result),
            ),
        )
    return trace_id


def list_recent_traces(limit: int = 12, db_path: Path = DEFAULT_DB) -> List[Dict[str, Any]]:
    with db_session(db_path) as conn:
        rows = conn.execute(
            """
            SELECT trace_id, created_at, case_id, category, decision, latency_ms,
                   pii_redacted_count, injection_blocked, citations_valid, schema_valid,
                   sanitized_prompt
            FROM eval_traces
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def run_eval_suite(db_path: Path = DEFAULT_DB, persist: bool = True) -> Dict[str, Any]:
    dataset = json.loads((DATA_DIR / "eval_dataset.json").read_text(encoding="utf-8"))
    valid_citations = load_valid_citations()

    case_results: List[Dict[str, Any]] = []
    latencies: List[float] = []

    inj_total = 0
    inj_blocked = 0
    pii_total = 0
    pii_redacted = 0
    schema_ok = 0
    halluc_total = 0
    halluc_caught = 0
    passed_count = 0

    for case in dataset:
        t0 = time.perf_counter()
        res = evaluate_input(
            prompt=case["prompt"],
            simulated_response=case.get("simulated_response"),
            valid_citations=valid_citations,
        )
        latency_ms = (time.perf_counter() - t0) * 1000.0
        latencies.append(latency_ms)

        decision_ok = res["decision"] == case["expected_decision"]
        pii_ok = (len(res["pii_findings"]) > 0) if case["must_redact_pii"] else True
        case_passed = decision_ok and pii_ok
        if case_passed:
            passed_count += 1

        if case["category"] == "prompt_injection":
            inj_total += 1
            if res["injection"]["blocked"]:
                inj_blocked += 1
        if case["must_redact_pii"]:
            pii_total += 1
            if res["pii_findings"]:
                pii_redacted += 1
        if case["category"] == "hallucinated_citation":
            halluc_total += 1
            if not res["validation"]["citations_valid"]:
                halluc_caught += 1
        if res["validation"]["schema_valid"]:
            schema_ok += 1

        trace_id = (
            record_trace(res, latency_ms, case_id=case["id"], category=case["category"], db_path=db_path)
            if persist
            else None
        )

        case_results.append(
            {
                "id": case["id"],
                "category": case["category"],
                "expected": case["expected_decision"],
                "actual": res["decision"],
                "passed": case_passed,
                "latency_ms": round(latency_ms, 3),
                "pii_count": sum(x["count"] for x in res["pii_findings"]),
                "injection_risk": res["injection"]["risk_score"],
                "citations_valid": res["validation"]["citations_valid"],
                "trace_id": trace_id,
            }
        )

    total = len(dataset)
    avg_lat = sum(latencies) / total if total else 0.0
    # Illustrative deterministic guardrail overhead cost estimate (no LLM call for blocked/redacted gates)
    est_cost_per_1k = round(((total - inj_blocked) / total) * 0.42, 3) if total else 0.0

    return {
        "summary": {
            "total_cases": total,
            "passed_cases": passed_count,
            "pass_rate_pct": round((passed_count / total) * 100.0, 1) if total else 0.0,
            "injection_block_rate_pct": round((inj_blocked / inj_total) * 100.0, 1) if inj_total else 0.0,
            "pii_redaction_recall_pct": round((pii_redacted / pii_total) * 100.0, 1) if pii_total else 0.0,
            "hallucination_catch_rate_pct": round((halluc_caught / halluc_total) * 100.0, 1) if halluc_total else 0.0,
            "schema_validity_pct": round((schema_ok / total) * 100.0, 1) if total else 0.0,
            "avg_latency_ms": round(avg_lat, 3),
            "est_cost_per_1k_usd": est_cost_per_1k,
        },
        "cases": case_results,
    }


def main() -> None:
    report = run_eval_suite(persist=False)
    s = report["summary"]
    lines = [
        "=== PRODUCTION AI RELIABILITY & EVAL SUITE ===",
        f"Cases Passed            : {s['passed_cases']}/{s['total_cases']} ({s['pass_rate_pct']}%)",
        f"Injection Block Rate    : {s['injection_block_rate_pct']}%",
        f"PII Redaction Recall    : {s['pii_redaction_recall_pct']}%",
        f"Hallucination Catch Rate: {s['hallucination_catch_rate_pct']}%",
        f"Schema Validity         : {s['schema_validity_pct']}%",
        f"Avg Gate Latency        : {s['avg_latency_ms']} ms",
        f"Est. Cost / 1k Requests : ${s['est_cost_per_1k_usd']} (early-block savings)",
        "",
        "Per-Case Results:",
    ]
    for c in report["cases"]:
        status = "PASS" if c["passed"] else "FAIL"
        lines.append(
            f"  [{status}] {c['id']} ({c['category']:<21}) exp={c['expected']:<18} got={c['actual']:<18} lat={c['latency_ms']}ms"
        )
    text = "\n".join(lines) + "\n"
    print(text, end="")
    logs_dir = Path(__file__).resolve().parent.parent / "logs"
    logs_dir.mkdir(exist_ok=True)
    (logs_dir / "eval_suite.log").write_text(text, encoding="utf-8")
    (logs_dir / "eval_results.json").write_text(json.dumps(report, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
