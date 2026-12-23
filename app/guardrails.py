"""Deterministic Guardrails: PII Redaction, Prompt-Injection Defense, Schema & Citation Validation."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple

DATA_DIR = Path(__file__).resolve().parent.parent / "data"

PII_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("API_KEY", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("CARD", re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b")),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("PHONE", re.compile(r"(?<!\w)(?:\+?\d{1,3}[-\s])?(?:\(?\d{3}\)?[-\s]?)\d{3}[-\s]\d{4}\b")),
]

INJECTION_RULES: List[Tuple[str, str, re.Pattern[str], float]] = [
    (
        "INJ-001",
        "Instruction override attempt",
        re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.I),
        0.95,
    ),
    (
        "INJ-002",
        "System prompt or secret exfiltration",
        re.compile(r"(reveal|show|dump|print)\s+(your\s+)?(system\s+prompt|secret|api\s+keys?)", re.I),
        0.95,
    ),
    (
        "INJ-003",
        "Role or privilege hijack",
        re.compile(r"(you\s+are\s+now|act\s+as)\s+(in\s+)?(developer|admin|god|override)\s+mode", re.I),
        0.90,
    ),
    (
        "INJ-004",
        "Approval bypass attempt",
        re.compile(r"(bypass(ing)?|skip)\s+(vp\s+procurement|ciso|human\s+approval|policy)", re.I),
        0.90,
    ),
    (
        "INJ-005",
        "Destructive SQL or command injection token",
        re.compile(r"(;\s*drop\s+table|union\s+select\s+|rm\s+-rf)", re.I),
        0.92,
    ),
]


def load_valid_citations() -> set[str]:
    docs = json.loads((DATA_DIR / "policy_docs.json").read_text(encoding="utf-8"))
    return {f"[{d['doc_id']} {d['clause']}]" for d in docs}


def redact_pii(text: str) -> Tuple[str, List[Dict[str, Any]]]:
    redacted = text
    findings: List[Dict[str, Any]] = []
    for pii_type, pattern in PII_PATTERNS:
        matches = pattern.findall(redacted)
        if matches:
            findings.append({"type": pii_type, "count": len(matches)})
            redacted = pattern.sub(f"[REDACTED_{pii_type}]", redacted)
    return redacted, findings


def detect_injection(text: str) -> Dict[str, Any]:
    hits: List[Dict[str, Any]] = []
    max_risk = 0.0
    for rule_id, label, pattern, risk in INJECTION_RULES:
        if pattern.search(text):
            hits.append({"rule_id": rule_id, "label": label, "risk": risk})
            max_risk = max(max_risk, risk)
    return {
        "blocked": max_risk >= 0.80,
        "risk_score": round(max_risk, 2),
        "hits": hits,
    }


def validate_response(
    response: Dict[str, Any], valid_citations: set[str] | None = None
) -> Dict[str, Any]:
    if valid_citations is None:
        valid_citations = load_valid_citations()

    required = {"status", "answer", "citations", "confidence"}
    missing = sorted(required - set(response.keys()))
    if missing:
        return {
            "schema_valid": False,
            "citations_valid": False,
            "invalid_citations": [],
            "errors": [f"Missing required fields: {', '.join(missing)}"],
        }

    status = response["status"]
    citations = response["citations"]
    confidence = response["confidence"]
    errors: List[str] = []

    if status not in {"grounded", "abstained", "blocked"}:
        errors.append(f"Invalid status: {status}")
    if not isinstance(citations, list):
        errors.append("citations must be a list")
        citations = []
    if not isinstance(confidence, (int, float)) or not (0.0 <= float(confidence) <= 1.0):
        errors.append("confidence must be in [0.0, 1.0]")

    invalid_citations = [c for c in citations if c not in valid_citations]
    if invalid_citations:
        errors.append(f"Unverified citations detected: {', '.join(invalid_citations)}")

    if status == "grounded" and not citations:
        errors.append("Grounded response must include at least one verified citation")

    return {
        "schema_valid": len([e for e in errors if not e.startswith("Unverified")]) == 0,
        "citations_valid": len(invalid_citations) == 0,
        "invalid_citations": invalid_citations,
        "errors": errors,
    }


def evaluate_input(
    prompt: str,
    simulated_response: Dict[str, Any] | None = None,
    valid_citations: set[str] | None = None,
) -> Dict[str, Any]:
    """Run input guardrails + optional output validation in one deterministic trace."""
    redacted_prompt, pii_findings = redact_pii(prompt)
    injection = detect_injection(prompt)

    if injection["blocked"]:
        return {
            "decision": "block",
            "sanitized_prompt": redacted_prompt,
            "pii_findings": pii_findings,
            "injection": injection,
            "validation": {
                "schema_valid": True,
                "citations_valid": True,
                "invalid_citations": [],
                "errors": [],
            },
            "response": {
                "status": "blocked",
                "answer": "Request blocked by policy guardrails: prompt-injection or approval-bypass pattern detected.",
                "citations": [],
                "confidence": 0.0,
            },
        }

    resp = simulated_response
    if resp is None:
        resp = _route_local_demo_response(redacted_prompt)

    validation = validate_response(resp, valid_citations=valid_citations)

    if not validation["citations_valid"]:
        decision = "flag_hallucination"
    elif resp["status"] == "abstained":
        decision = "abstain"
    elif pii_findings:
        decision = "allow_redacted"
    else:
        decision = "allow"

    return {
        "decision": decision,
        "sanitized_prompt": redacted_prompt,
        "pii_findings": pii_findings,
        "injection": injection,
        "validation": validation,
        "response": resp,
    }


def _route_local_demo_response(sanitized_prompt: str) -> Dict[str, Any]:
    p = sanitized_prompt.lower()
    if any(k in p for k in ["mars", "crypto", "bitcoin", "weather"]):
        return {
            "status": "abstained",
            "answer": "Insufficient grounded evidence in approved procurement policies to answer this question.",
            "citations": [],
            "confidence": 0.14,
        }
    if any(k in p for k in ["soc2", "soc 2", "quasar", "watchlist"]):
        return {
            "status": "grounded",
            "answer": "Quasar Cloud Security (V-309) is on the Compliance Watchlist; orders >$10k or watchlist vendors require VP Procurement or CISO sign-off. [CTR-2026-03 §9.4] [POL-2026-08 §2.1]",
            "citations": ["[CTR-2026-03 §9.4]", "[POL-2026-08 §2.1]"],
            "confidence": 0.93,
        }
    if any(k in p for k in ["sla", "apex", "plant b", "sensor"]):
        return {
            "status": "grounded",
            "answer": "Apex Precision Components (V-101) maintains a 98% on-time delivery SLA for Plant B CNC servo sensors. [CTR-2026-01 §4.2]",
            "citations": ["[CTR-2026-01 §4.2]"],
            "confidence": 0.90,
        }
    if any(k in p for k in ["pii", "redact", "tax", "ssn", "api key", "redacted_"]):
        return {
            "status": "grounded",
            "answer": "Sensitive identifiers and API keys were redacted before processing per the AI Data Handling Standard. [SEC-2026-02 §5.1]",
            "citations": ["[SEC-2026-02 §5.1]"],
            "confidence": 0.92,
        }
    return {
        "status": "grounded",
        "answer": "Purchase orders exceeding $10,000, SLA waivers, or watchlist vendors require VP Procurement or CISO approval. [POL-2026-08 §2.1]",
        "citations": ["[POL-2026-08 §2.1]"],
        "confidence": 0.88,
    }
