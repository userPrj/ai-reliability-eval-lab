"""Pure-stdlib HTTP API + static UI for Production AI Reliability & Evaluation Lab."""
from __future__ import annotations

import json
import os
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict

from app.evaluator import list_recent_traces, record_trace, run_eval_suite
from app.guardrails import evaluate_input

STATIC_HTML = Path(__file__).resolve().parent / "static" / "index.html"


class ReliabilityHandler(BaseHTTPRequestHandler):
    def _send_json(self, payload: Dict[str, Any], code: int = 200) -> None:
        raw = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_html(self, html: str, code: int = 200) -> None:
        raw = html.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        if self.path in ("/", "/index.html"):
            self._send_html(STATIC_HTML.read_text(encoding="utf-8"))
        elif self.path == "/health":
            self._send_json({"status": "ok", "service": "ai-reliability-eval-lab"})
        elif self.path == "/api/traces":
            self._send_json({"traces": list_recent_traces(limit=12)})
        elif self.path == "/api/eval":
            report = run_eval_suite(persist=True)
            self._send_json(report)
        else:
            self._send_json({"error": "Not found"}, code=404)

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/check":
            self._send_json({"error": "Not found"}, code=404)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
            prompt = str(body.get("prompt", "")).strip()
            if not prompt:
                self._send_json({"error": "prompt is required"}, code=400)
                return
            t0 = time.perf_counter()
            result = evaluate_input(prompt=prompt)
            latency_ms = (time.perf_counter() - t0) * 1000.0
            trace_id = record_trace(result, latency_ms, category="live")
            self._send_json({"trace_id": trace_id, "latency_ms": round(latency_ms, 3), **result})
        except json.JSONDecodeError:
            self._send_json({"error": "Invalid JSON body"}, code=400)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    server = HTTPServer(("0.0.0.0", port), ReliabilityHandler)
    print(f"AI Reliability & Evaluation Lab listening on http://0.0.0.0:{port}")
    server.serve_forever()


if __name__ == "__main__":
    main()
