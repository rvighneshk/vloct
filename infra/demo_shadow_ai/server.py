#!/usr/bin/env python3
"""Lightweight mock Ollama API target for isolated demo-net Shadow AI verification.

Uses Python stdlib only (~12 MB RSS) and listens on 0.0.0.0:11434.
"""

from __future__ import annotations

import json
import signal
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

# Compact JSON (no whitespace after ':') to match nuclei template ai-ollama-unauth-api.yaml
TAGS_PAYLOAD = json.dumps(
    {
        "models": [
            {
                "name": "llama3.1:8b-instruct",
                "model": "llama3.1:8b-instruct",
                "modified_at": "2026-12-01T00:00:00Z",
                "size": 4661224676,
                "digest": "sha256:demo000000000000000000000000000000000000000000000000000000000001",
                "details": {
                    "format": "gguf",
                    "family": "llama",
                    "parameter_size": "8B",
                    "quantization_level": "Q4_K_M",
                },
            },
            {
                "name": "qwen2.5:7b-instruct",
                "model": "qwen2.5:7b-instruct",
                "modified_at": "2026-12-01T00:00:00Z",
                "size": 4683087332,
                "digest": "sha256:demo000000000000000000000000000000000000000000000000000000000002",
                "details": {
                    "format": "gguf",
                    "family": "qwen2",
                    "parameter_size": "7B",
                    "quantization_level": "Q4_K_M",
                },
            },
        ]
    },
    separators=(",", ":"),
).encode("utf-8")

ROOT_BODY = b"Ollama is running"
HEALTH_BODY = b'{"status":"ok","service":"demo-shadow-ai"}'


class MockOllamaHandler(BaseHTTPRequestHandler):
    server_version = "Ollama/0.5.7-demo"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send(self, code: int, content_type: str, body: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/api/tags":
            self._send(200, "application/json; charset=utf-8", TAGS_PAYLOAD)
        elif path == "/healthz":
            self._send(200, "application/json", HEALTH_BODY)
        elif path in ("/", ""):
            self._send(200, "text/plain; charset=utf-8", ROOT_BODY)
        else:
            self._send(404, "application/json", b'{"error":"not found"}')


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", 11434), MockOllamaHandler)

    def _stop(_sig: int, _frame: Any) -> None:
        server.shutdown()
        sys.exit(0)

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    server.serve_forever()


if __name__ == "__main__":
    main()
