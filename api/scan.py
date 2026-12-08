from http.server import BaseHTTPRequestHandler
import json
from pathlib import Path
import sys
from typing import Any, Dict

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from reporter import to_markdown
from rules import SEVERITY_ORDER
from scanner import scan_code


MAX_PAYLOAD_BYTES = 512 * 1024


class handler(BaseHTTPRequestHandler):
    """HTTP request handler invoked by Vercel's Python runtime."""

    def _send_cors_headers(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")

    def _send_json(self, status_code: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self._send_cors_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self) -> None:
        """Respond to CORS preflight checks."""
        self.send_response(204)
        self._send_cors_headers()
        self.end_headers()

    def do_GET(self) -> None:
        """Reject GET requests on the scan endpoint with method guidance."""
        self._send_json(
            405,
            {"error": "Method not allowed. Send a POST request with JSON {'code', 'filename'}."},
        )

    def do_POST(self) -> None:
        """Run static analysis on submitted source text and return JSON scan results."""
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "Invalid Content-Length header."})
            return

        if content_length <= 0:
            self._send_json(400, {"error": "Request body must not be empty."})
            return

        if content_length > MAX_PAYLOAD_BYTES:
            self._send_json(413, {"error": "Payload exceeds maximum allowed size of 512 KB."})
            return

        raw_body = self.rfile.read(content_length)
        try:
            data = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "Request body must be valid UTF-8 JSON."})
            return

        if not isinstance(data, dict):
            self._send_json(400, {"error": "JSON payload must be an object."})
            return

        code = data.get("code")
        filename = data.get("filename", "sample.py")
        min_severity = str(data.get("min_severity", "LOW")).upper()

        if not isinstance(code, str) or not code.strip():
            self._send_json(400, {"error": "Field 'code' must be a non-empty string."})
            return

        if not isinstance(filename, str) or not filename.strip():
            filename = "sample.py"

        if min_severity not in SEVERITY_ORDER:
            min_severity = "LOW"

        try:
            report = scan_code(code=code, filename=filename.strip(), min_severity=min_severity)
            report["markdown"] = to_markdown(report)
            self._send_json(200, report)
        except Exception as exc:
            self._send_json(500, {"error": f"Static scan failed: {exc}"})
