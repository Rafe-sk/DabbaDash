#!/usr/bin/env python3
"""
Unit Tests for tools/api_fuzzer.py (Day 10 Fuzzing Tool).
Tests scope guard, payload generation, and HTTP 500 vs clean exit code behavior
against an isolated local HTTP mock server.
"""

import json
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent.parent
FUZZER_SCRIPT = TOOLS_DIR / "api_fuzzer.py"

sys.path.insert(0, str(TOOLS_DIR))
import api_fuzzer  # noqa: E402


class MockHandler500(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'[]')

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        _ = self.rfile.read(length)
        if "/api/v1/login" in self.path:
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b"Unhandled TypeError")
        else:
            self.send_response(400)
            self.end_headers()
            self.wfile.write(b'{"error":"bad request"}')

    def do_PATCH(self):
        length = int(self.headers.get("Content-Length", 0))
        if length:
            _ = self.rfile.read(length)
        self.send_response(400)
        self.end_headers()
        self.wfile.write(b'{"error":"bad request"}')


class MockHandlerClean(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        self.send_response(404)
        self.end_headers()
        self.wfile.write(b'{"error":"not found"}')

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        if length:
            _ = self.rfile.read(length)
        self.send_response(400)
        self.end_headers()
        self.wfile.write(b'{"error":"bad request"}')

    def do_PATCH(self):
        length = int(self.headers.get("Content-Length", 0))
        if length:
            _ = self.rfile.read(length)
        self.send_response(400)
        self.end_headers()
        self.wfile.write(b'{"error":"bad request"}')


class TestApiFuzzer(unittest.TestCase):
    def test_scope_guard_blocks_external_host(self):
        proc = subprocess.run(
            [sys.executable, str(FUZZER_SCRIPT), "--target", "https://example.com"],
            capture_output=True, text=True
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("CRITICAL SCOPE GUARD VIOLATION", proc.stderr)

    def test_payload_generator_covers_all_four_dimensions(self):
        payloads = api_fuzzer.generate_fuzz_payloads()
        for key in ["wrong_types", "huge_strings", "negative_numbers", "missing_fields"]:
            self.assertIn(key, payloads)
            self.assertGreater(len(payloads[key]), 0)

    def test_fuzzer_exits_1_on_500_error(self):
        server = HTTPServer(("127.0.0.1", 0), MockHandler500)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                out_json = Path(tmp) / "fuzzer.json"
                proc = subprocess.run(
                    [sys.executable, str(FUZZER_SCRIPT), "--target", f"http://127.0.0.1:{port}", "--output", str(out_json)],
                    capture_output=True, text=True
                )
                self.assertEqual(proc.returncode, 1)
                report = json.loads(out_json.read_text(encoding="utf-8"))
                self.assertEqual(report["summary"]["result"], "FAIL")
                self.assertGreater(report["summary"]["findings_count"], 0)
                self.assertEqual(report["findings"][0]["status_code"], 500)
        finally:
            server.shutdown()
            server.server_close()

    def test_fuzzer_exits_0_when_clean(self):
        server = HTTPServer(("127.0.0.1", 0), MockHandlerClean)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                out_json = Path(tmp) / "fuzzer.json"
                proc = subprocess.run(
                    [sys.executable, str(FUZZER_SCRIPT), "--target", f"http://127.0.0.1:{port}", "--output", str(out_json)],
                    capture_output=True, text=True
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                report = json.loads(out_json.read_text(encoding="utf-8"))
                self.assertEqual(report["summary"]["result"], "PASS")
                self.assertEqual(report["summary"]["findings_count"], 0)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
