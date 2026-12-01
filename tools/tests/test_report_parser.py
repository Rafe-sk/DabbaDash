#!/usr/bin/env python3
"""
Unit & Regression Tests for tools/report_parser.py and tools/trend.py.
"""

import csv
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent.parent
PARSER_SCRIPT = TOOLS_DIR / "report_parser.py"
TREND_SCRIPT = TOOLS_DIR / "trend.py"


class TestReportParserAndTrend(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmpdir.name)

    def tearDown(self):
        self.tmpdir.cleanup()

    def _write_json(self, name: str, data) -> Path:
        p = self.tmp / name
        with open(p, "w", encoding="utf-8") as f:
            json.dump(data, f)
        return p

    def _clean_reports(self):
        b = self._write_json("bandit.json", {"metrics": {}, "results": []})
        s = self._write_json("semgrep.json", {"version": "1.186.0", "results": []})
        p = self._write_json("pip-audit.json", {"dependencies": [{"name": "flask", "version": "3.1.3", "vulns": []}]})
        g = self._write_json("gitleaks.json", [])
        z = self._write_json("zap.json", {"site": [{"@name": "http://127.0.0.1:5050", "alerts": []}]})
        f = self._write_json("api_fuzzer.json", {"tool": "DabbaDash API Fuzzer", "findings": []})
        return [str(b), str(s), str(p), str(g), str(z), str(f)]

    def test_01_all_clean_reports_exit_0(self):
        files = self._clean_reports()
        plan_csv = self.tmp / "plan.csv"
        proc = subprocess.run(
            [sys.executable, str(PARSER_SCRIPT), *files, "--fail-on", "P1", "--output-csv", str(plan_csv)],
            capture_output=True, text=True
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("[SECURITY GATE PASSED]", proc.stdout)
        self.assertTrue(plan_csv.is_file())

    def test_02_semgrep_p1_finding_triggers_exit_1(self):
        files = self._clean_reports()
        # Inject custom Semgrep ERROR (P1)
        self._write_json("semgrep.json", {
            "version": "1.186.0",
            "results": [{
                "check_id": "jinja2-unescaped-user-input",
                "path": "app.py",
                "start": {"line": 99},
                "extra": {
                    "severity": "ERROR",
                    "message": "Unescaped user input rendered via Jinja2 template engine.",
                    "metadata": {"cwe": ["CWE-79: XSS"], "confidence": "HIGH"},
                    "lines": "return render_template_string(template, name=user_input)"
                }
            }]
        })
        plan_csv = self.tmp / "plan.csv"
        proc = subprocess.run(
            [sys.executable, str(PARSER_SCRIPT), *files, "--fail-on", "P1", "--output-csv", str(plan_csv)],
            capture_output=True, text=True
        )
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("[SECURITY GATE FAILED]", proc.stdout)
        self.assertIn("Priority 1 (P1)    : 1", proc.stdout)

    def test_03_gitleaks_redaction_and_p1(self):
        files = self._clean_reports()
        fake_secret = "SECRET_TOKEN_VALUE_XYZ12345"
        self._write_json("gitleaks.json", [{
            "RuleID": "generic-api-key",
            "File": "app.py",
            "StartLine": 42,
            "Secret": fake_secret,
            "Match": f"API_KEY='{fake_secret}'"
        }])
        plan_csv = self.tmp / "plan.csv"
        proc = subprocess.run(
            [sys.executable, str(PARSER_SCRIPT), *files, "--fail-on", "P1", "--output-csv", str(plan_csv)],
            capture_output=True, text=True
        )
        self.assertEqual(proc.returncode, 1)
        csv_text = plan_csv.read_text(encoding="utf-8")
        self.assertNotIn(fake_secret, csv_text)
        self.assertIn("Gitleaks", csv_text)

    def test_04_pip_audit_and_api_fuzzer_parsed(self):
        files = self._clean_reports()
        self._write_json("pip-audit.json", {
            "dependencies": [{"name": "werkzeug", "version": "1.0.0", "vulns": [{"id": "CVE-2023-9999", "fix_versions": ["3.0.0"], "description": "RCE"}]}]
        })
        self._write_json("api_fuzzer.json", {
            "tool": "DabbaDash API Fuzzer",
            "findings": [{
                "endpoint": "API Login", "path": "/api/v1/login", "method": "POST",
                "category": "wrong_types", "test_name": "int_password", "status_code": 500,
                "response_snippet": "AttributeError"
            }]
        })
        plan_csv = self.tmp / "plan.csv"
        proc = subprocess.run(
            [sys.executable, str(PARSER_SCRIPT), *files, "--fail-on", "P1", "--output-csv", str(plan_csv)],
            capture_output=True, text=True
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("Priority 1 (P1)    : 2", proc.stdout)

    def test_05_deduplication_across_bandit_semgrep_zap(self):
        files = self._clean_reports()
        self._write_json("bandit.json", {
            "metrics": {},
            "results": [
                {"test_id": "B608", "issue_text": "SQL injection", "issue_cwe": {"id": 89}, "filename": "app.py", "line_number": 10, "issue_severity": "MEDIUM", "issue_confidence": "LOW", "code": "db.execute(q)"},
                {"test_id": "B608", "issue_text": "SQL injection", "issue_cwe": {"id": 89}, "filename": "app.py", "line_number": 20, "issue_severity": "MEDIUM", "issue_confidence": "LOW", "code": "db.execute(q2)"},
            ]
        })
        self._write_json("zap.json", {
            "site": [{"@name": "http://127.0.0.1:5050", "alerts": [{"alert": "SQL Injection", "riskdesc": "High (Medium)", "cweid": "89", "instances": [{"uri": "http://127.0.0.1:5050/login"}]}]}]
        })
        plan_csv = self.tmp / "plan.csv"
        proc = subprocess.run(
            [sys.executable, str(PARSER_SCRIPT), *files, "--fail-on", "P1", "--output-csv", str(plan_csv)],
            capture_output=True, text=True
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("Raw Findings Total : 3", proc.stdout)
        self.assertIn("De-duplicated Rows : 1", proc.stdout)

    def test_06_validation_missing_file_exit_2(self):
        plan_csv = self.tmp / "plan.csv"
        proc = subprocess.run(
            [sys.executable, str(PARSER_SCRIPT), str(self.tmp / "nonexistent.json"), "--output-csv", str(plan_csv)],
            capture_output=True, text=True
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("[VALIDATION ERROR]", proc.stderr)

    def test_07_validation_unrecognized_schema_exit_2(self):
        bad = self._write_json("unknown.json", {"foo": "bar"})
        plan_csv = self.tmp / "plan.csv"
        proc = subprocess.run(
            [sys.executable, str(PARSER_SCRIPT), str(bad), "--output-csv", str(plan_csv)],
            capture_output=True, text=True
        )
        self.assertEqual(proc.returncode, 2)

    def test_08_trend_appends_unique_7char_sha(self):
        plan_csv = self.tmp / "plan.csv"
        trend_csv = self.tmp / "trend.csv"
        with open(plan_csv, "w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["Finding_ID", "Priority", "Title"])
            writer.writerow(["1", "P1", "Test P1"])
            writer.writerow(["2", "P2", "Test P2"])

        proc1 = subprocess.run(
            [sys.executable, str(TREND_SCRIPT), "abcdef1234567890", str(plan_csv), str(trend_csv)],
            capture_output=True, text=True
        )
        self.assertEqual(proc1.returncode, 0, proc1.stderr)
        # Running again with same SHA updates cleanly without creating duplicate rows
        proc2 = subprocess.run(
            [sys.executable, str(TREND_SCRIPT), "abcdef1234567890", str(plan_csv), str(trend_csv)],
            capture_output=True, text=True
        )
        self.assertEqual(proc2.returncode, 0, proc2.stderr)

        with open(trend_csv, "r", encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["commit_sha"], "abcdef1")
        self.assertEqual(rows[0]["p1"], "1")
        self.assertEqual(rows[0]["p2"], "1")
        self.assertEqual(rows[0]["total"], "2")

    def test_09_trend_rejects_bad_headers(self):
        bad_plan = self.tmp / "bad_plan.csv"
        bad_plan.write_text("ColA,ColB\n1,2\n", encoding="utf-8")
        trend_csv = self.tmp / "trend.csv"
        proc = subprocess.run(
            [sys.executable, str(TREND_SCRIPT), "1234567", str(bad_plan), str(trend_csv)],
            capture_output=True, text=True
        )
        self.assertEqual(proc.returncode, 2)


if __name__ == "__main__":
    unittest.main()
