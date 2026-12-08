"""Automated unit tests for VulnScan-StaticAudit engine, CLI, grading, and reporting."""

import json
import tempfile
import unittest
from pathlib import Path

from cli import main as cli_main
from reporter import to_json, to_markdown
from scanner import scan_code, scan_paths, shannon_entropy


class TestASTDetection(unittest.TestCase):
    """Verify Python AST rules and ensure safe patterns do not false-positive."""

    def test_detects_eval_and_exec_with_exact_lines(self) -> None:
        code = "x = 1\ny = eval(user_input)\nexec(payload)\n"
        report = scan_code(code, filename="app.py")
        hits = [f for f in report["findings"] if f["rule_id"] == "VULN-001"]
        self.assertEqual(len(hits), 2)
        self.assertEqual([h["line"] for h in hits], [2, 3])
        self.assertEqual(hits[0]["cwe_id"], "CWE-95")

    def test_detects_command_injection_and_allows_safe_subprocess(self) -> None:
        code = (
            "import os\n"
            "import subprocess\n"
            "os.system('whoami')\n"
            "subprocess.run('ls -la', shell=True)\n"
            "subprocess.run(['ls', '-la'], shell=False)\n"
        )
        report = scan_code(code, filename="cmd.py")
        hits = [f for f in report["findings"] if f["rule_id"] == "VULN-002"]
        self.assertEqual(len(hits), 2)
        self.assertEqual([h["line"] for h in hits], [3, 4])

    def test_detects_insecure_deserialization_and_allows_safe_yaml(self) -> None:
        code = (
            "import pickle\n"
            "import yaml\n"
            "obj = pickle.loads(data)\n"
            "doc = yaml.load(raw)\n"
            "safe_doc = yaml.safe_load(raw)\n"
            "safe_loader_doc = yaml.load(raw, Loader=yaml.SafeLoader)\n"
        )
        report = scan_code(code, filename="deser.py")
        hits = [f for f in report["findings"] if f["rule_id"] == "VULN-003"]
        self.assertEqual(len(hits), 2)
        self.assertEqual([h["line"] for h in hits], [3, 4])

    def test_detects_weak_hashes_and_allows_sha256(self) -> None:
        code = (
            "import hashlib\n"
            "a = hashlib.md5(b'abc')\n"
            "b = hashlib.new('sha1', b'abc')\n"
            "c = hashlib.sha256(b'abc')\n"
        )
        report = scan_code(code, filename="crypto.py")
        hits = [f for f in report["findings"] if f["rule_id"] == "VULN-009"]
        self.assertEqual(len(hits), 2)
        self.assertEqual([h["line"] for h in hits], [2, 3])

    def test_detects_sql_formatting_variants_and_allows_parameterized(self) -> None:
        code = (
            "def run_queries(cursor, uid):\n"
            "    q1 = f'SELECT * FROM users WHERE id = {uid}'\n"
            "    cursor.execute('SELECT * FROM users WHERE id = %s' % uid)\n"
            "    cursor.execute('SELECT * FROM users WHERE id = {}'.format(uid))\n"
            "    cursor.execute('SELECT * FROM users WHERE id = ?', (uid,))\n"
        )
        report = scan_code(code, filename="db.py")
        hits = [f for f in report["findings"] if f["rule_id"] == "VULN-004"]
        self.assertEqual(len(hits), 3)
        self.assertEqual([h["line"] for h in hits], [2, 3, 4])

    def test_detects_hardcoded_password_assignment(self) -> None:
        code = (
            "import os\n"
            "DB_PASSWORD = 'SuperSecretPassword123'\n"
            "SAFE_PASSWORD = os.environ.get('DB_PASSWORD')\n"
        )
        report = scan_code(code, filename="auth.py")
        hits = [f for f in report["findings"] if f["rule_id"] == "VULN-007"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["line"], 2)


class TestEntropyAndSecretDetection(unittest.TestCase):
    """Verify Shannon entropy calculations and credential signature rules."""

    def test_shannon_entropy_distinguishes_random_and_repetitive_strings(self) -> None:
        low_entropy = shannon_entropy("aaaaaaaaaaaaaaaaaaaa")
        high_entropy = shannon_entropy("Q9xK4mP8rT2vW7yZ1aB5cD8eF3gH6jK9")
        self.assertEqual(low_entropy, 0.0)
        self.assertGreater(high_entropy, 4.0)

    def test_detects_cloud_tokens_private_keys_and_env_entropy(self) -> None:
        env_content = (
            "APP_ENV=production\n"
            "AWS_ACCESS_KEY_ID=sample_stripe_demo_token_000"
            "GITHUB_TOKEN=sample_stripe_demo_token_000"
            "CUSTOM_SIGNING_BLOB=sample_stripe_demo_token_000"
            "KEY_HEADER=-----sample_stripe_demo_token_000"
            "PUBLIC_URL=https://example.com/assets/logo.png\n"
        )
        report = scan_code(env_content, filename=".env")
        rule_ids = {f["rule_id"] for f in report["findings"]}
        self.assertIn("VULN-005", rule_ids)
        self.assertIn("VULN-006", rule_ids)
        self.assertIn("VULN-008", rule_ids)
        lines = {f["line"] for f in report["findings"]}
        self.assertNotIn(1, lines)
        self.assertNotIn(6, lines)


class TestGradingAndReporting(unittest.TestCase):
    """Verify security grading, report serialization, and CLI exit codes."""

    def test_clean_code_receives_grade_a_and_zero_risk(self) -> None:
        clean_code = (
            "import hashlib\n"
            "def digest(val: bytes) -> str:\n"
            "    return hashlib.sha256(val).hexdigest()\n"
        )
        report = scan_code(clean_code, filename="clean.py")
        self.assertEqual(report["summary"]["grade"], "A")
        self.assertEqual(report["summary"]["risk_score"], 0)
        self.assertEqual(report["summary"]["status"], "PASS")
        self.assertEqual(report["summary"]["total_findings"], 0)

    def test_high_risk_code_receives_grade_f_and_markdown_output(self) -> None:
        vuln_code = (
            "import os, pickle, yaml\n"
            "eval(input())\n"
            "os.system('rm -rf /tmp/x')\n"
            "pickle.loads(b'x')\n"
            "yaml.load('a: 1')\n"
        )
        report = scan_code(vuln_code, filename="risk.py")
        self.assertEqual(report["summary"]["grade"], "F")
        self.assertGreaterEqual(report["summary"]["risk_score"], 70)

        json_text = to_json(report)
        parsed = json.loads(json_text)
        self.assertEqual(parsed["tool"], "VulnScan-StaticAudit")
        self.assertEqual(len(parsed["findings"]), 4)

        md_text = to_markdown(report)
        self.assertIn("# VulnScan-StaticAudit Security Report", md_text)
        self.assertIn("CWE-95", md_text)

    def test_cli_exit_codes_and_report_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            vuln_file = tmp / "bad.py"
            vuln_file.write_text("eval('1+1')\n", encoding="utf-8")
            clean_file = tmp / "good.py"
            clean_file.write_text("x = 1 + 1\n", encoding="utf-8")
            json_out = tmp / "out.json"
            md_out = tmp / "out.md"

            exit_fail = cli_main(
                [
                    str(vuln_file),
                    "--fail-on-high",
                    "--no-color",
                    "--json-out",
                    str(json_out),
                    "--md-out",
                    str(md_out),
                ]
            )
            self.assertEqual(exit_fail, 1)
            self.assertTrue(json_out.exists())
            self.assertTrue(md_out.exists())

            exit_pass = cli_main([str(clean_file), "--fail-on-high", "--no-color"])
            self.assertEqual(exit_pass, 0)

            exit_missing = cli_main([str(tmp / "missing.py"), "--no-color"])
            self.assertEqual(exit_missing, 2)

    def test_scan_paths_on_sample_targets_directory(self) -> None:
        sample_dir = Path(__file__).resolve().parent / "sample_targets"
        report = scan_paths([str(sample_dir)])
        self.assertGreaterEqual(report["summary"]["files_scanned"], 2)
        self.assertGreaterEqual(report["summary"]["total_findings"], 10)
        self.assertEqual(report["summary"]["grade"], "F")


if __name__ == "__main__":
    unittest.main()
