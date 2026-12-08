"""Unit tests for SentinelTrap AI threat detection and storage."""

import os
import tempfile
import unittest

from src.detector import analyze_heuristics, score_to_threat
from src.storage import (
    block_ip,
    build_markdown_report,
    evaluate_auto_block,
    is_ip_blocked,
    load_attempts,
    load_blocklist,
    unblock_ip,
    write_event,
)


class TestDetectorAndStorage(unittest.TestCase):
    def test_sqli_detection_and_mitre(self):
        result = analyze_heuristics(
            username="admin' OR 1=1 --",
            password="password",
            user_agent="sqlmap/1.8.4",
            endpoint="admin_console",
            prior_ip_attempts=0,
        )
        self.assertIn(result["threat"], ("High", "Critical"))
        self.assertGreaterEqual(result["risk_score"], 75)
        self.assertTrue(any("T1190" in m for m in result["mitre_ids"]))
        self.assertTrue(any("T1595" in m for m in result["mitre_ids"]))

    def test_command_injection_critical(self):
        result = analyze_heuristics(
            username="root",
            password="; cat /etc/passwd && whoami",
            user_agent="curl/8.7.1",
            endpoint="ssh_terminal",
            prior_ip_attempts=2,
        )
        self.assertEqual(result["threat"], "Critical")
        self.assertGreaterEqual(result["risk_score"], 80)
        self.assertTrue(any("T1059" in m for m in result["mitre_ids"]))

    def test_score_to_threat_boundaries(self):
        self.assertEqual(score_to_threat(10), "Low")
        self.assertEqual(score_to_threat(30), "Medium")
        self.assertEqual(score_to_threat(55), "High")
        self.assertEqual(score_to_threat(80), "Critical")

    def test_storage_and_blocklist_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = os.path.join(tmpdir, "honeypot.jsonl")
            block_path = os.path.join(tmpdir, "blocklist.json")

            write_event(
                {
                    "type": "login_attempt",
                    "endpoint": "admin_console",
                    "ip": "203.0.113.10",
                    "username": "root",
                    "threat": "Critical",
                    "risk_score": 90,
                    "attack_type": "Command Injection",
                },
                log_path=log_path,
            )

            df = load_attempts(log_path=log_path)
            self.assertEqual(len(df), 1)
            self.assertEqual(df.iloc[0]["ip"], "203.0.113.10")

            blocked = evaluate_auto_block("203.0.113.10", "Critical", log_path=log_path, blocklist_path=block_path)
            self.assertTrue(blocked)
            self.assertTrue(is_ip_blocked("203.0.113.10", blocklist_path=block_path))

            report = build_markdown_report(df, load_blocklist(block_path))
            self.assertIn("SentinelTrap AI", report)
            self.assertIn("203.0.113.10", report)

            unblock_ip("203.0.113.10", blocklist_path=block_path)
            self.assertFalse(is_ip_blocked("203.0.113.10", blocklist_path=block_path))

            block_ip("198.51.100.2", "Manual test", blocklist_path=block_path)
            self.assertTrue(is_ip_blocked("198.51.100.2", blocklist_path=block_path))


if __name__ == "__main__":
    unittest.main()
