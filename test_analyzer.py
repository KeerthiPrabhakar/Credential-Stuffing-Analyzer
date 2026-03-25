import unittest

from analyzer import CredentialStuffingAnalyzer
from dummy_data import generate_login_logs


class DummyDataTests(unittest.TestCase):
    def test_generator_returns_requested_count(self):
        for n in (10, 100, 500):
            with self.subTest(n=n):
                self.assertEqual(len(generate_login_logs(n)), n)

    def test_log_ids_are_unique(self):
        logs = generate_login_logs(400)
        log_ids = [log["log_id"] for log in logs]
        self.assertEqual(len(log_ids), len(set(log_ids)))

    def test_ato_records_include_failure_burst_before_success(self):
        logs = generate_login_logs(800)
        groups = {}
        for log in logs:
            if log["attack_type"] == "account_takeover":
                groups.setdefault(log["email"], []).append(log)

        self.assertTrue(groups, "expected at least one synthetic ATO sequence")
        self.assertTrue(
            any(
                len(records) >= 5
                and sorted(records, key=lambda rec: rec["timestamp"])[-1]["success"]
                and all(not rec["success"] for rec in sorted(records, key=lambda rec: rec["timestamp"])[:-1])
                for records in groups.values()
            )
        )


class AnalyzerTests(unittest.TestCase):
    def test_ip_risk_score_includes_ip_diversity_factor(self):
        logs = [
            {"timestamp": "2026-01-01T00:00:00Z", "ip": "1.1.1.1", "email": "a@x.io", "success": False, "country": "RU", "mfa_used": False},
            {"timestamp": "2026-01-01T00:01:00Z", "ip": "1.1.1.1", "email": "b@x.io", "success": False, "country": "RU", "mfa_used": False},
            {"timestamp": "2026-01-01T00:01:30Z", "ip": "1.1.1.1", "email": "a@x.io", "success": False, "country": "RU", "mfa_used": False},
            {"timestamp": "2026-01-01T00:02:00Z", "ip": "2.2.2.2", "email": "a@x.io", "success": False, "country": "RU", "mfa_used": False},
            {"timestamp": "2026-01-01T00:03:00Z", "ip": "3.3.3.3", "email": "b@x.io", "success": False, "country": "RU", "mfa_used": False},
        ]
        board = CredentialStuffingAnalyzer(logs).ip_risk_scoreboard(top_n=10)
        entry = next(item for item in board if item["ip"] == "1.1.1.1")
        self.assertIn("ip_diversity", entry["factors"])
        self.assertGreater(entry["factors"]["ip_diversity"], 0)


if __name__ == "__main__":
    unittest.main()
