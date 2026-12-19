import sys
import unittest
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import analyzer  # noqa: E402


class TestAnalyzer(unittest.TestCase):
    def setUp(self):
        with open(ROOT / "samples" / "auth.log", encoding="utf-8") as fh:
            self.stats = analyzer.parse(fh, year=2026)

    def test_parses_all_ips(self):
        self.assertEqual(set(self.stats), {"203.0.113.45", "198.51.100.7", "192.0.2.10"})

    def test_flags_attackers_not_normal_user(self):
        ips = {f["ip"] for f in analyzer.analyze(self.stats, threshold=5, window_min=10)}
        self.assertEqual(ips, {"203.0.113.45", "198.51.100.7"})

    def test_success_after_attack_is_critical(self):
        findings = analyzer.analyze(self.stats, threshold=5, window_min=10)
        top = findings[0]
        self.assertEqual(top["ip"], "198.51.100.7")
        self.assertEqual(top["severity"], "CRITICAL")
        self.assertEqual(top["successful_login_after_attack"], ["ubuntu"])

    def test_max_burst_window(self):
        t0 = datetime(2026, 1, 1)
        times = [t0, t0 + timedelta(minutes=1), t0 + timedelta(minutes=2), t0 + timedelta(minutes=30)]
        self.assertEqual(analyzer.max_burst(times, timedelta(minutes=5)), 3)

    def test_invalid_user_line(self):
        line = "Dec 18 02:01:00 host sshd[1]: Failed password for invalid user bob from 10.0.0.1 port 1 ssh2"
        s = analyzer.parse([line], year=2026)
        self.assertEqual(s["10.0.0.1"].users["bob"], 1)


if __name__ == "__main__":
    unittest.main()
