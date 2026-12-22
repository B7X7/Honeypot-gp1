# tests/test_scoring.py
# Fixed event sequences -> expected scores (Table 4 of the GP1 report).
# Run:  python -m unittest discover tests

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import blocker
import config
import database
import scoring


def events(*types):
    return [{"event_type": t} for t in types]


class ScoringTests(unittest.TestCase):
    def test_scan_only(self):
        self.assertEqual(scoring.calculate_score(events("port_scan"))[0], 10)

    def test_four_failed_logins_not_enough(self):
        self.assertEqual(scoring.calculate_score(events(*["login_failed"] * 4))[0], 0)

    def test_five_failed_logins(self):
        self.assertEqual(scoring.calculate_score(events(*["login_failed"] * 5))[0], 20)

    def test_report_example_reaches_70(self):
        # "a scan followed by password guessing and a used fake credential reaches 70"
        seq = events("port_scan", *["login_failed"] * 5, "fake_credential")
        self.assertEqual(scoring.calculate_score(seq)[0], 70)

    def test_cap_at_100(self):
        seq = events("port_scan", *["login_failed"] * 5, "admin_page", "fake_credential", "honeytoken")
        self.assertEqual(scoring.calculate_score(seq)[0], 100)

    def test_repeated_scan_counts_once(self):
        self.assertEqual(scoring.calculate_score(events("port_scan", "port_scan"))[0], 10)


class BlockerTests(unittest.TestCase):
    def setUp(self):
        config.DB_FILE = "test_dotdecoy.db"
        database.init_db()
        database.clear_all()

    def tearDown(self):
        os.remove("test_dotdecoy.db")

    def test_below_threshold_not_blocked(self):
        database.add_event("203.0.113.5", "ftp", "port_scan")
        self.assertFalse(blocker.check_and_block("203.0.113.5"))
        self.assertFalse(database.is_blocked("203.0.113.5"))

    def test_threshold_blocks_once(self):
        ip = "203.0.113.10"
        database.add_event(ip, "ftp", "port_scan")
        for _ in range(5):
            database.add_event(ip, "ftp", "login_failed")
        database.add_event(ip, "ftp", "fake_credential")
        self.assertTrue(blocker.check_and_block(ip))
        self.assertFalse(blocker.check_and_block(ip))  # no duplicate block
        self.assertEqual(database.get_blocks()[0]["command"], blocker.block_command(ip))
        self.assertIn(ip, blocker.block_command(ip))

    def test_unblock(self):
        ip = "203.0.113.11"
        database.add_event(ip, "http", "honeytoken")
        database.add_event(ip, "http", "fake_credential")
        blocker.check_and_block(ip)
        self.assertTrue(blocker.unblock(ip))
        self.assertFalse(database.is_blocked(ip))

    def test_bad_ip_rejected(self):
        with self.assertRaises(ValueError):
            blocker.check_and_block("1.2.3.4; rm -rf /")


if __name__ == "__main__":
    unittest.main()
