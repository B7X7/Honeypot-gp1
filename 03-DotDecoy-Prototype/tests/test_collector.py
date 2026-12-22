# tests/test_collector.py
# The collector reads OpenCanary log lines and turns them into events.
# The sample lines below were written by the real OpenCanary 0.9.10 on this machine.
# Run:  python -m unittest discover tests

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import collector
import config
import database

BOOT = {"dst_host": "", "dst_port": -1, "local_time_adjusted": "2026-12-12 22:46:21.366021",
        "logdata": {"msg": {"logdata": "Canary running!!!"}}, "logtype": 1001, "src_host": "", "src_port": -1}


def record(logtype, src, port, logdata=None, second=0):
    return {"dst_host": "127.0.0.1", "dst_port": port, "local_time": "2026-12-12 19:50:00.000000",
            "local_time_adjusted": f"2026-12-12 22:50:{second:02d}.000000", "logdata": logdata or {},
            "logtype": logtype, "node_id": "dotdecoy-lab-1", "src_host": src, "src_port": 50000}


class CollectorTests(unittest.TestCase):
    def setUp(self):
        config.DB_FILE = "test_collector.db"
        config.CANARY_LOG = "test_opencanary.log"
        config.CANARY_OUTPUT = "test_process.txt"
        database.init_db()
        database.clear_all()
        open(config.CANARY_LOG, "w").close()
        open(config.CANARY_OUTPUT, "w").close()
        collector.skip_existing()      # both checkpoints at 0 (files are empty)

    def tearDown(self):
        os.remove("test_collector.db")
        os.remove("test_opencanary.log")
        os.remove("test_process.txt")

    def write(self, *records):
        with open(config.CANARY_LOG, "a", encoding="utf-8") as f:
            for r in records:
                f.write(json.dumps(r) + "\n")

    def types(self):
        return [e["event_type"] for e in reversed(database.get_events())]

    def test_boot_messages_are_skipped(self):
        self.write(BOOT)
        self.assertEqual(collector.collect_once(), 0)

    def test_ftp_wrong_password_and_fake_credential(self):
        self.write(record(2000, "127.0.0.11", 21, {"USERNAME": "admin", "PASSWORD": "guess1"}),
                   record(2000, "127.0.0.11", 21, {"USERNAME": "backup_admin", "PASSWORD": "Winter2024!"}))
        collector.collect_once()
        self.assertEqual(self.types(), ["login_failed", "fake_credential"])

    def test_http_page_is_admin_page(self):
        self.write(record(3000, "127.0.0.12", 80, {"PATH": "/index.html", "SKIN": "nasLogin"}))
        collector.collect_once()
        self.assertEqual(self.types(), ["admin_page"])

    def test_two_ports_make_a_port_scan(self):
        self.write(record(9003, "127.0.0.10", 3306, second=1), record(6002, "127.0.0.10", 23, second=2))
        collector.collect_once()
        self.assertEqual(self.types(), ["connection", "connection", "port_scan"])
        scan = database.get_events()[0]
        self.assertEqual(scan["origin"], "dotdecoy")

    def test_one_port_is_not_a_scan(self):
        self.write(record(9003, "127.0.0.10", 3306, second=1), record(9003, "127.0.0.10", 3306, second=2))
        collector.collect_once()
        self.assertNotIn("port_scan", self.types())

    def test_no_duplicates_after_second_read(self):
        self.write(record(3000, "127.0.0.12", 80))
        collector.collect_once()
        collector.collect_once()
        self.assertEqual(len(database.get_events()), 1)
        self.write(record(3000, "127.0.0.12", 80))
        collector.collect_once()
        self.assertEqual(len(database.get_events()), 2)

    def test_reference_points_to_log_line(self):
        self.write(BOOT, record(3000, "127.0.0.12", 80))
        collector.collect_once()
        self.assertEqual(database.get_events()[0]["ref"], "test_opencanary.log line 2")

    def test_full_sequence_is_blocked(self):
        ip = "127.0.0.23"
        self.write(record(9003, ip, 3306, second=1), record(6002, ip, 23, second=2))
        for i in range(5):
            self.write(record(2000, ip, 21, {"USERNAME": "admin", "PASSWORD": f"g{i}"}, second=3 + i))
        self.write(record(2000, ip, 21, {"USERNAME": "backup_admin", "PASSWORD": "Winter2024!"}, second=9))
        collector.collect_once()
        self.assertTrue(database.is_blocked(ip))

    def test_broken_line_is_counted_and_skipped(self):
        with open(config.CANARY_LOG, "a", encoding="utf-8") as f:
            f.write("{this is not json\n")
        self.write(record(3000, "127.0.0.12", 80))
        self.assertEqual(collector.collect_once(), 1)
        self.assertEqual(database.get_state("bad_lines"), "1")

    def test_bait_download_from_web_access_line(self):
        # Real line format written by the OpenCanary web decoy (Twisted access log).
        lines = [
            '2026-12-12T23:31:49+0300 [twisted.python.log#info] "127.0.0.40" - - [12/Dec/2026:20:31:49 +0000] '
            '"GET /backup/backup.docx HTTP/1.1" 200 1619 "-" "Mozilla/5.0"',
            '2026-12-12T23:31:50+0300 [twisted.python.log#info] "127.0.0.40" - - [12/Dec/2026:20:31:50 +0000] '
            '"GET /robots.txt HTTP/1.1" 200 35 "-" "Mozilla/5.0"',
            '2026-12-12T23:31:51+0300 [-] some other start-up message',
        ]
        with open(config.CANARY_OUTPUT, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        self.assertEqual(collector.collect_once(), 1)
        event = database.get_events()[0]
        self.assertEqual((event["event_type"], event["src_ip"], event["time"]),
                         ("bait_download", "127.0.0.40", "2026-12-12 23:31:49"))
        self.assertEqual(event["ref"], "test_process.txt line 1")


if __name__ == "__main__":
    unittest.main()
