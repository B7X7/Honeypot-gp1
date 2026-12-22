# tests/test_honeytoken.py
# UT-08: the honeytoken endpoint records a valid trigger once with time and source, and ignores unknown tokens.
# Run:  python -m unittest discover tests

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.chdir(os.path.join(os.path.dirname(__file__), ".."))   # app.py serves the static folder from here

from fastapi import HTTPException

import app
import config
import database


class FakeRequest:
    """Just the two things the endpoint reads from a real request."""
    def __init__(self, ip):
        self.client = type("Client", (), {"host": ip})()
        self.headers = {"user-agent": "Microsoft Word"}


class HoneytokenTests(unittest.TestCase):
    def setUp(self):
        config.DB_FILE = "test_honeytoken.db"
        database.init_db()
        database.clear_all()

    def tearDown(self):
        os.remove("test_honeytoken.db")

    def test_valid_token_is_recorded_once(self):
        app.honeytoken("backup-docx", FakeRequest("127.0.0.50"))
        app.honeytoken("backup-docx", FakeRequest("127.0.0.50"))     # same file opened again right away
        events = database.get_events()
        self.assertEqual(len(events), 1)
        self.assertEqual((events[0]["src_ip"], events[0]["event_type"]), ("127.0.0.50", "honeytoken"))
        self.assertTrue(events[0]["time"])

    def test_other_ip_is_a_new_trigger(self):
        app.honeytoken("backup-docx", FakeRequest("127.0.0.50"))
        app.honeytoken("backup-docx", FakeRequest("127.0.0.51"))
        self.assertEqual(len(database.get_events()), 2)

    def test_unknown_token_is_ignored(self):
        with self.assertRaises(HTTPException):
            app.honeytoken("no-such-token", FakeRequest("127.0.0.50"))
        self.assertEqual(database.get_events(), [])


if __name__ == "__main__":
    unittest.main()
