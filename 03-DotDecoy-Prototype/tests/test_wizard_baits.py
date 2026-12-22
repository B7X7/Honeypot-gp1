# tests/test_wizard_baits.py
# UT-06: the setup wizard builds a valid OpenCanary config and rejects wrong answers with the field name.
# The bait files contain their honeytoken link and the planted credentials.
# Run:  python -m unittest discover tests

import os
import shutil
import sys
import unittest
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import baits
import config
import wizard


class WizardTests(unittest.TestCase):
    def test_each_environment_gives_its_module(self):
        for name, module in [("web", "http"), ("file", "ftp"), ("database", "mysql"), ("remote", "telnet")]:
            conf = wizard.build_config("lab", {name: 2000})
            self.assertTrue(conf[module + ".enabled"])
            self.assertEqual(conf[module + ".port"], 2000)
            self.assertEqual(conf["logger"]["kwargs"]["handlers"]["file"]["filename"], config.CANARY_LOG)

    def test_web_decoy_uses_the_bait_folder(self):
        conf = wizard.build_config("lab", {"web": 80})
        self.assertEqual(conf["http.skindir"], os.path.abspath(config.BAIT_FOLDER))

    def check_error(self, field, *args):
        with self.assertRaises(wizard.ConfigError) as caught:
            wizard.build_config(*args)
        self.assertEqual(caught.exception.field, field)

    def test_wrong_answers_name_the_field(self):
        self.check_error("decoys", "lab", {})
        self.check_error("database", "lab", {"web": 80, "database": 80})       # same port twice
        self.check_error("web", "lab", {"web": config.PORT})                  # dashboard port
        self.check_error("file", "lab", {"file": 70000})
        self.check_error("listen_addr", "lab", {"web": 80}, "not-an-ip")
        self.check_error("node_id", "", {"web": 80})


class BaitTests(unittest.TestCase):
    def setUp(self):
        self.old_folder = config.BAIT_FOLDER
        config.BAIT_FOLDER = "test_decoy_web"

    def tearDown(self):
        shutil.rmtree("test_decoy_web", ignore_errors=True)
        config.BAIT_FOLDER = self.old_folder

    def test_skin_has_login_page_and_baits(self):
        folder = baits.make_skin()
        self.assertTrue(os.path.exists(os.path.join(folder, "index.html")))       # OpenCanary NAS login page
        static = os.path.join(folder, "static")
        with open(os.path.join(static, "robots.txt")) as f:
            self.assertIn("Disallow: /backup/", f.read())

        with zipfile.ZipFile(os.path.join(static, "backup", "backup.docx")) as z:
            rels = z.read("word/_rels/document.xml.rels").decode()
            document = z.read("word/document.xml").decode()
        self.assertIn(baits.token_url("backup-docx"), rels)
        self.assertIn('TargetMode="External"', rels)
        self.assertIn(config.FAKE_CREDENTIALS[1][0], document)

        with open(os.path.join(static, "backup", "passwords.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn(baits.token_url("passwords-html"), page)
        self.assertIn(config.FAKE_CREDENTIALS[0][0], page)

    def test_every_bait_has_a_known_token(self):
        for token, _name, _what in baits.BAIT_FILES:
            self.assertIn(token, config.HONEYTOKENS)


if __name__ == "__main__":
    unittest.main()
