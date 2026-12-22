# config.py
# All the settings of DotDecoy (live version) in one place.

import sys

# The dashboard only listens on the local machine (never 0.0.0.0).
HOST = "127.0.0.1"
PORT = 8000

# SQLite database file (created automatically on first run).
DB_FILE = "dotdecoy.db"

# ---------- OpenCanary ----------
# The wizard writes this file; OpenCanary reads it from the project folder.
CANARY_CONF = "opencanary.conf"
# OpenCanary writes one JSON line per event to this file (set in the logger section of the config).
CANARY_LOG = "opencanary.log"
# Output of the OpenCanary process itself (start-up messages and errors).
CANARY_OUTPUT = "opencanary_process.txt"
# Start OpenCanary automatically when app.py starts.
CANARY_AUTOSTART = True
# How often the collector reads new lines from the log (seconds).
COLLECT_EVERY = 1

# ---------- Port scan detection ----------
# OpenCanary's own portscan module needs Linux iptables, so on Windows DotDecoy
# detects scans itself: plain connections (no login, no web request) from one
# source to this many different decoy ports within the time window = port scan.
SCAN_MIN_PORTS = 2
SCAN_WINDOW_SECONDS = 60

# ---------- Risk scoring (Table 4 of the GP1 report) ----------
# Each rule adds its points once per source address.
RULE_POINTS = {
    "port_scan": 10,         # Port or service scan
    "failed_logins": 20,     # Repeated failed logins (5 or more)
    "admin_page": 15,        # Access to a decoy admin page
    "fake_credential": 40,   # Fake credential used
    "honeytoken": 50,        # Honeytoken opened
}
FAILED_LOGIN_LIMIT = 5
BLOCK_THRESHOLD = 70
MAX_SCORE = 100

# ---------- Blocking ----------
# Dry-run: the firewall command is built and shown, never executed.
DRY_RUN = True
# The command style follows the machine that runs the decoy.
FIREWALL = "windows" if sys.platform.startswith("win") else "iptables"

# ---------- Deception data ----------
# Planted fake credentials. A login with one of these means the attacker found them inside the decoy.
FAKE_CREDENTIALS = [
    ("backup_admin", "Winter2024!"),
    ("db_service", "S3rv1ce#Pass"),
]

# Honeytoken ids planted in bait files (baits.py). Opening /t/<id> records the request.
HONEYTOKENS = {
    "backup-docx": "backup.docx bait file",
    "passwords-html": "passwords.html bait file",
}
# Bait files call this address when opened. The dashboard is on 127.0.0.1, so the
# files report back when they are opened on this machine (the lab test client).
CALLBACK_BASE = f"http://{HOST}:{PORT}"
# Word or a browser may fetch the same link twice when a file opens once:
# requests for the same token from the same IP within this many seconds count as one trigger.
HONEYTOKEN_REPEAT_SECONDS = 10
# The web decoy's folder (OpenCanary NAS skin + bait files), made by baits.py.
BAIT_FOLDER = "decoy_web"
