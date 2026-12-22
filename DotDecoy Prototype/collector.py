# collector.py
# Reads new lines from OpenCanary's log file (opencanary.log), turns each one
# into a DotDecoy event in SQLite, detects port scans, and updates risk/blocks.
#
# It remembers how far it has read (a checkpoint in the database), so no line
# is imported twice, even after a restart.
#
# Run once by hand:  python collector.py      (app.py runs it every second)

import json
import os
import re
from datetime import datetime, timedelta

import baits
import blocker
import config
import database

# OpenCanary logtype codes (from opencanary/logger.py) that DotDecoy uses.
LOGIN_TYPES = {
    2000: "ftp",      # FTP login attempt (username + password)
    3001: "http",     # HTTP login form posted
    4002: "ssh",      # SSH login attempt
    6001: "telnet",   # Telnet login attempt
    8001: "mysql",    # MySQL login attempt (password is not readable, only the username)
}
CONNECTION_TYPES = {
    2001: "ftp",      # FTP authentication started
    4000: "ssh",      # SSH new connection
    6002: "telnet",   # Telnet TCP connection
    9003: "mysql",    # MySQL TCP connection
}
HTTP_PAGE = 3000      # HTTP GET of the decoy (fake NAS login page)
SYSTEM_TYPES = range(1000, 1010)   # OpenCanary's own start-up and status messages


def normalize(record):
    """One OpenCanary JSON record -> (service, event_type, details), or None to skip it."""
    logtype = record.get("logtype")
    data = record.get("logdata") or {}
    if not record.get("src_host") or logtype in SYSTEM_TYPES:
        return None

    if logtype in LOGIN_TYPES:
        service = LOGIN_TYPES[logtype]
        user = str(data.get("USERNAME", ""))
        password = str(data.get("PASSWORD", ""))
        if service == "mysql":
            # MySQL sends a scrambled password, so the planted username alone is the signal.
            fake = user in [u for u, _ in config.FAKE_CREDENTIALS]
        else:
            fake = (user, password) in config.FAKE_CREDENTIALS
        if fake:
            return service, "fake_credential", f"planted credential used: {user}"
        return service, "login_failed", f"failed login for user: {user}"

    if logtype == HTTP_PAGE:
        return "http", "admin_page", f"opened decoy page {data.get('PATH', '/')}"

    if logtype in CONNECTION_TYPES:
        return CONNECTION_TYPES[logtype], "connection", "TCP connection to decoy"

    return "other", "other", f"OpenCanary logtype {logtype}"


def event_time(record):
    """OpenCanary's local_time_adjusted is the local time, e.g. '2026-12-12 22:46:21.364020'."""
    stamp = record.get("local_time_adjusted") or record.get("local_time") or ""
    return stamp[:19] if len(stamp) >= 19 else database.now()


def detect_scan(src_ip, at_time):
    """Plain connections to several decoy ports in a short time = port scan (Table 4: +10)."""
    since = (datetime.strptime(at_time, "%Y-%m-%d %H:%M:%S")
             - timedelta(seconds=config.SCAN_WINDOW_SECONDS)).strftime("%Y-%m-%d %H:%M:%S")
    connections = database.get_recent_connections(src_ip, since)
    ports = sorted({c["dst_port"] for c in connections})
    if len(ports) < config.SCAN_MIN_PORTS:
        return False
    if database.has_event_since(src_ip, "port_scan", since):
        return False   # already reported for this time window
    ids = ", ".join("#" + str(c["id"]) for c in connections)
    database.add_event(src_ip, "tcp", "port_scan",
                       f"connections to decoy ports {', '.join(map(str, ports))} "
                       f"within {config.SCAN_WINDOW_SECONDS} s",
                       origin="dotdecoy", time=at_time, ref="derived from events " + ids)
    return True


def handle(record, line_no):
    """Store one OpenCanary record. Returns True if it became an event."""
    result = normalize(record)
    if result is None:
        return False
    service, event_type, details = result
    src_ip = record["src_host"]
    when = event_time(record)
    database.add_event(src_ip, service, event_type, details, origin="opencanary", time=when,
                       dst_port=record.get("dst_port"), logtype=record.get("logtype"),
                       ref=f"{config.CANARY_LOG} line {line_no}")
    if event_type == "connection":
        detect_scan(src_ip, when)
    try:
        blocker.check_and_block(src_ip)
    except ValueError:
        pass   # not an IP address we can block
    return True


# The web decoy (Twisted) writes one access line per request into the OpenCanary process output, e.g.
# 2026-12-12T23:31:49+0300 [twisted.python.log#info] "127.0.0.1" - - [12/Dec/2026:20:31:49 +0000] "GET /backup/backup.docx HTTP/1.1" 200 1619 ...
ACCESS_LINE = re.compile(r'^(\S{19})\S*\s.*?"([0-9a-fA-F.:]+)" - - \[[^\]]*\] "(\w+) (\S+) [^"]*" (\d{3})')


def handle_access(line, line_no):
    """A download of a bait file from the web decoy -> 'bait_download' event (0 points, evidence only)."""
    match = ACCESS_LINE.match(line)
    if not match:
        return False
    stamp, src_ip, method, path, status = match.groups()
    names = [name for _token, name, _what in baits.BAIT_FILES]
    if method != "GET" or status != "200" or not path.startswith("/backup/") or path[8:] not in names:
        return False
    database.add_event(src_ip, "http", "bait_download", f"downloaded bait file {path[8:]} from the decoy",
                       origin="opencanary", time=stamp.replace("T", " "),
                       ref=f"{config.CANARY_OUTPUT} line {line_no}")
    return True


def read_new_lines(path, key):
    """Yield (line number, text) for every new complete line of a file.
    The checkpoint (byte offset + line number) is saved under '<key>_offset' and '<key>_line'."""
    if not os.path.exists(path):
        return
    offset = int(database.get_state(key + "_offset", 0))
    line_no = int(database.get_state(key + "_line", 0))
    if os.path.getsize(path) < offset:
        offset, line_no = 0, 0     # the file was deleted or replaced: start again
    with open(path, "rb") as f:
        f.seek(offset)
        for raw in f:
            if not raw.endswith(b"\n"):
                break              # line still being written: read it next time
            offset += len(raw)
            line_no += 1
            yield line_no, raw.decode("utf-8", errors="replace").strip()
    database.set_state(key + "_offset", offset)
    database.set_state(key + "_line", line_no)


def collect_once():
    """Read the new lines of opencanary.log and of the process output. Returns how many events were added."""
    added = 0
    bad = int(database.get_state("bad_lines", 0))
    for line_no, text in read_new_lines(config.CANARY_LOG, "log"):
        try:
            record = json.loads(text)
        except json.JSONDecodeError:
            bad += 1               # a broken line is counted and skipped; the rest continues
            continue
        if handle(record, line_no):
            added += 1
    database.set_state("bad_lines", bad)

    for line_no, text in read_new_lines(config.CANARY_OUTPUT, "web"):
        if handle_access(text, line_no):
            added += 1
    return added


def skip_existing():
    """Move both checkpoints to the end of their files (old lines will not be imported)."""
    for path, key in [(config.CANARY_LOG, "log"), (config.CANARY_OUTPUT, "web")]:
        size, lines = 0, 0
        if os.path.exists(path):
            size = os.path.getsize(path)
            with open(path, "rb") as f:
                lines = sum(1 for _ in f)
        database.set_state(key + "_offset", size)
        database.set_state(key + "_line", lines)
    database.set_state("bad_lines", 0)


def run_forever(stop_event):
    """Used by app.py in a background thread."""
    while not stop_event.is_set():
        try:
            collect_once()
        except Exception as error:   # keep the collector alive, but show the problem
            print("[collector] error:", error)
        stop_event.wait(config.COLLECT_EVERY)


if __name__ == "__main__":
    database.init_db()
    print("New events:", collect_once())
