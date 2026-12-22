# attack_client.py
# Test client for the lab: makes REAL connections to the running OpenCanary decoy,
# so OpenCanary itself records the events (this replaces simulate.py).
#
# Every action can use its own source address. On Windows the whole 127.0.0.0/8
# range is local, so "attackers" 127.0.0.21, 127.0.0.22 ... are different sources
# without leaving this machine. The team can also attack with real tools
# (nmap, an FTP client, a browser) - those events are captured the same way.
#
# Examples:
#   python attack_client.py scenario                     (the 3-minute demo, 5 attackers)
#   python attack_client.py scan --src 127.0.0.30
#   python attack_client.py bruteforce --src 127.0.0.30 --count 6
#   python attack_client.py fakecred --src 127.0.0.30
#   python attack_client.py adminpage --src 127.0.0.30
#   python attack_client.py honeytoken --src 127.0.0.30

import argparse
import ftplib
import http.client
import socket
import sys
import time
import urllib.parse

import config
import wizard

DELAY = 0.3   # seconds between actions, so the dashboard can be followed live


def decoy():
    """Read where the decoys listen from opencanary.conf."""
    conf = wizard.load_config()
    if conf is None:
        sys.exit("No opencanary.conf. Run the Setup wizard first.")
    host = conf.get("device.listen_addr") or "127.0.0.1"
    ports = {name: port for name, _module, port in wizard.enabled_services(conf)}
    return host, ports


def source(src):
    """source_address tuple for sockets, or None to let Windows choose."""
    return (src, 0) if src else None


def scan(src):
    host, ports = decoy()
    print(f"[{src}] port scan of {host}: ports {sorted(ports.values())}")
    for port in sorted(ports.values()):
        try:
            s = socket.create_connection((host, port), timeout=3, source_address=source(src))
            time.sleep(0.1)
            s.close()
            print(f"    {port} open")
        except OSError:
            print(f"    {port} closed")
        time.sleep(0.1)


def ftp_login(src, user, password):
    host, ports = decoy()
    ftp = ftplib.FTP(timeout=5, source_address=source(src))
    ftp.connect(host, ports["file"])
    try:
        ftp.login(user, password)
        result = "accepted"
    except ftplib.error_perm:
        result = "refused"
    ftp.close()
    return result


def http_login(src, user, password):
    host, ports = decoy()
    body = urllib.parse.urlencode({"username": user, "password": password})
    conn = http.client.HTTPConnection(host, ports["web"], timeout=5, source_address=source(src))
    conn.request("POST", "/index.html", body=body,
                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    status = conn.getresponse().status
    conn.close()
    return f"HTTP {status}"


def login(src, user, password):
    """Try a login on FTP if it is enabled, otherwise on the web login page."""
    _host, ports = decoy()
    if "file" in ports:
        return "ftp", ftp_login(src, user, password)
    if "web" in ports:
        return "http", http_login(src, user, password)
    sys.exit("Enable the File server or Web server decoy to test logins.")


def bruteforce(src, count):
    print(f"[{src}] password guessing x{count}")
    for i in range(count):
        service, result = login(src, "admin", f"guess{i + 1}")
        print(f"    {service} admin/guess{i + 1}: {result}")
        time.sleep(DELAY)


def fakecred(src):
    user, password = config.FAKE_CREDENTIALS[0]
    service, result = login(src, user, password)
    print(f"[{src}] used planted credential {user} on {service}: {result}")


def adminpage(src):
    host, ports = decoy()
    if "web" not in ports:
        sys.exit("Enable the Web server decoy to test the admin page.")
    conn = http.client.HTTPConnection(host, ports["web"], timeout=5, source_address=source(src))
    conn.request("GET", "/index.html", headers={"User-Agent": "DotDecoy attack_client"})
    status = conn.getresponse().status
    conn.close()
    print(f"[{src}] opened decoy admin page: HTTP {status}")


def honeytoken(src, token="passwords-html"):
    # 1) download the bait file from the web decoy (if it is enabled)
    host, ports = decoy()
    if "web" in ports:
        conn = http.client.HTTPConnection(host, ports["web"], timeout=5, source_address=source(src))
        conn.request("GET", "/backup/passwords.html")
        response = conn.getresponse()
        size = len(response.read())
        conn.close()
        print(f"[{src}] downloaded /backup/passwords.html from the decoy: HTTP {response.status}, {size} bytes")
    # 2) "open" it: request the honeytoken link embedded in the file, as a browser would
    conn = http.client.HTTPConnection(config.HOST, config.PORT, timeout=5, source_address=source(src))
    conn.request("GET", f"/t/{token}", headers={"User-Agent": "DotDecoy attack_client (opening bait file)"})
    status = conn.getresponse().status
    conn.close()
    print(f"[{src}] opened bait file -> honeytoken /t/{token}: HTTP {status}")


def scenario():
    host, _ports = decoy()
    if not host.startswith("127."):
        sys.exit("The scenario uses local addresses 127.0.0.x; set the listen address to 127.0.0.1.")
    print("Real attack scenario against OpenCanary (expected scores in brackets)\n")
    print("Attacker 1 - scan only [10, Low]");                 scan("127.0.0.21"); time.sleep(1)
    print("\nAttacker 2 - scan + guessing [30, Medium]");      scan("127.0.0.22"); bruteforce("127.0.0.22", 6)
    print("\nAttacker 3 - scan + guessing + fake credential [70, blocked]")
    scan("127.0.0.23"); bruteforce("127.0.0.23", 5); fakecred("127.0.0.23")
    print("\nAttacker 4 - admin page + fake credential [55, Medium]")
    adminpage("127.0.0.24"); fakecred("127.0.0.24")
    print("\nAttacker 5 - opens a bait file [50, Medium]");    honeytoken("127.0.0.25")
    print("\nDone. The collector imports the events within a second: http://127.0.0.1:8000")


def main():
    parser = argparse.ArgumentParser(description="DotDecoy lab test client (real connections to OpenCanary)")
    parser.add_argument("action", choices=["scenario", "scan", "bruteforce", "fakecred", "adminpage", "honeytoken"])
    parser.add_argument("--src", default="127.0.0.30",
                        help="source address to attack from (default 127.0.0.30; use '' for the normal address)")
    parser.add_argument("--count", type=int, default=5, help="number of guesses for bruteforce")
    args = parser.parse_args()
    src = args.src or None

    try:
        if args.action == "scenario":
            scenario()
        elif args.action == "scan":
            scan(src)
        elif args.action == "bruteforce":
            bruteforce(src, args.count)
        elif args.action == "fakecred":
            fakecred(src)
        elif args.action == "adminpage":
            adminpage(src)
        elif args.action == "honeytoken":
            honeytoken(src)
    except ConnectionRefusedError:
        sys.exit("Connection refused. Is OpenCanary running? (python app.py, or the Decoy status page)")
    except OSError as error:
        sys.exit(f"Network error: {error}")


if __name__ == "__main__":
    main()
