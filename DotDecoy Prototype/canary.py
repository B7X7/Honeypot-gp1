# canary.py
# Connector: starts, stops and checks the real OpenCanary process.
#
# OpenCanary's own launcher (opencanaryd) is a Linux shell script, so on Windows
# we start the same thing it starts: Twisted's "twistd" running opencanary.tac,
# from the project folder, where it finds opencanary.conf.

import os
import shutil
import socket
import subprocess
import sys
import time
from datetime import datetime

import config
import wizard

_process = None        # the running OpenCanary process (subprocess.Popen) or None
_started_at = None
_running_conf = None   # the configuration the running process was started with


def tac_file():
    """opencanary.tac is installed next to python.exe (Scripts on Windows, bin on Linux)."""
    folder = "Scripts" if sys.platform.startswith("win") else "bin"
    return os.path.join(sys.prefix, folder, "opencanary.tac")


def is_running():
    return _process is not None and _process.poll() is None


def read_output(lines=20):
    """Last lines that the OpenCanary process printed (start-up messages and errors)."""
    try:
        with open(config.CANARY_OUTPUT, encoding="utf-8", errors="replace") as f:
            return f.read().splitlines()[-lines:]
    except FileNotFoundError:
        return []


def port_in_use(host, port):
    """True if some program listens on host:port.
    We try to bind() the port for a moment. That never connects to it,
    so OpenCanary does not log anything for this check."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind((host or "0.0.0.0", port))
        return False
    except OSError:
        return True
    finally:
        s.close()


def address_exists(host):
    """True if this machine has the IP address host (port 0 = any free port)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind((host, 0))
        return True
    except OSError:
        return False
    finally:
        s.close()


def port_conflict(conf):
    """First (decoy name, port) of conf that another program already uses, or None.
    Ports held by our own running OpenCanary are fine: it is restarted before they are used."""
    ours = set()
    if is_running() and _running_conf:
        ours = {port for _n, _m, port in wizard.enabled_services(_running_conf)}
    host = conf.get("device.listen_addr")
    for name, _module, port in wizard.enabled_services(conf):
        if port not in ours and port_in_use(host, port):
            return name, port
    return None


def check_ports(conf):
    """[{name, module, port, listening}] for every decoy in conf."""
    host = conf.get("device.listen_addr") if conf else None
    return [{"name": n, "module": m, "port": p, "listening": port_in_use(host, p)}
            for n, m, p in wizard.enabled_services(conf)]


def start():
    """Start OpenCanary. Returns (ok, message)."""
    global _process, _started_at, _running_conf
    if is_running():
        return True, "OpenCanary is already running."

    conf = wizard.load_config()
    if conf is None:
        return False, "No opencanary.conf yet. Run the Setup wizard first."
    if not os.path.exists(tac_file()):
        return False, "OpenCanary is not installed in this Python environment (pip install opencanary)."
    host = conf.get("device.listen_addr") or "0.0.0.0"
    if not address_exists(host):
        return False, f"This machine has no network address {host}, so the decoys cannot listen on it."
    conflict = port_conflict(conf)
    if conflict:
        return False, (f"Port {conflict[1]} is already in use. An old OpenCanary may still be running "
                       "(end python.exe in Task Manager) or another program uses it: change the port in the Setup wizard.")

    # Append (not overwrite): the web decoy's access lines in this file are evidence too,
    # and the collector refers to them by line number.
    output = open(config.CANARY_OUTPUT, "a", encoding="utf-8")
    command = [sys.executable, "-c", "from twisted.scripts.twistd import run; run()",
               "--nodaemon", "--no_save", "--python", tac_file()]
    flags = subprocess.CREATE_NO_WINDOW if sys.platform.startswith("win") else 0
    _process = subprocess.Popen(command, cwd=os.getcwd(), stdout=output, stderr=subprocess.STDOUT,
                                creationflags=flags)
    _started_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    _running_conf = conf

    # Verify the result: wait until every decoy port is really open (at most 10 seconds).
    for _ in range(20):
        time.sleep(0.5)
        if not is_running():
            return False, "OpenCanary stopped right after starting. See the process output."
        closed = [p["port"] for p in check_ports(conf) if not p["listening"]]
        if not closed:
            return True, f"OpenCanary started and verified: {len(check_ports(conf))} decoy port(s) open."
    stop()
    return False, f"OpenCanary started but port(s) {closed} did not open, so it was stopped. See the process output."


def apply_config(conf):
    """Save a new opencanary.conf and restart OpenCanary with it.
    If it does not start, the previous file is put back (and started again if it was running).
    Returns (applied, message)."""
    backup = config.CANARY_CONF + ".bak"
    had_old = os.path.exists(config.CANARY_CONF)
    if had_old:
        shutil.copyfile(config.CANARY_CONF, backup)
    was_running = is_running()

    stop()
    wizard.save_config(conf)
    ok, message = start()
    if ok:
        return True, message

    # Roll back.
    if not had_old:
        return False, message + " There was no previous configuration to restore."
    shutil.copyfile(backup, config.CANARY_CONF)
    if was_running:
        ok_old, _ = start()
        state = "and OpenCanary is running with it again" if ok_old else "but OpenCanary did not start with it either"
    else:
        state = "(OpenCanary was stopped before, so it stays stopped)"
    return False, f"Not applied: {message} The previous configuration was restored {state}."


def stop():
    """Stop OpenCanary. Returns (ok, message)."""
    global _process
    if not is_running():
        _process = None
        return True, "OpenCanary is not running."
    if sys.platform.startswith("win"):
        # The venv python.exe starts a child process; /T stops the whole tree.
        subprocess.run(["taskkill", "/PID", str(_process.pid), "/T", "/F"],
                       capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
    else:
        _process.terminate()
    try:
        _process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        _process.kill()
    _process = None
    return True, "OpenCanary stopped."


def restart():
    stop()
    return start()


def status():
    conf = wizard.load_config()
    output = read_output(15)
    log_size = os.path.getsize(config.CANARY_LOG) if os.path.exists(config.CANARY_LOG) else 0
    running = is_running()
    # Only check the ports while our process runs (otherwise they are simply closed).
    ports = check_ports(_running_conf) if running and _running_conf else []
    return {
        "running": running,
        # verified = the process is alive AND every decoy port it should open is open
        "verified": running and bool(ports) and all(p["listening"] for p in ports),
        "ports": ports,
        "checked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "pid": _process.pid if is_running() else None,
        "started_at": _started_at if is_running() else None,
        "listen_addr": conf.get("device.listen_addr", "") if conf else None,
        "node_id": conf.get("device.node_id") if conf else None,
        "services": [{"name": n, "module": m, "port": p} for n, m, p in wizard.enabled_services(conf)],
        "config_file": config.CANARY_CONF,
        "log_file": config.CANARY_LOG,
        "log_size": log_size,
        "output": output,
    }
