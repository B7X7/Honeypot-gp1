# wizard.py
# Setup Wizard: asks a few simple questions and writes opencanary.conf.
# Run:  python wizard.py      (the Setup wizard page in the dashboard does the same)
#
# The output is the JSON format that OpenCanary reads
# (keys like "http.enabled", "http.port", "device.listen_addr", "logger").

import ipaddress
import json
import os

import config

OUTPUT_FILE = config.CANARY_CONF


class ConfigError(ValueError):
    """A wrong answer, with the name of the form field it belongs to."""
    def __init__(self, field, message):
        super().__init__(message)
        self.field = field


# What each decoy type means in OpenCanary terms.
DECOYS = {
    "web": {"module": "http", "default_port": 80, "label": "Web server (fake NAS login page)",
            # skindir: our copy of the NAS skin that also holds the bait files (baits.py)
            "extra": {"http.banner": "Apache/2.4.41 (Ubuntu)", "http.skin": "nasLogin",
                      "http.skindir": os.path.abspath(config.BAIT_FOLDER)}},
    "file": {"module": "ftp", "default_port": 21, "label": "File server (FTP)",
             "extra": {"ftp.banner": "FTP server ready"}},
    "database": {"module": "mysql", "default_port": 3306, "label": "Database (MySQL)",
                 "extra": {"mysql.banner": "5.7.33-0ubuntu0.18.04.1",
                           "mysql.log_connection_made": True}},
    "remote": {"module": "telnet", "default_port": 23, "label": "Remote access (Telnet)",
               "extra": {"telnet.banner": "", "telnet.honeycreds": [],
                         "telnet.log_tcp_connection": True}},
}


def ask(question, default):
    # lstrip removes an invisible BOM character that PowerShell may add when input is piped
    answer = input(f"{question} [{default}]: ").lstrip("﻿").strip()
    return answer if answer else str(default)


def ask_yes_no(question, default="y"):
    while True:
        answer = ask(question + " (y/n)", default).lower()
        if answer in ("y", "yes"):
            return True
        if answer in ("n", "no"):
            return False
        print("  Please answer y or n.")


def ask_port(question, default):
    while True:
        answer = ask(question, default)
        if answer.isdigit() and 1 <= int(answer) <= 65535:
            return int(answer)
        print("  Port must be a number between 1 and 65535.")


def build_config(node_id, chosen, listen_addr="127.0.0.1"):
    """chosen is a dict like {"web": 80, "database": 3306}. Returns the config dict."""
    if not node_id or len(node_id) > 60:
        raise ConfigError("node_id", "Decoy name must be 1 to 60 characters.")
    try:
        ipaddress.ip_address(listen_addr)
    except ValueError:
        raise ConfigError("listen_addr", "Listen address must be an IP address, for example 127.0.0.1.")
    if not chosen:
        raise ConfigError("decoys", "Choose at least one decoy.")
    seen = {}
    for name, port in chosen.items():
        if not isinstance(port, int) or not 1 <= port <= 65535:
            raise ConfigError(name, "Port must be a number between 1 and 65535.")
        if port == config.PORT:
            raise ConfigError(name, f"Port {config.PORT} is used by the DotDecoy dashboard.")
        if port in seen:
            raise ConfigError(name, f"Port {port} is already used by the {seen[port]} decoy.")
        seen[port] = name

    conf = {
        "device.node_id": node_id,
        # Which network address the decoys listen on.
        "device.listen_addr": listen_addr,
        "ip.ignorelist": [],
        "logtype.ignorelist": [],
    }
    # Turn every known module off first, then enable only what was chosen.
    for decoy in DECOYS.values():
        conf[decoy["module"] + ".enabled"] = False

    for name, port in chosen.items():
        module = DECOYS[name]["module"]
        conf[module + ".enabled"] = True
        conf[module + ".port"] = port
        conf.update(DECOYS[name]["extra"])

    # One JSON line per event in opencanary.log; DotDecoy's collector reads this file.
    conf["logger"] = {
        "class": "PyLogger",
        "kwargs": {
            "formatters": {"plain": {"format": "%(message)s"}},
            "handlers": {
                "file": {"class": "logging.FileHandler", "filename": config.CANARY_LOG},
            },
        },
    }
    return conf


def save_config(conf):
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        json.dump(conf, f, indent=2)


def load_config():
    """Returns the saved config dict, or None if the wizard was never run."""
    try:
        with open(OUTPUT_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return None


def enabled_services(conf):
    """List of (name, module, port) for every enabled decoy in a config dict."""
    result = []
    for name, decoy in DECOYS.items():
        if conf and conf.get(decoy["module"] + ".enabled"):
            result.append((name, decoy["module"], conf.get(decoy["module"] + ".port")))
    return result


def main():
    print("=== DotDecoy Setup Wizard ===")
    print("Answer a few questions. Press Enter to accept the value in [brackets].\n")

    node_id = ask("Decoy name (hostname)", "dotdecoy-lab-1")
    listen_addr = ask("Listen address (127.0.0.1 = this machine only)", "127.0.0.1")

    chosen = {}
    for name, decoy in DECOYS.items():
        if ask_yes_no(f"Imitate a {decoy['label']}?", "y" if name != "file" else "y"):
            chosen[name] = ask_port("  Port", decoy["default_port"])

    try:
        conf = build_config(node_id, chosen, listen_addr)
    except ConfigError as error:
        print(f"Error in {error.field}:", error)
        return

    save_config(conf)
    if "web" in chosen:
        import baits
        baits.make_skin()

    print(f"\nSaved {OUTPUT_FILE} with these decoys:")
    for name, port in chosen.items():
        print(f"  - {name} on {listen_addr}:{port}")
    print("Restart OpenCanary to apply it (Decoy status page, or restart app.py).")


if __name__ == "__main__":
    main()
