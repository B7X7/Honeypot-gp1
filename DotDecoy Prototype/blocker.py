# blocker.py
# Automatic blocking in DRY-RUN mode.
# It builds the firewall command and saves it, but NEVER runs it.

import ipaddress

import config
import database
import scoring


def block_command(ip):
    if config.FIREWALL == "windows":
        return f'netsh advfirewall firewall add rule name="DotDecoy block {ip}" dir=in action=block remoteip={ip}'
    return f"iptables -I INPUT -s {ip} -j DROP"


def unblock_command(ip):
    if config.FIREWALL == "windows":
        return f'netsh advfirewall firewall delete rule name="DotDecoy block {ip}"'
    return f"iptables -D INPUT -s {ip} -j DROP"


def check_and_block(ip):
    """Recalculate the score of ip and block it if it reached the threshold.
    Returns True if a new block was created."""
    # Only accept a real IP address, so the shown command can never contain other text.
    ipaddress.ip_address(ip)

    score, reasons = scoring.calculate_score(database.get_events_for_ip(ip))
    if score < config.BLOCK_THRESHOLD:
        return False

    # If an admin already removed a block for this ip, we do not block it again automatically.
    if database.has_block_history(ip):
        return False

    command = block_command(ip)
    if config.DRY_RUN:
        print(f"[DRY-RUN] would run: {command}")
    # There is intentionally no subprocess call here: the firewall is never touched.

    database.add_block(ip, score, ", ".join(reasons), command)
    return True


def unblock(ip):
    ipaddress.ip_address(ip)
    removed = database.remove_block(ip)
    if removed:
        print(f"[DRY-RUN] would run: {unblock_command(ip)}")
    return removed
