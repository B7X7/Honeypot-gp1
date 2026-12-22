# scoring.py
# Risk score for one source address, using the fixed rules of Table 4.
# Every point can be explained by the events behind it.

import config

# Event types that the simulator / honeytoken endpoint can produce.
# port_scan, login_failed, admin_page, fake_credential, honeytoken


def calculate_score(events):
    """events: list of event dicts for ONE source address.
    Returns (score, reasons) where reasons is a list of strings."""
    types = [e["event_type"] for e in events]
    score = 0
    reasons = []

    if "port_scan" in types:
        score += config.RULE_POINTS["port_scan"]
        reasons.append(f"Port scan +{config.RULE_POINTS['port_scan']}")

    failed = types.count("login_failed")
    if failed >= config.FAILED_LOGIN_LIMIT:
        score += config.RULE_POINTS["failed_logins"]
        reasons.append(f"{failed} failed logins +{config.RULE_POINTS['failed_logins']}")

    if "admin_page" in types:
        score += config.RULE_POINTS["admin_page"]
        reasons.append(f"Decoy admin page +{config.RULE_POINTS['admin_page']}")

    if "fake_credential" in types:
        score += config.RULE_POINTS["fake_credential"]
        reasons.append(f"Fake credential used +{config.RULE_POINTS['fake_credential']}")

    if "honeytoken" in types:
        score += config.RULE_POINTS["honeytoken"]
        reasons.append(f"Honeytoken opened +{config.RULE_POINTS['honeytoken']}")

    score = min(score, config.MAX_SCORE)
    return score, reasons


def risk_level(score):
    if score >= config.BLOCK_THRESHOLD:
        return "High"
    if score >= 30:
        return "Medium"
    return "Low"
