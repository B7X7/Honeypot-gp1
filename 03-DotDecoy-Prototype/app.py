# app.py
# DotDecoy web server (FastAPI) - live version with a real OpenCanary.
# Run:  python app.py      then open http://127.0.0.1:8000
#
# When it starts it also:
#   1) starts OpenCanary (canary.py) with opencanary.conf
#   2) starts the collector (collector.py) that imports opencanary.log every second

import base64
import os
import threading
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from typing import Optional

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import monitor
import baits
import blocker
import canary
import collector
import config
import database
import scoring
import wizard

# A 1x1 transparent GIF. Bait files embed the honeytoken link as a remote image.
PIXEL = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")


class WizardIn(BaseModel):
    # Only the types are checked here; wizard.build_config checks the values
    # and names the wrong field, so the page can show the message next to it.
    node_id: str
    listen_addr: str = "127.0.0.1"
    # A port number means "enable this decoy"; null means "disabled".
    web: Optional[int] = None
    file: Optional[int] = None
    database: Optional[int] = None
    remote: Optional[int] = None


@asynccontextmanager
async def lifespan(app):
    database.init_db()
    baits.make_skin()          # web decoy folder with the bait files
    stop_collector = threading.Event()
    threading.Thread(target=collector.run_forever, args=(stop_collector,), daemon=True).start()
    if config.CANARY_AUTOSTART:
        ok, message = canary.start()
        print("[canary]", message)
    yield
    # Server is shutting down: stop the collector and OpenCanary too.
    stop_collector.set()
    canary.stop()


app = FastAPI(title="DotDecoy", lifespan=lifespan)


# ---------- 1) Honeytoken link ----------

@app.get("/t/{token}")
def honeytoken(token: str, request: Request):
    ip = request.client.host
    agent = request.headers.get("user-agent", "")[:120]

    if token not in config.HONEYTOKENS:
        # Unknown token: ignored (UT-08), nothing is recorded.
        raise HTTPException(404, "Not found")

    # Opening a file once can make Word or the browser ask twice: count it once.
    since = (datetime.now() - timedelta(seconds=config.HONEYTOKEN_REPEAT_SECONDS)).strftime("%Y-%m-%d %H:%M:%S")
    if not database.has_token_trigger_since(ip, token, since):
        database.add_event(ip, "honeytoken", "honeytoken",
                           f"{config.HONEYTOKENS[token]} opened | {agent}",
                           origin="honeytoken", ref=f"GET /t/{token}")
        blocker.check_and_block(ip)
    return Response(content=PIXEL, media_type="image/gif")


# ---------- 2) Data for the dashboard ----------

@app.get("/api/events")
def list_events():
    return database.get_events()


@app.get("/api/attackers")
def list_attackers():
    result = []
    for ip in database.get_all_ips():
        events = database.get_events_for_ip(ip)
        score, reasons = scoring.calculate_score(events)
        result.append({
            "src_ip": ip,
            "score": score,
            "level": scoring.risk_level(score),
            "reasons": reasons,
            "blocked": database.is_blocked(ip),
            "events": len(events),
        })
    result.sort(key=lambda a: a["score"], reverse=True)
    return result


@app.get("/api/blocks")
def list_blocks():
    return database.get_blocks()


@app.post("/api/blocks/{ip}/remove")
def remove_block(ip: str):
    try:
        removed = blocker.unblock(ip)
    except ValueError:
        raise HTTPException(400, "not a valid IP address")
    if not removed:
        raise HTTPException(404, "this IP is not blocked")
    return {"removed": ip, "command_shown": blocker.unblock_command(ip)}


@app.get("/api/info")
def info():
    return {
        "threshold": config.BLOCK_THRESHOLD,
        "dry_run": config.DRY_RUN,
        "firewall": config.FIREWALL,
        "rules": config.RULE_POINTS,
        "failed_login_limit": config.FAILED_LOGIN_LIMIT,
        "scan_min_ports": config.SCAN_MIN_PORTS,
        "scan_window": config.SCAN_WINDOW_SECONDS,
        "honeytokens": [
            {"id": t, "name": name, "url": f"http://{config.HOST}:{config.PORT}/t/{t}"}
            for t, name in config.HONEYTOKENS.items()
        ],
        # Only usernames: the planted passwords are not sent to the browser.
        "fake_users": [user for user, _ in config.FAKE_CREDENTIALS],
    }


@app.post("/api/reset")
def reset():
    """Clear the dashboard. opencanary.log is kept; its old lines are not imported again."""
    database.clear_all()
    collector.skip_existing()
    return {"reset": True}


# ---------- 3) OpenCanary control ----------

@app.get("/api/canary")
def canary_status():
    status = canary.status()
    status["lines_read"] = int(database.get_state("log_line", 0))
    status["bad_lines"] = int(database.get_state("bad_lines", 0))
    opencanary_events = [e for e in database.get_events(1000) if e["origin"] == "opencanary"]
    status["last_event"] = opencanary_events[0]["time"] if opencanary_events else None
    status["events_imported"] = len(opencanary_events)
    return status


@app.post("/api/canary/{action}")
def canary_action(action: str):
    actions = {"start": canary.start, "stop": canary.stop, "restart": canary.restart}
    if action not in actions:
        raise HTTPException(404, "action must be start, stop or restart")
    ok, message = actions[action]()
    if not ok:
        raise HTTPException(500, message)
    return {"message": message, "running": canary.is_running()}


@app.get("/api/canary/log")
def canary_log(lines: int = 30):
    """The last raw lines of opencanary.log, exactly as OpenCanary wrote them."""
    if not os.path.exists(config.CANARY_LOG):
        return {"lines": []}
    with open(config.CANARY_LOG, encoding="utf-8", errors="replace") as f:
        return {"lines": f.read().splitlines()[-min(lines, 200):]}


# ---------- 4) Setup Wizard from the browser ----------

@app.get("/api/config")
def get_config():
    return {"file": wizard.OUTPUT_FILE, "config": wizard.load_config()}


def check_answers(answers):
    """Build and validate the config. Errors come back as 400 with the field name."""
    chosen = {name: port for name, port in [("web", answers.web), ("file", answers.file),
                                            ("database", answers.database), ("remote", answers.remote)]
              if port is not None}
    try:
        conf = wizard.build_config(answers.node_id.strip(), chosen, answers.listen_addr.strip())
    except wizard.ConfigError as error:
        raise HTTPException(400, {"field": error.field, "message": str(error)})
    if not canary.address_exists(conf["device.listen_addr"]):
        raise HTTPException(400, {"field": "listen_addr",
                                  "message": "This machine has no network card with that address."})
    conflict = canary.port_conflict(conf)
    if conflict:
        name, port = conflict
        raise HTTPException(400, {"field": name, "message": f"Port {port} is already used by another program on this machine."})
    return conf


@app.post("/api/config/preview")
def preview_config(answers: WizardIn):
    """Step 1: validate and show the file. Nothing is saved or restarted."""
    return {"file": wizard.OUTPUT_FILE, "config": check_answers(answers)}


@app.post("/api/config")
def apply_config(answers: WizardIn):
    """Step 2: save and restart OpenCanary. If it fails, the previous file is restored."""
    conf = check_answers(answers)
    if answers.web is not None:
        baits.make_skin()
    applied, message = canary.apply_config(conf)
    return {"file": wizard.OUTPUT_FILE, "config": wizard.load_config(), "applied": applied, "message": message}


# ---------- 5) Bait files ----------

@app.get("/api/baits")
def list_baits():
    conf = wizard.load_config() or {}
    web_port = conf.get("http.port") if conf.get("http.enabled") else None
    return baits.bait_list(conf.get("device.listen_addr", config.HOST), web_port)


# The HTML pages, CSS and JS in the static folder.
app.include_router(monitor.router)
# Mounted last, so the /api and /t routes above are matched first.
app.mount("/", StaticFiles(directory="static", html=True), name="static")


if __name__ == "__main__":
    # 127.0.0.1 only: the dashboard is not reachable from other machines.
    uvicorn.run(app, host=config.HOST, port=config.PORT)
