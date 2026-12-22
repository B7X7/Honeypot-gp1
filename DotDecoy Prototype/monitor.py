"""Read-only views for the local prototype."""
import json
from itertools import islice
from fastapi import APIRouter, HTTPException
import database, config, collector

router = APIRouter()

@router.get("/api/monitor/events")
def events():
    # Do not silently truncate a busy day at the default 500 events.
    with database.connect() as db:
        rows = db.execute("SELECT * FROM events ORDER BY time DESC, id DESC")
        return [dict(row) for row in rows]

@router.get("/api/monitor/events/{event_id}/record")
def record(event_id: int):
    with database.connect() as db:
        event = db.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone()
    if not event:
        raise HTTPException(404, "Event unavailable")
    # Only read the configured log. Never accept a path from the browser.
    prefix = config.CANARY_LOG + " line "
    ref = event["ref"] or ""
    if event["origin"] == "opencanary" and ref.startswith(prefix):
        try:
            n = int(ref[len(prefix):])
            with open(config.CANARY_LOG, encoding="utf-8", errors="replace") as stream:
                raw = json.loads(next(islice(stream, n-1, n)))
            if (isinstance(raw, dict) and raw.get("src_host") == event["src_ip"]
                    and raw.get("logtype") == event["logtype"]
                    and collector.event_time(raw) == event["time"]
                    and raw.get("dst_port") == event["dst_port"]):
                return {"kind":"Raw log · sensitive fields hidden", "data":scrub(raw)}
        except (ValueError, OSError, StopIteration, TypeError):
            pass
    return {"kind":"Event record", "data":dict(event)}

def scrub(obj):
    if isinstance(obj, list):
        return [scrub(x) for x in obj]
    if not isinstance(obj, dict):
        return obj
    private = ("pass","secret","cookie","authorization","token","headers","body","postdata")
    return {k: "[hidden]" if any(key in k.lower() for key in private) else scrub(v)
            for k, v in obj.items()}


