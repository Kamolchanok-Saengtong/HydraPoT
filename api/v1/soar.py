"""A SOAR reports back what it did with an alert (blocked an IP, posted a card, ...).

HydraSentinel's SOAR page reads this log, so the dashboard shows the whole response
and not only what HydraPoT sent. HydraPoT does not interpret the record: a SOAR
that understands "type" and "status" is enough, and any extra fields are kept.
"""
import json
import os
import time

from fastapi import APIRouter, Body, HTTPException

router = APIRouter()

LOG = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                   "data", "logs", "soar_actions.jsonl")
_MAX_BYTES = 16384        # a report is a few facts, not a payload


@router.post("/soar/report", summary="A SOAR reports an action it took", tags=["soar"])
def soar_report(record: dict = Body(..., examples=[{"type": "firewall", "alert_key": "abc",
                                                      "status": "delivered", "detail": "deny from 203.0.113.9"}])):
    if not str(record.get("type") or "").strip():
        raise HTTPException(422, "type is required, e.g. firewall, teams, ticket")
    line = json.dumps({"ts": time.time(), "at": time.strftime("%H:%M:%S"), **record}, default=str)
    if len(line) > _MAX_BYTES:
        raise HTTPException(413, "report too large")
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    with open(LOG, "a", encoding="utf-8") as fh:
        fh.write(line + "\n")
    return {"ok": True}


@router.get("/soar/status", summary="What HydraPoT is connected to and what it sent", tags=["soar"])
def soar_status():
    """The SOAR page's numbers: which channels are enabled, alerts sent, Teams cards,
    firewall rules, published indicators, canary trips. No secret: webhook URLs stay out."""
    from hydrasentinel.pages.response import soar_status as status
    return status()
