from fastapi import APIRouter, Body, HTTPException, Query, Request

from api import services as svc
from api.v1.params import SINCE, INSTANCE, LIMIT, OFFSET, found

router = APIRouter()


@router.get("/alerts", summary="Alert queue", tags=["alerts"])
def list_alerts(state: str = Query(None, description="new | acknowledged | closed"),
                severity: str = Query(None,
                                      description="info | low | medium | high | critical"),
                instance: str = INSTANCE, since: str = SINCE,
                limit: int = LIMIT, offset: int = OFFSET,
                alert_rule: str = Query(None, description="With src_ip: one group's alerts"),
                src_ip: str = Query(None, description="With alert_rule: one group's alerts")):
    """The existing alert lifecycle.

    This API READS the queue; it sets no policy of its own. Which detections
    become alerts is decided by alert_rules.yml, and that file stays
    authoritative.

    `since` bounds the ITEMS only. `counts` stays whole-queue: a poller asking
    for the last 15 minutes still needs to know how many alerts are open
    overall, and silently shrinking that number would read as alerts having
    been closed.
    """
    return {**svc.list_alerts(state, severity, instance, since, limit, offset,
                              alert_rule=alert_rule, src_ip=src_ip),
            "counts": svc.alert_counts(instance)}


@router.get("/alerts/groups", summary="Alert queue, one row per attacker and rule", tags=["alerts"])
def list_alert_groups(state: str = Query(None, description="new | acknowledged | closed"),
                      severity: str = Query(None,
                                            description="info | low | medium | high | critical"),
                      instance: str = INSTANCE, since: str = SINCE,
                      limit: int = LIMIT, offset: int = OFFSET):
    """The queue with each source's alerts under one rule folded into one row:
    count, first and last seen, worst severity and the members' states. An
    alert with several sources is a group of its own. List a group's alerts
    with /alerts?alert_rule=...&src_ip=...
    """
    return {**svc.list_alert_groups(state, severity, instance, since, limit, offset),
            "counts": svc.alert_counts(instance)}


@router.post("/alerts/groups/state", summary="Acknowledge, close or reopen a whole group",
             tags=["alerts"])
def set_group_state(request: Request, body: dict = Body(..., examples=[
        {"alert_rule": "critical-behaviour", "src_ip": "203.0.113.9",
         "state": "acknowledged", "instance": "default"}])):
    """Every alert one source raised under one rule. Acknowledging leaves closed
    members closed; closing and reopening move them all."""
    from core import storage
    rule = str(body.get("alert_rule") or "").strip()
    src = str(body.get("src_ip") or "").strip()
    state = str(body.get("state") or "").strip()
    if not rule or not src:
        raise HTTPException(422, "alert_rule and src_ip are required")
    if state not in storage.ALERT_STATES:
        raise HTTPException(422, f"state must be one of {list(storage.ALERT_STATES)}")
    by = _who(request)
    note = body.get("note")
    changed = storage.set_group_state(
        rule, src, state, instance=str(body.get("instance") or "default"), by=by,
        note=None if note is None else str(note)[:2000],
        only_state="new" if state == "acknowledged" else None)
    if not changed:
        raise HTTPException(404, "no alert in this group to change")
    return {"alert_rule": rule, "src_ip": src, "state": state, "changed": changed, "by": by}


def _who(request: Request) -> str:
    from hydrasentinel import auth as dash_auth
    session = dash_auth.read_session(request.cookies.get(dash_auth.COOKIE, ""))
    return session.get("username") or "api"


@router.post("/alerts/state", summary="Acknowledge, close or reopen an alert", tags=["alerts"])
def set_alert_state(request: Request, body: dict = Body(..., examples=[
        {"alert_key": "abc", "state": "acknowledged", "instance": "default", "note": "looking"}])):
    """The analyst's one write: move an alert through new -> acknowledged -> closed,
    or back to new. Same storage call the Dash Investigation page makes.

    Records who did it: the signed-in operator, or "api" for a key-authenticated
    caller. Which detections BECOME alerts stays alert_rules.yml's decision.
    """
    from core import storage
    key = str(body.get("alert_key") or "").strip()
    state = str(body.get("state") or "").strip()
    if not key:
        raise HTTPException(422, "alert_key is required")
    if state not in storage.ALERT_STATES:
        raise HTTPException(422, f"state must be one of {list(storage.ALERT_STATES)}")
    by = _who(request)
    note = body.get("note")
    changed = storage.set_alert_state(key, state, instance=str(body.get("instance") or "default"),
                                      by=by, note=None if note is None else str(note)[:2000])
    if not changed:
        raise HTTPException(404, "alert not found")
    return {"alert_key": key, "state": state, "by": by}


@router.get("/alerts/{alert_id:path}", summary="One alert, in full",
            tags=["alerts"])
def get_alert(alert_id: str, since: str = SINCE, instance: str = INSTANCE):
    """Enough for an analyst or an AI agent to act on, in one call: identity,
    state, severity and the rules that produced it, the correlation it came
    from, MITRE mapping, the member sessions in full, and evidence with
    provenance.

    Preserves Detection -> Severity -> Alert as three distinct things rather
    than flattening them into a single verdict.
    """
    return found(svc.investigate_alert(alert_id, since, instance), "alert")
