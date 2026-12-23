from fastapi import APIRouter, Body, HTTPException, Query, Request

from api import services as svc
from api.v1.params import SINCE, INSTANCE, LIMIT, OFFSET, found

router = APIRouter()


@router.get("/alerts", summary="Alert queue", tags=["alerts"])
def list_alerts(state: str = Query(None, description="new | acknowledged | closed"),
                severity: str = Query(None,
                                      description="info | low | medium | high | critical"),
                instance: str = INSTANCE, since: str = SINCE,
                limit: int = LIMIT, offset: int = OFFSET):
    """The existing alert lifecycle.

    This API READS the queue; it sets no policy of its own. Which detections
    become alerts is decided by alert_rules.yml, and that file stays
    authoritative.

    `since` bounds the ITEMS only. `counts` stays whole-queue: a poller asking
    for the last 15 minutes still needs to know how many alerts are open
    overall, and silently shrinking that number would read as alerts having
    been closed.
    """
    return {**svc.list_alerts(state, severity, instance, since, limit, offset),
            "counts": svc.alert_counts(instance)}


@router.post("/alerts/state", summary="Acknowledge, close or reopen an alert", tags=["alerts"])
def set_alert_state(request: Request, body: dict = Body(..., examples=[
        {"alert_key": "abc", "state": "acknowledged", "instance": "default", "note": "looking"}])):
    """The analyst's one write: move an alert through new -> acknowledged -> closed,
    or back to new. Same storage call the Dash Investigation page makes.

    Records who did it: the signed-in operator, or "api" for a key-authenticated
    caller. Which detections BECOME alerts stays alert_rules.yml's decision.
    """
    from core import storage
    from hydrasentinel import auth as dash_auth
    key = str(body.get("alert_key") or "").strip()
    state = str(body.get("state") or "").strip()
    if not key:
        raise HTTPException(422, "alert_key is required")
    if state not in storage.ALERT_STATES:
        raise HTTPException(422, f"state must be one of {list(storage.ALERT_STATES)}")
    session = dash_auth.read_session(request.cookies.get(dash_auth.COOKIE, ""))
    by = session.get("username") or "api"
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
