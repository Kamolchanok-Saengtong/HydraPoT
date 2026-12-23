"""Page views for the dashboard: everything one page shows, as data."""
from fastapi import APIRouter, Query

router = APIRouter()

# The dashboard's window names -> load_overview's presets.
_RANGE = {"15m": "15m", "1h": "1h", "24h": "24h", "7d": "7d", "all": "ALL"}


@router.get("/views/summary", summary="The Overview page, as data", tags=["views"])
def summary(since: str = Query("all", description="15m | 1h | 24h | 7d | all")):
    from api.services.summary_view import summary_view
    return summary_view(None, _RANGE.get(since.lower(), "ALL"))


@router.get("/views/assistant", summary="Whether the AI analyst is on, and its opening text",
            tags=["views"])
def assistant():
    from api.assistant import GREETING, SUGGESTIONS, is_available, unavailable_message
    on = is_available()
    return {"available": on, "greeting": GREETING if on else None,
            "unavailable": None if on else unavailable_message(), "suggestions": SUGGESTIONS}
