"""Page views for the Next.js dashboard: everything one page shows, as data.

Computed by the same code the Dash pages use (hydrasentinel/pages/*), charts
included as Plotly figure JSON, so the two dashboards show the same numbers.
"""
from fastapi import APIRouter, Query

router = APIRouter()

# The web app's window names -> the Dash page's preset names.
_RANGE = {"15m": "15m", "1h": "1h", "24h": "24h", "7d": "7d", "all": "ALL"}


@router.get("/views/summary", summary="The Summary page, as data", tags=["views"])
def summary(since: str = Query("all", description="15m | 1h | 24h | 7d | all")):
    from hydrasentinel.pages.summary import summary_view
    return summary_view("all", _RANGE.get(since.lower(), "ALL"))


@router.get("/views/assistant", summary="Whether the AI analyst is on, and its opening text",
            tags=["views"])
def assistant():
    from api.assistant import GREETING, is_available, unavailable_message
    from hydrasentinel.pages.assistant import SUGGESTIONS
    on = is_available()
    return {"available": on, "greeting": GREETING if on else None,
            "unavailable": None if on else unavailable_message(), "suggestions": SUGGESTIONS}
