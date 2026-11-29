"""Which Microsoft Sentinel mocks were not captured live, and why.

Every success payload is a live capture (tools/capture_sentinel.py). The 401, 403, 404 and 400 status
mocks are live. Three delete operations and the 429 status are synthetic, with the reason below.
"""
from __future__ import annotations

#: operation -> why its success mock is synthetic (none: every success payload is live)
SYNTHETIC_OPS: dict[str, str] = {}

#: operation -> why its error mock is synthetic (absent entries were captured live)
SYNTHETIC_ERRORS: dict[str, str] = {
    "delete_incident_comment": (
        "Azure answers DELETE on a comment with success even when the comment or the incident does not exist "
        "(the call is idempotent), so no error can be provoked; the error text is the connector's HTTP error "
        "format for a 404 on the same path."),
    "delete_incident_relation": (
        "Azure answers DELETE on a relation with success even when it does not exist (idempotent); no live "
        "error can be provoked."),
    "delete_threat_intelligence_indicator": (
        "Azure answers DELETE on an indicator with success for any id, including malformed ones; no live error "
        "can be provoked."),
}

#: HTTP status -> why its error mock is synthetic (absent entries were captured live)
SYNTHETIC_STATUS: dict[str, str] = {
    "429": "Azure throttling (Retry-After) cannot be provoked on demand in a lab workspace",
}
