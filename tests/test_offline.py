"""Offline suite: every operation against the fake ARM, error mapping, auth, payload rules.

Run with ``pytest tests/test_offline.py``. No network: the fake serves the live captures.
"""
from __future__ import annotations

import json
import re
import uuid
from pathlib import Path

import pytest

from sentinel import connections, operations
from sentinel.connector import MicrosoftSentinel
from sentinel.typed import OPERATION_MODELS
from sentinel.connections import ConnectorError

REPO = Path(__file__).resolve().parent.parent
INFO = json.loads((REPO / "info.json").read_text())
OPS = [op["operation"] for op in INFO["operations"]]
DELETE_OPS = {op for op in OPS if op.startswith("delete_")}

ALIAS = "sentinel-v2-lab-watchlist"
INCIDENT = "11111111-1111-1111-1111-111111111111"
COMMENT = "22222222-2222-2222-2222-222222222222"
RELATION = "33333333-3333-3333-3333-333333333333"
INDICATOR = "44444444-4444-4444-4444-444444444444"
ITEM = "55555555-5555-5555-5555-555555555555"
BOOKMARK_ID = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-example/providers/Microsoft.OperationalInsights/workspaces/contoso-sentinel/providers/Microsoft.SecurityInsights/bookmarks/66666666-6666-6666-6666-666666666666"

# A minimal valid input for every operation (the live run used the same shapes).
PARAMS = {
    "create_threat_intelligence_indicator": {"displayName": "Lab", "patternType": "Domain Name", "pattern": "example.com", "confidence": 50},
    "get_all_threat_intelligence_indicators": {"$top": 5},
    "get_threat_intelligence_indicator": {"id": INDICATOR},
    "update_threat_intelligence_indicator": {"id": INDICATOR, "displayName": "Lab", "patternType": "URL", "pattern": "https://example.com/x", "confidence": 60},
    "delete_threat_intelligence_indicator": {"id": INDICATOR},
    "get_incident_list": {"Severity": "High", "created_datetime": "2026-01-01T00:00:00Z"},
    "get_incident": {"incidentId": INCIDENT},
    "update_incident": {"incidentId": INCIDENT, "Severity": "Medium", "Status": "Active", "Title": "Lab", "labels": "lab-label"},
    "get_alert_list": {"incidentId": INCIDENT},
    "get_entities_list": {"incidentId": INCIDENT},
    "get_bookmarks_list": {"incidentId": INCIDENT},
    "create_incident_relations": {"incidentId": INCIDENT, "relationName": RELATION, "resourceId": BOOKMARK_ID},
    "get_all_incident_relations": {"incidentId": INCIDENT},
    "get_incident_relations": {"incidentId": INCIDENT, "relationName": RELATION},
    "update_incident_relations": {"incidentId": INCIDENT, "relationName": RELATION, "resourceId": BOOKMARK_ID},
    "delete_incident_relation": {"incidentId": INCIDENT, "relationName": RELATION},
    "create_incident_comment": {"incidentId": INCIDENT, "message": "lab comment"},
    "get_all_incident_comments": {"incidentId": INCIDENT},
    "get_incident_comment": {"incidentId": INCIDENT, "incidentcommentId": COMMENT},
    "update_incident_comment": {"incidentId": INCIDENT, "incidentcommentId": COMMENT, "message": "edited"},
    "delete_incident_comment": {"incidentId": INCIDENT, "incidentcommentId": COMMENT},
    "create_watchlist": {"watchlistAlias": ALIAS, "displayName": "Lab", "itemsSearchKey": "Account", "source": "Local file"},
    "get_all_watchlist": {},
    "get_watchlist": {"watchlistAlias": ALIAS},
    "update_watchlist": {"watchlistAlias": ALIAS, "displayName": "Lab", "itemsSearchKey": "Account", "source": "Local file"},
    "delete_watchlist": {"watchlistAlias": ALIAS},
    "create_watchlist_item": {"watchlistAlias": ALIAS, "itemsKeyValue": {"Account": "svc-example@example.com"}},
    "get_all_watchlist_items": {"watchlistAlias": ALIAS},
    "get_watchlist_item": {"watchlistAlias": ALIAS, "watchlistItemId": ITEM},
    "update_watchlist_item": {"watchlistAlias": ALIAS, "watchlistItemId": ITEM, "itemsKeyValue": {"Account": "x"}},
    "delete_watchlist_item": {"watchlistAlias": ALIAS, "watchlistItemId": ITEM},
    "execute_api_request": {"path": "/providers/Microsoft.Authorization/roleAssignments", "method": "GET", "api_version": "2022-04-01"},
}

# Operations whose live success body is the resource; the output must equal the captured mock.
EQUAL_TO_MOCK = [op for op in OPS if op not in DELETE_OPS and op != "execute_api_request"]


def _mock(op):
    for base in (REPO / "fixtures" / "live", REPO / "fixtures" / "synthetic"):
        if (base / (op + ".json")).exists():
            return json.loads((base / (op + ".json")).read_text())
    raise FileNotFoundError(op)


def run(config, op, params=None):
    return MicrosoftSentinel().execute(config, op, PARAMS[op] if params is None else params)


def test_parameter_table_covers_every_operation():
    assert set(PARAMS) == set(OPS)


@pytest.mark.parametrize("op", OPS)
def test_operation_returns_the_live_shape(config, state, op):
    state.serve = op
    out = run(config, op)
    OPERATION_MODELS[op][1].model_validate(out)
    if op in EQUAL_TO_MOCK:
        assert out == _mock(op)


@pytest.mark.parametrize("op", sorted(DELETE_OPS))
def test_delete_returns_result_text(config, state, op):
    state.serve = op
    out = run(config, op)
    assert out["result"].startswith("Deleted")


def test_execute_api_request_returns_body(config, state):
    state.serve = "execute_api_request"
    out = run(config, "execute_api_request")
    assert out == _mock("execute_api_request")


def test_execute_api_request_refuses_a_full_url(config, state):
    with pytest.raises(ConnectorError, match="full URL is refused"):
        run(config, "execute_api_request", {"path": "https://evil.example.com/x"})


@pytest.mark.parametrize("op", sorted(op for op in OPS if (REPO / "fixtures" / "live" / "errors" / (op + ".json")).exists()))
def test_every_live_error_maps_to_connector_error(config, state, op):
    """Forced 404 from the fake: the connector raises ConnectorError carrying the status."""
    state.serve = op
    state.status = 404
    with pytest.raises(ConnectorError, match="HTTP 404"):
        run(config, op)


@pytest.mark.parametrize("code", [400, 403, 429])
def test_status_mocks_surface_the_status(config, state, code):
    state.serve = "get_incident"
    state.status = code
    with pytest.raises(ConnectorError, match="HTTP %d" % code):
        run(config, "get_incident")


def test_wrong_secret_is_a_401_and_not_masked_by_the_token_cache(config, state):
    run(config, "get_incident")  # caches a good token for this configuration
    bad = dict(config, client_secret="wrong")
    with pytest.raises(ConnectorError, match="401"):
        MicrosoftSentinel().execute(bad, "get_incident", PARAMS["get_incident"])


def test_token_is_reused_across_operations(config, state):
    state.serve = "get_incident"
    run(config, "get_incident")
    state.serve = "get_watchlist"
    run(config, "get_watchlist")
    assert state.token_hits == 1


def test_missing_configuration_is_reported(config):
    bad = dict(config, WorkspaceName="")
    with pytest.raises(ConnectorError, match="WorkspaceName"):
        MicrosoftSentinel().execute(bad, "get_incident", PARAMS["get_incident"])


def test_invalid_parameters_are_a_connector_error(config):
    with pytest.raises(ConnectorError, match="Invalid parameters for get_incident"):
        MicrosoftSentinel().execute(config, "get_incident", {})


def test_create_comment_uses_a_guid_name(config, state):
    state.serve = "create_incident_comment"
    run(config, "create_incident_comment")
    method, path = state.requests[-1]
    assert method == "PUT"
    name = path.split("?")[0].rsplit("/", 1)[1]
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", name)


def test_update_incident_appends_labels_to_the_existing_ones(config, state):
    state.serve = "update_incident"
    run(config, "update_incident")
    method, path = state.requests[-1]
    assert method == "PUT" and "/incidents/" + INCIDENT in path
    body = state.bodies[-1]
    labels = body["properties"]["labels"]
    assert {"labelName": "lab-label"} in labels
    existing = _mock("get_incident")["properties"].get("labels") or []
    assert all(item in labels for item in existing)


def test_indicator_payload_builds_a_stix_pattern():
    class P:
        display_name, pattern_type, pattern = "Lab", "IPV4 Address", "203.0.113.10"
        confidence, description, source = 40, None, "Microsoft Sentinel"
        threat_intelligence_tags = "a,b"
        threat_types = None
        indicator_types = None
        labels = None
        additional_fields = {"validFrom": "2026-01-01T00:00:00Z"}
    payload = operations._indicator_payload(P)
    assert payload["properties"]["pattern"] == "[ipv4-addr:value = '203.0.113.10']"
    assert payload["properties"]["threatIntelligenceTags"] == ["a", "b"]
    assert "threatTypes" not in payload["properties"]
    assert payload["properties"]["validFrom"] == "2026-01-01T00:00:00Z"


def test_skip_token_accepts_a_next_link_or_a_bare_token():
    assert operations._skip("https://x/y?api-version=1&$skipToken=abc%3D&z=1") == "abc%3D"
    assert operations._skip("bare-token") == "bare-token"
    assert operations._skip(None) is None


def test_watchlist_item_honours_a_supplied_id(config, state):
    state.serve = "create_watchlist_item"
    run(config, "create_watchlist_item", dict(PARAMS["create_watchlist_item"], watchlistItemId=ITEM))
    assert state.requests[-1][1].split("?")[0].endswith("/watchlistItems/" + ITEM)


def test_health_check_reads_the_workspace(config, state):
    state.serve = "get_incident_list"
    assert MicrosoftSentinel().check_health(config) is True


def test_no_pyfsr_in_the_connector():
    for name in ("connector.py", "operations.py", "connections.py"):
        assert "pyfsr" not in (REPO / name).read_text()


def test_no_en_or_em_dashes_in_tracked_text():
    bad = []
    for path in REPO.rglob("*"):
        if not path.is_file() or any(part in (".venv", "dist", "mockpack", ".git", "__pycache__", ".pytest_cache") for part in path.parts):
            continue
        if path.suffix in (".png", ".gif", ".jpg", ".pyc", ".tgz"):
            continue
        try:
            text = path.read_text()
        except UnicodeDecodeError:
            continue
        if "\u2013" in text or "\u2014" in text:
            bad.append(str(path.relative_to(REPO)))
    assert not bad, "en or em dash in: " + ", ".join(bad)
