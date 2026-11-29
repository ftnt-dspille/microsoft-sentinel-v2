"""Capture live Microsoft Sentinel responses and write sanitised mocks under fixtures/live/.

    python tools/capture_sentinel.py capture        # every operation, success and error mocks
    python tools/capture_sentinel.py status         # the status-class mocks (400, 401, 403, 404)

Credentials and the workspace come from the environment (never from this file):

    SENTINEL_TENANT_ID, SENTINEL_CLIENT_ID, SENTINEL_CLIENT_SECRET,
    SENTINEL_SUBSCRIPTION_ID, SENTINEL_RESOURCE_GROUP, SENTINEL_WORKSPACE
    SENTINEL_ARM_ENDPOINT (optional, default https://management.azure.com)

Run it through a loader that exports those variables; the secret must not be echoed. Every value read from
the environment is replaced in the output (subscription, tenant and client become zero GUIDs, the resource
group and workspace become placeholders), GUIDs and ISO timestamps are normalised, and the tool refuses to
write a file that still contains a configured value.
"""
from __future__ import annotations

import json
import os
import re
import sys
import types
import uuid
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
LIVE = REPO / "fixtures" / "live"
ZERO = "00000000-0000-0000-0000-000000000000"
PLACEHOLDER_RG = "rg-example"
PLACEHOLDER_WS = "contoso-sentinel"
TIMESTAMP = "2026-01-01T00:00:00Z"


def _stub_sdk():
    """The FortiSOAR connector SDK is only on the appliance; stub the names the connector imports."""
    import logging
    if "connectors" in sys.modules:
        return

    class ConnectorError(Exception):
        pass

    core = types.ModuleType("connectors.core")
    core.__path__ = []
    mod = types.ModuleType("connectors.core.connector")
    mod.ConnectorError = ConnectorError
    mod.get_logger = lambda name: logging.getLogger(name)
    mod.Connector = type("Connector", (), {})
    connectors = types.ModuleType("connectors")
    connectors.__path__ = []
    connectors.core = core
    core.connector = mod
    sys.modules.update({"connectors": connectors, "connectors.core": core, "connectors.core.connector": mod})


def _load_package():
    """The connector directory has a hyphen-free name here; import it as the package ``sentinel``."""
    _stub_sdk()
    pkg = types.ModuleType("sentinel")
    pkg.__path__ = [str(REPO)]
    sys.modules["sentinel"] = pkg
    import importlib
    return importlib.import_module("sentinel.operations"), importlib.import_module("sentinel.connections")


def _env(name, default=""):
    value = os.environ.get(name, default).strip()
    return value


def config_from_env() -> dict:
    required = {
        "tenant_id": "SENTINEL_TENANT_ID",
        "client_id": "SENTINEL_CLIENT_ID",
        "client_secret": "SENTINEL_CLIENT_SECRET",
        "WorkspaceSubscriptionId": "SENTINEL_SUBSCRIPTION_ID",
        "WorkspaceResourceGroup": "SENTINEL_RESOURCE_GROUP",
        "WorkspaceName": "SENTINEL_WORKSPACE",
    }
    config = {key: _env(var) for key, var in required.items()}
    missing = [var for key, var in required.items() if not config[key]]
    if missing:
        sys.exit("missing environment: " + ", ".join(missing))
    config["resource"] = _env("SENTINEL_ARM_ENDPOINT", "https://management.azure.com")
    config["verify_ssl"] = True
    return config


def sanitiser(config: dict):
    """Build the replacement function for one run: configured values first, then GUIDs and timestamps."""
    real = {
        config["tenant_id"]: ZERO,
        config["client_id"]: ZERO,
        config["WorkspaceSubscriptionId"]: ZERO,
    }
    secret = config["client_secret"]
    guid_map: dict[str, str] = {}
    counter = [0]

    def guid(match):
        text = match.group(0).lower()
        if text in real:
            return real[text]
        if text not in guid_map:
            counter[0] += 1
            guid_map[text] = "00000000-0000-0000-0000-%012d" % counter[0]
        return guid_map[text]

    def clean(text: str) -> str:
        for value, replacement in real.items():
            text = text.replace(value, replacement)
            text = text.replace(value.lower(), replacement)
        text = text.replace(config["WorkspaceResourceGroup"], PLACEHOLDER_RG)
        text = text.replace(config["WorkspaceName"], PLACEHOLDER_WS)
        text = re.sub(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", guid, text)
        text = re.sub(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})?", TIMESTAMP, text)
        text = re.sub(r"\b[\w.+-]+@[\w-]+(\.[\w-]+)+", "user@example.com", text)
        return text

    def assert_clean(text: str):
        for value in [secret, config["tenant_id"], config["client_id"], config["WorkspaceSubscriptionId"],
                      config["WorkspaceResourceGroup"], config["WorkspaceName"]]:
            if value and value in text:
                raise SystemExit("refusing to write: a configured value survived sanitising")
        return text

    return clean, assert_clean


def _write(path: Path, data, clean, assert_clean):
    path.parent.mkdir(parents=True, exist_ok=True)
    text = assert_clean(clean(json.dumps(data, indent=2, sort_keys=True)))
    path.write_text(text + "\n")


def _error_text(error) -> str:
    return str(error)


def sentinel_prefix(config) -> str:
    return ("/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.OperationalInsights/workspaces/{2}"
            "/providers/Microsoft.SecurityInsights").format(
        config["WorkspaceSubscriptionId"], config["WorkspaceResourceGroup"], config["WorkspaceName"])


def run(config, mode: str):
    operations, connections = _load_package()
    clean, assert_clean = sanitiser(config)
    ops = operations.operations
    results = {}

    def call(op, params):
        try:
            return ("ok", ops[op](config, params, {}))
        except Exception as error:  # ConnectorError from the connector, or the stub
            return ("error", _error_text(error))

    if mode == "capture":
        incident = str(uuid.uuid4())
        other = str(uuid.uuid4())
        alias = "sentinel-v2-lab-watchlist"
        item_id = str(uuid.uuid4())
        rel = str(uuid.uuid4())
        indicator_id = str(uuid.uuid4())
        missing = str(uuid.uuid4())

        sentinel = ("/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.OperationalInsights/workspaces/{2}"
                    "/providers/Microsoft.SecurityInsights").format(
            config["WorkspaceSubscriptionId"], config["WorkspaceResourceGroup"], config["WorkspaceName"])
        # Setup through the generic pass-through (full ARM paths): two incidents and a bookmark to relate them.
        for inc, title in ((incident, "Sentinel v2 lab incident"), (other, "Sentinel v2 lab related incident")):
            call("execute_api_request", {"path": sentinel + "/incidents/" + inc, "method": "PUT", "body": {
                "properties": {"title": title, "severity": "Low", "status": "New",
                               "description": "lab placeholder"}}})
        bookmark = str(uuid.uuid4())
        call("execute_api_request", {"path": sentinel + "/bookmarks/" + bookmark, "method": "PUT", "body": {
            "properties": {"displayName": "lab bookmark", "created": "2026-01-01T00:00:00Z",
                           "updated": "2026-01-01T00:00:00Z", "userInfo": {"name": "lab", "email": "user@example.com"},
                           "notes": "lab placeholder"}}})
        bookmark_id = sentinel + "/bookmarks/" + bookmark

        def ok_or_log(op, params):
            status, value = call(op, params)
            if status == "ok":
                _write(LIVE / (op + ".json"), value, clean, assert_clean)
                print("ok   ", op)
                return value
            print("FAIL ", op, value[:200])
            results[op] = value
            return None

        # Watchlist and incident chain; the ids Azure returns (comment, indicator) feed the follow-up steps.
        ok_or_log("create_watchlist", {"watchlistAlias": alias, "displayName": "Lab watchlist",
                                       "itemsSearchKey": "Account", "provider": "Microsoft",
                                       "source": "Local file", "description": "lab"})
        ok_or_log("create_watchlist_item", {"watchlistAlias": alias, "watchlistItemId": item_id,
                                            "itemsKeyValue": {"Account": "svc-example@example.com"}})
        ok_or_log("get_all_watchlist", {})
        ok_or_log("get_watchlist", {"watchlistAlias": alias})
        ok_or_log("update_watchlist", {"watchlistAlias": alias, "displayName": "Lab watchlist",
                                       "itemsSearchKey": "Account", "provider": "Microsoft",
                                       "source": "Local file", "description": "lab updated"})
        ok_or_log("get_all_watchlist_items", {"watchlistAlias": alias})
        ok_or_log("get_watchlist_item", {"watchlistAlias": alias, "watchlistItemId": item_id})
        ok_or_log("update_watchlist_item", {"watchlistAlias": alias, "watchlistItemId": item_id,
                                            "itemsKeyValue": {"Account": "svc-example@example.com", "Team": "lab"}})
        ok_or_log("get_incident_list", {})
        ok_or_log("get_incident", {"incidentId": incident})
        ok_or_log("update_incident", {"incidentId": incident, "Severity": "Medium", "Status": "Active",
                                      "Title": "Sentinel v2 lab incident", "labels": "lab-label"})
        ok_or_log("get_alert_list", {"incidentId": incident})
        ok_or_log("get_entities_list", {"incidentId": incident})
        ok_or_log("get_bookmarks_list", {"incidentId": incident})
        comment = ok_or_log("create_incident_comment", {"incidentId": incident, "message": "lab comment"})
        comment_id = (comment or {}).get("name") or str(uuid.uuid4())
        ok_or_log("get_all_incident_comments", {"incidentId": incident})
        ok_or_log("get_incident_comment", {"incidentId": incident, "incidentcommentId": comment_id})
        ok_or_log("update_incident_comment", {"incidentId": incident, "incidentcommentId": comment_id,
                                              "message": "lab comment, edited"})
        related = bookmark_id
        ok_or_log("create_incident_relations", {"incidentId": incident, "relationName": rel, "resourceId": related})
        ok_or_log("get_all_incident_relations", {"incidentId": incident})
        ok_or_log("get_incident_relations", {"incidentId": incident, "relationName": rel})
        # Azure refuses to PUT over an existing relation name (409): that live error is the error mock. The
        # success mock is a PUT after the relation is deleted, so the update creates it again.
        conflict_status, conflict = call("update_incident_relations",
                                         {"incidentId": incident, "relationName": rel, "resourceId": related})
        if conflict_status == "error":
            _write(LIVE / "errors" / "update_incident_relations.json",
                   {"source": "live", "operation": "update_incident_relations", "error": conflict},
                   clean, assert_clean)
            print("err   update_incident_relations (relation exists)", conflict[:100])
        ok_or_log("delete_incident_relation", {"incidentId": incident, "relationName": rel})
        ok_or_log("update_incident_relations", {"incidentId": incident, "relationName": rel, "resourceId": related})
        indicator = ok_or_log("create_threat_intelligence_indicator",
                              {"displayName": "Lab indicator", "patternType": "Domain Name", "pattern": "example.com",
                               "source": "Microsoft Sentinel", "confidence": 50, "labels": "lab"})
        ind_id = (indicator or {}).get("name") or indicator_id
        ok_or_log("get_all_threat_intelligence_indicators", {"$top": 5})
        ok_or_log("get_threat_intelligence_indicator", {"id": ind_id})
        ok_or_log("update_threat_intelligence_indicator", {"id": ind_id, "displayName": "Lab indicator",
                                                           "patternType": "Domain Name", "pattern": "example.com",
                                                           "source": "Microsoft Sentinel", "confidence": 60})
        ok_or_log("execute_api_request", {"path": sentinel + "/incidents/" + incident, "method": "GET"})

        # Deletes: the connector's own result text is the success mock.
        for op, params in (
                ("delete_incident_comment", {"incidentId": incident, "incidentcommentId": comment_id}),
                ("delete_incident_relation", {"incidentId": incident, "relationName": rel}),
                ("delete_threat_intelligence_indicator", {"id": ind_id}),
                ("delete_watchlist_item", {"watchlistAlias": alias, "watchlistItemId": item_id}),
                ("delete_watchlist", {"watchlistAlias": alias})):
            value = ok_or_log(op, params)
            if value is not None:
                _write(LIVE / (op + ".json"), {"result": value["result"]}, clean, assert_clean)

    if mode in ("capture", "errors"):
        # One provoked failure per operation: a missing id (404) or a malformed query (400).
        missing_inc = str(uuid.uuid4())
        bad_filter = {"$orderby": "not a valid orderby ((("}
        error_cases = {
            "get_incident": ({"incidentId": missing_inc}),
            "update_incident": ({"incidentId": missing_inc, "Severity": "Low", "Status": "New", "Title": "x"}),
            "get_alert_list": ({"incidentId": missing_inc}),
            "get_entities_list": ({"incidentId": missing_inc}),
            "get_bookmarks_list": ({"incidentId": missing_inc}),
            "get_incident_list": dict(bad_filter),
            "create_incident_comment": ({"incidentId": missing_inc, "message": "x"}),
            "get_all_incident_comments": ({"incidentId": missing_inc}),
            "get_incident_comment": ({"incidentId": missing_inc, "incidentcommentId": str(uuid.uuid4())}),
            "update_incident_comment": ({"incidentId": missing_inc, "incidentcommentId": str(uuid.uuid4()),
                                         "message": "x"}),
            "delete_incident_comment": ({"incidentId": missing_inc, "incidentcommentId": str(uuid.uuid4())}),
            "create_incident_relations": ({"incidentId": missing_inc, "relationName": str(uuid.uuid4()),
                                           "resourceId": sentinel_prefix(config) + "/bookmarks/" + str(uuid.uuid4())}),
            "get_all_incident_relations": ({"incidentId": missing_inc}),
            "get_incident_relations": ({"incidentId": missing_inc, "relationName": str(uuid.uuid4())}),
            "update_incident_relations": ({"incidentId": missing_inc, "relationName": str(uuid.uuid4()),
                                           "resourceId": sentinel_prefix(config) + "/bookmarks/" + str(uuid.uuid4())}),
            "delete_incident_relation": ({"incidentId": missing_inc, "relationName": str(uuid.uuid4())}),
            "create_threat_intelligence_indicator": ({"displayName": "x", "patternType": "Domain Name",
                                                      "pattern": "example.com", "source": "Microsoft Sentinel",
                                                      "confidence": 50, "additional_fields": {"validFrom": "not a date"}}),
            "get_all_threat_intelligence_indicators": ({"$filter": "not a valid filter ((("}),
            "get_threat_intelligence_indicator": ({"id": str(uuid.uuid4())}),
            "update_threat_intelligence_indicator": ({"id": str(uuid.uuid4()), "displayName": "x",
                                                      "patternType": "Domain Name", "pattern": "example.com",
                                                      "source": "Microsoft Sentinel", "additional_fields": {"validFrom": "not a date"}}),
            "delete_threat_intelligence_indicator": ({"id": "bad id!"}),
            "create_watchlist": ({"watchlistAlias": "bad alias!", "displayName": "x", "itemsSearchKey": "Account",
                                  "provider": "Microsoft", "source": "Local file"}),
            "get_all_watchlist": ({"$skipToken": "not-a-token"}),
            "get_watchlist": ({"watchlistAlias": str(uuid.uuid4())}),
            "update_watchlist": ({"watchlistAlias": "1-bad-alias", "displayName": "x", "itemsSearchKey": "Account",
                                  "provider": "Microsoft", "source": "Local file"}),
            "delete_watchlist": ({"watchlistAlias": str(uuid.uuid4())}),
            "create_watchlist_item": ({"watchlistAlias": str(uuid.uuid4()), "itemsKeyValue": {"Account": "x"}}),
            "get_all_watchlist_items": ({"watchlistAlias": str(uuid.uuid4())}),
            "get_watchlist_item": ({"watchlistAlias": str(uuid.uuid4()), "watchlistItemId": str(uuid.uuid4())}),
            "update_watchlist_item": ({"watchlistAlias": str(uuid.uuid4()), "watchlistItemId": str(uuid.uuid4()),
                                       "itemsKeyValue": {"Account": "x"}}),
            "delete_watchlist_item": ({"watchlistAlias": str(uuid.uuid4()), "watchlistItemId": str(uuid.uuid4())}),
            "execute_api_request": ({"path": "/subscriptions/" + config["WorkspaceSubscriptionId"] + "/resourceGroups/" + config["WorkspaceResourceGroup"] + "/providers/Microsoft.OperationalInsights/workspaces/" + config["WorkspaceName"] + "/providers/Microsoft.SecurityInsights/incidents/" + missing_inc}),
        }
        for op, params in error_cases.items():
            status, value = call(op, params)
            if status == "error":
                _write(LIVE / "errors" / (op + ".json"),
                       {"source": "live", "operation": op, "error": value}, clean, assert_clean)
                print("err  ", op, value[:120])
            else:
                print("NOERR", op, "(no error from the live call; check the case)")

    if mode in ("capture", "status"):
        # Status-class mocks: 401 from a wrong client secret, the 404 from the missing resource above.
        wrong = dict(config, client_secret="wrong-secret-for-lab-capture")
        status, value = (None, None)
        try:
            operations.operations["get_incident"](wrong, {"incidentId": str(uuid.uuid4())}, {})
        except Exception as error:
            value = str(error)
        _write(LIVE / "status" / "401.json", {"source": "live", "status": 401, "error": value},
               clean, assert_clean)
        print("401  ", value[:120])
        # 403: tenant-level role assignments; the workspace-scoped app holds no role there.
        status, value = call("execute_api_request", {"path": "/providers/Microsoft.Authorization/roleAssignments",
                                                    "method": "GET", "api_version": "2022-04-01"})
        if status == "error":
            _write(LIVE / "status" / "403.json", {"source": "live", "status": 403 if "403" in value else None,
                                                  "operation": "execute_api_request", "error": value},
                   clean, assert_clean)
            print("403  ", value[:120])
        for code, op, params in ((404, "get_incident", {"incidentId": str(uuid.uuid4())}),
                                  (400, "get_incident_list", {"$orderby": "not a valid orderby((("})):
            status, value = call(op, params)
            if status == "error":
                _write(LIVE / "status" / (str(code) + ".json"),
                       {"source": "live", "status": code, "operation": op, "error": value},
                       clean, assert_clean)
                print(str(code), value[:120])
    return results


def main(argv):
    if len(argv) < 2 or argv[1] not in ("capture", "errors", "status"):
        sys.exit(__doc__)
    config = config_from_env()
    run(config, argv[1])


if __name__ == "__main__":
    main(sys.argv)
