"""Test fixtures for the Microsoft Sentinel connector.

- Stubs the FortiSOAR connector SDK so the connector imports standalone.
- Registers the hyphenated connector directory as the importable package ``sentinel``.
- Serves FakeARM on a loopback port (standard library only): the Entra ID token endpoint and the
  Microsoft.SecurityInsights paths. Each route answers with the live capture for the operation under test
  (fixtures/live/<op>.json), so the offline suite runs the same shapes the live run saw.
"""

from __future__ import annotations

import json
import re
import sys
import threading
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

CONNECTOR_DIR = Path(__file__).resolve().parent.parent
LIVE = CONNECTOR_DIR / "fixtures" / "live"
SYNTH = CONNECTOR_DIR / "fixtures" / "synthetic"

# --- stub the FortiSOAR SDK so the connector imports standalone ----------------
if "connectors" not in sys.modules:
    import logging

    _connectors = types.ModuleType("connectors")
    _connectors.__path__ = []
    _core = types.ModuleType("connectors.core")
    _core.__path__ = []
    _connector_mod = types.ModuleType("connectors.core.connector")

    class ConnectorError(Exception):
        pass

    class Connector:
        pass

    _connector_mod.ConnectorError = ConnectorError
    _connector_mod.get_logger = lambda name: logging.getLogger(name)
    _connector_mod.Connector = Connector
    _core.connector = _connector_mod
    _connectors.core = _core
    sys.modules["connectors"] = _connectors
    sys.modules["connectors.core"] = _core
    sys.modules["connectors.core.connector"] = _connector_mod

# --- make the hyphen-free directory importable as the 'sentinel' package -----
if "sentinel" not in sys.modules:
    _pkg = types.ModuleType("sentinel")
    _pkg.__path__ = [str(CONNECTOR_DIR)]
    sys.modules["sentinel"] = _pkg

from sentinel import connections  # noqa: E402

SUB = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-example"
WS = SUB + "/providers/Microsoft.OperationalInsights/workspaces/contoso-sentinel"
SI = WS + "/providers/Microsoft.SecurityInsights"
TOKEN_PATH = "/test-tenant/oauth2/v2.0/token"
GOOD_SECRET = "test-secret"

# (method, regex over the path after the Microsoft.SecurityInsights prefix, candidate operations)
_R = [
    ("GET", r"^/threatIntelligence/main/indicators$", ["get_all_threat_intelligence_indicators"]),
    ("POST", r"^/threatIntelligence/main/createIndicator$", ["create_threat_intelligence_indicator"]),
    ("GET", r"^/threatIntelligence/main/indicators/[^/]+$", ["get_threat_intelligence_indicator"]),
    ("PUT", r"^/threatIntelligence/main/indicators/[^/]+$", ["update_threat_intelligence_indicator"]),
    ("DELETE", r"^/threatIntelligence/main/indicators/[^/]+$", ["delete_threat_intelligence_indicator"]),
    ("GET", r"^/incidents$", ["get_incident_list"]),
    ("GET", r"^/incidents/[^/]+$", ["get_incident"]),
    ("PUT", r"^/incidents/[^/]+$", ["update_incident"]),
    ("POST", r"^/incidents/[^/]+/alerts$", ["get_alert_list"]),
    ("POST", r"^/incidents/[^/]+/entities$", ["get_entities_list"]),
    ("POST", r"^/incidents/[^/]+/bookmarks$", ["get_bookmarks_list"]),
    ("GET", r"^/incidents/[^/]+/relations$", ["get_all_incident_relations"]),
    ("GET", r"^/incidents/[^/]+/relations/[^/]+$", ["get_incident_relations"]),
    ("PUT", r"^/incidents/[^/]+/relations/[^/]+$", ["create_incident_relations", "update_incident_relations"]),
    ("DELETE", r"^/incidents/[^/]+/relations/[^/]+$", ["delete_incident_relation"]),
    ("GET", r"^/incidents/[^/]+/comments$", ["get_all_incident_comments"]),
    ("GET", r"^/incidents/[^/]+/comments/[^/]+$", ["get_incident_comment"]),
    ("PUT", r"^/incidents/[^/]+/comments/[^/]+$", ["create_incident_comment", "update_incident_comment"]),
    ("DELETE", r"^/incidents/[^/]+/comments/[^/]+$", ["delete_incident_comment"]),
    ("GET", r"^/watchlists$", ["get_all_watchlist"]),
    ("GET", r"^/watchlists/[^/]+$", ["get_watchlist"]),
    ("PUT", r"^/watchlists/[^/]+$", ["create_watchlist", "update_watchlist"]),
    ("DELETE", r"^/watchlists/[^/]+$", ["delete_watchlist"]),
    ("GET", r"^/watchlists/[^/]+/watchlistItems$", ["get_all_watchlist_items"]),
    ("GET", r"^/watchlists/[^/]+/watchlistItems/[^/]+$", ["get_watchlist_item"]),
    ("PUT", r"^/watchlists/[^/]+/watchlistItems/[^/]+$", ["create_watchlist_item", "update_watchlist_item"]),
    ("DELETE", r"^/watchlists/[^/]+/watchlistItems/[^/]+$", ["delete_watchlist_item"]),
    # Anything else (generic pass-through, other ARM services) is answered for execute_api_request only.
    ("GET", r".*", ["execute_api_request"]),
    ("PUT", r".*", ["execute_api_request"]),
    ("POST", r".*", ["execute_api_request"]),
    ("PATCH", r".*", ["execute_api_request"]),
    ("DELETE", r".*", ["execute_api_request"]),
]
ROUTES = [(m, re.compile(rx), ops) for m, rx, ops in _R]


class FakeState:
    def __init__(self):
        self.port = 0
        self.reset()

    def reset(self):
        self.token = "fake-token"
        self.token_hits = 0
        self.requests = []      # (method, path) for every ARM call
        self.bodies = []        # parsed JSON body of every ARM call (None when there is none)
        self.serve = None       # the operation under test; picks among candidate routes
        self.status = None      # forced HTTP status for the next ARM call (400, 401, 403, 404, 429)
        self.status_op = None   # operation whose live error text the forced status carries


STATE = FakeState()


def load_mock(op: str):
    for base in (LIVE, SYNTH):
        path = base / (op + ".json")
        if path.exists():
            return json.loads(path.read_text())
    raise FileNotFoundError(op)


def load_status(code: str) -> dict:
    for base in (LIVE / "status", SYNTH / "status"):
        path = base / (code + ".json")
        if path.exists():
            return json.loads(path.read_text())
    raise FileNotFoundError(code)


def _route(method: str, path: str):
    parsed = urlparse(path).path
    if SI in parsed:
        suffix = parsed.split(SI, 1)[1]
    else:
        suffix = parsed
    for verb, rx, ops in ROUTES:
        if verb == method and rx.match(suffix):
            if STATE.serve in ops:
                return STATE.serve
            return ops[0]
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, status, body):
        payload = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length else b""

    def _token(self):
        form = {k: v[0] for k, v in parse_qs(self._body().decode()).items()}
        STATE.token_hits += 1
        if form.get("client_secret") != GOOD_SECRET:
            self._send(401, {"error": "invalid_client",
                             "error_description": "AADSTS7000215: Invalid client secret provided."})
            return
        if form.get("grant_type") != "client_credentials" or "scope" not in form:
            self._send(400, {"error": "invalid_request"})
            return
        self._send(200, {"access_token": STATE.token, "expires_in": 3600, "token_type": "Bearer"})

    def _arm(self, method):
        raw = self._body()
        STATE.requests.append((method, self.path))
        STATE.bodies.append(json.loads(raw) if raw else None)
        if self.headers.get("Authorization") != "Bearer " + STATE.token:
            self._send(401, {"error": {"code": "InvalidAuthenticationToken", "message": "The access token is invalid."}})
            return
        if STATE.status:
            code = STATE.status
            STATE.status = None
            live = load_status(str(code))
            self._send(code, {"error": {"code": "Synthetic" if live.get("source") == "synthetic" else "Live",
                                        "message": str(live.get("error", ""))}})
            return
        op = _route(method, self.path)
        if op is None:
            self._send(404, {"error": {"code": "NotFound", "message": "no route"}})
            return
        if method == "DELETE":
            self._send(200, {})
            return
        mock = load_mock(op)
        if op == "execute_api_request":
            self._send(200, mock.get("body", {}))
            return
        self._send(200, mock)

    def do_GET(self):
        self._arm("GET")

    def do_PUT(self):
        self._arm("PUT")

    def do_POST(self):
        if urlparse(self.path).path == TOKEN_PATH:
            self._token()
            return
        self._arm("POST")

    def do_PATCH(self):
        self._arm("PATCH")

    def do_DELETE(self):
        self._arm("DELETE")


@pytest.fixture(scope="session")
def fake_arm():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    STATE.port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield "http://127.0.0.1:%d" % STATE.port
    server.shutdown()


@pytest.fixture()
def state(fake_arm):
    STATE.requests.clear()
    STATE.bodies.clear()
    STATE.token_hits = 0
    STATE.serve = None
    STATE.status = None
    connections._token_cache.clear()
    return STATE


@pytest.fixture()
def config(fake_arm):
    return {
        "resource": fake_arm,
        "authority_host": fake_arm,
        "tenant_id": "test-tenant",
        "client_id": "test-client",
        "client_secret": GOOD_SECRET,
        "WorkspaceSubscriptionId": "00000000-0000-0000-0000-000000000000",
        "WorkspaceResourceGroup": "rg-example",
        "WorkspaceName": "contoso-sentinel",
        "verify_ssl": False,
    }
