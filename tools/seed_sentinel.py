#!/usr/bin/env python3
"""Seed the Sentinel workspace the live tests read, and write scratch/seed.json.

What it creates (placeholder data only: example.com names, TEST-NET-3 addresses, fixed lab GUIDs kept in
scratch/seed.json, never in this file):

- SeedAuth_CL rows through the lab's data collection endpoint and rule (the rule's stream is Custom-SeedAuth_CL).
  Skipped when the seed rows are already in the table, so a re-run adds nothing.
- One Sentinel incident, one bookmark and the relation that links them, one comment, a watchlist with one item.
  Each is a PUT to a fixed ID, so a re-run resets the same objects instead of adding new ones.

The Azure identity is the signed-in az CLI account (Microsoft Sentinel Contributor, Log Analytics Contributor
and Monitoring Metrics Publisher on the rule). Nothing is printed except counts and names of the seed keys.

Environment (an envrun file or the shell; names only, no values are stored in this repository):
    SENTINEL_SUBSCRIPTION_ID, SENTINEL_RESOURCE_GROUP, SENTINEL_WORKSPACE
    SENTINEL_DCE_NAME, SENTINEL_DCR_NAME     the data collection endpoint and rule for SeedAuth_CL

Usage:  python3 tools/seed_sentinel.py      (make seed)
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import urllib.request

REPO = Path(__file__).resolve().parents[1]
SEED = REPO / "scratch" / "seed.json"
API = "2023-02-01"
WATCHLIST_API = "2023-05-01-preview"
ARM = "https://management.azure.com"
SEED_HOST = "seed-host.example.com"
SEED_TABLE_STREAM = "Custom-SeedAuth_CL"
SEED_ROWS = 20
SEED_FAILURES = 12
MARKER_ALIAS = "fortisoar-live-seed"


def _env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        sys.exit(f"seed_sentinel: set {name} (see the header of tools/seed_sentinel.py)")
    return value


def _az(*args: str) -> str:
    proc = subprocess.run(["az", *args], capture_output=True, text=True)
    if proc.returncode != 0:
        sys.exit("seed_sentinel: az " + args[0] + " " + args[1] + " failed: " + proc.stderr.strip()[-300:])
    return proc.stdout.strip()


def _az_json(*args: str):
    return json.loads(_az(*args, "-o", "json"))


def _token(resource: str) -> str:
    return _az("account", "get-access-token", "--resource", resource, "--query", "accessToken", "-o", "tsv")


def _exists(url: str) -> bool:
    """True when a GET of the ARM object succeeds; a 404 is False; any other failure stops the seed."""
    proc = subprocess.run(["az", "rest", "--method", "get", "--url", url], capture_output=True, text=True)
    if proc.returncode == 0:
        return True
    if "NotFound" in proc.stderr or "404" in proc.stderr:
        return False
    sys.exit("seed_sentinel: GET failed: " + proc.stderr.strip()[-300:])


def _arm_put(url: str, body: dict) -> None:
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
        json.dump(body, fh)
        path = fh.name
    try:
        _az("rest", "--method", "put", "--url", url, "--body", "@" + path)
    finally:
        os.unlink(path)


def _seed_rows(now: datetime) -> list[dict]:
    users = ["svc-example@example.com", "alice@example.com", "bob@example.com"]
    rows = []
    for i in range(SEED_ROWS):
        failed = i < SEED_FAILURES
        rows.append({
            "TimeGenerated": (now - timedelta(minutes=5 * (i + 1))).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "Account": users[i % len(users)],
            "IPAddress": "203.0.113.50" if failed else "203.0.113.%d" % (10 + i),
            "Action": "SignIn",
            "ResultCode": "50126" if failed else "0",
            "Severity": "Medium" if failed else "Low",
            "Host": SEED_HOST,
        })
    return rows


def _seed_ids() -> dict:
    """Fixed IDs kept in scratch/seed.json: a re-run keeps them, so the same objects are reset."""
    current = json.loads(SEED.read_text(encoding="utf-8")) if SEED.is_file() else {}
    keys = ("sentinel_incident_id", "sentinel_bookmark_id", "sentinel_relation_name",
            "sentinel_comment_id", "sentinel_watchlist_item_id")
    return {key: current.get(key) or str(uuid.uuid4()) for key in keys}


def main() -> int:
    sub = _env("SENTINEL_SUBSCRIPTION_ID")
    rg = _env("SENTINEL_RESOURCE_GROUP")
    ws = _env("SENTINEL_WORKSPACE")
    dce_name = _env("SENTINEL_DCE_NAME")
    dcr_name = _env("SENTINEL_DCR_NAME")
    now = datetime.now(timezone.utc).replace(microsecond=0)

    # 1. SeedAuth_CL through the data collection endpoint and rule
    ws_id = _az("monitor", "log-analytics", "workspace", "show", "-g", rg, "-n", ws, "--query", "customerId", "-o", "tsv")
    count = _az("monitor", "log-analytics", "query", "-w", ws_id,
                "--analytics-query", f"SeedAuth_CL | where Host == '{SEED_HOST}' | count",
                "--query", "[0].Count", "-o", "tsv")
    present = int(count or 0)
    if present >= SEED_ROWS:
        print(f"seed_sentinel: SeedAuth_CL already has {present} seed rows; not ingesting")
    else:
        dce = _az_json("monitor", "data-collection", "endpoint", "show", "-g", rg, "-n", dce_name)
        dcr = _az_json("monitor", "data-collection", "rule", "show", "-g", rg, "-n", dcr_name)
        endpoint = dce["logsIngestion"]["endpoint"].rstrip("/")
        immutable = dcr["immutableId"]
        url = f"{endpoint}/dataCollectionRules/{immutable}/streams/{SEED_TABLE_STREAM}?api-version=2023-01-01"
        body = json.dumps(_seed_rows(now)).encode("utf-8")
        req = urllib.request.Request(url, data=body, method="POST", headers={
            "Authorization": "Bearer " + _token("https://monitor.azure.com/"),
            "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=120) as resp:
            if resp.status not in (200, 204):
                sys.exit(f"seed_sentinel: ingestion returned HTTP {resp.status}")
        print(f"seed_sentinel: ingested {SEED_ROWS} SeedAuth_CL rows ({SEED_FAILURES} failures)")

    # 2. incident, bookmark, relation, comment, watchlist (fixed IDs; PUT resets them)
    ids = _seed_ids()
    base = f"{ARM}/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.OperationalInsights/workspaces/{ws}"
    scope = "/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.OperationalInsights/workspaces/{2}".format(
        sub, rg, ws) + "/providers/Microsoft.SecurityInsights"
    sentinel = base + "/providers/Microsoft.SecurityInsights"
    incident = f"{sentinel}/incidents/{ids['sentinel_incident_id']}"
    _arm_put(f"{incident}?api-version={API}", {"properties": {
        "title": "FortiSOAR live seed incident", "severity": "Low", "status": "New",
        "description": "placeholder incident for the live tests"}})
    _arm_put(f"{sentinel}/bookmarks/{ids['sentinel_bookmark_id']}?api-version={API}", {"properties": {
        "displayName": "FortiSOAR live seed bookmark", "created": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "updated": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "userInfo": {"name": "lab", "email": "seed-user@example.com"}, "notes": "placeholder"}})
    relation_url = f"{incident}/relations/{ids['sentinel_relation_name']}?api-version={API}"
    if not _exists(relation_url):  # Azure refuses a PUT over an existing relation name (409)
        _arm_put(relation_url, {"properties": {"relatedResourceId": f"{scope}/bookmarks/{ids['sentinel_bookmark_id']}"}})
    _arm_put(f"{incident}/comments/{ids['sentinel_comment_id']}?api-version={API}", {"properties": {
        "message": "placeholder comment for the live tests"}})
    _arm_put(f"{sentinel}/watchlists/{MARKER_ALIAS}?api-version={WATCHLIST_API}", {"properties": {
        "displayName": "FortiSOAR live seed watchlist", "provider": "Microsoft", "source": "Local file",
        "itemsSearchKey": "Account", "description": "placeholder watchlist"}})
    _arm_put(f"{sentinel}/watchlists/{MARKER_ALIAS}/watchlistItems/{ids['sentinel_watchlist_item_id']}"
             f"?api-version={WATCHLIST_API}", {"properties": {
                 "itemsKeyValue": {"Account": "svc-example@example.com"}}})
    print("seed_sentinel: incident, bookmark, relation, comment and watchlist are in place")

    seed = json.loads(SEED.read_text(encoding="utf-8")) if SEED.is_file() else {}
    seed.update(ids)
    seed["sentinel_watchlist_alias"] = MARKER_ALIAS
    prior = json.loads(SEED.read_text(encoding="utf-8")) if SEED.is_file() else {}
    seed["sentinel_scratch_watchlist_alias"] = prior.get("sentinel_scratch_watchlist_alias") or "soc-scratch-" + uuid.uuid4().hex[:8]
    seed["sentinel_scope_path"] = scope
    seed["sentinel_bookmark_resource_path"] = f"{scope}/bookmarks/{ids['sentinel_bookmark_id']}"
    seed["sentinel_incident_path"] = f"{scope}/incidents/{ids['sentinel_incident_id']}"
    SEED.parent.mkdir(parents=True, exist_ok=True)
    SEED.write_text(json.dumps(seed, indent=2) + "\n", encoding="utf-8")
    print("seed_sentinel: wrote", ", ".join(sorted(seed)), "to", SEED)
    return 0


if __name__ == "__main__":
    sys.exit(main())
