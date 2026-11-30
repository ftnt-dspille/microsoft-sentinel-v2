#!/usr/bin/env python3
"""Live proof of the Microsoft Sentinel data-ingestion playbooks on one FortiSOAR box.

Runs the four checks against the box's own Sentinel workspace and writes the counts to
scratch/ingestion-live.json (gitignored). Nothing here is written into tracked files: incident
names, run ids and tenant identifiers stay in the box and in scratch/.

    python tools/ingestion_live.py --instance <alias> deploy   # sample collection + wizard, schedule DISABLED
    python tools/ingestion_live.py --instance <alias> create   # three fresh test incidents
    python tools/ingestion_live.py --instance <alias> pull     # ingest now; report counts
    python tools/ingestion_live.py --instance <alias> edit     # analyst status + incident edit, then pull
    python tools/ingestion_live.py --instance <alias> preview  # Data Mapping preview (env_setup)
    python tools/ingestion_live.py --instance <alias> all      # deploy, create, pull x2, edit, preview

The workspace identity and secrets come from the box's Sentinel configuration (name in CONFIG).
Run it with the repo venv (pyfsr installed). ``make ingestion-live INSTANCE=<alias>`` wraps it.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import uuid
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRATCH = REPO / "scratch"
STATE = SCRATCH / "ingestion-proof.json"
RECORD = SCRATCH / "ingestion-live.json"
DATA = REPO / "playbooks" / "ingestion.json"
CONNECTOR = "microsoft-sentinel-v2"
CONFIG = "sentinel-v2-lab"
SOURCE = "Microsoft Sentinel"
SCHEDULE_NAME = "Microsoft Sentinel ingestion (test, disabled)"
CRON = "*/15 * * * *"
ANALYST_STATUS = "Investigating"


def _client(alias: str):
    import warnings

    warnings.filterwarnings("ignore")
    from pyfsr.instances import InstanceRegistry

    c = InstanceRegistry.load().client(alias)  # one client per process: each new client authenticates
    c.timeout = 120  # a busy box answers slowly; the 30 s default timed out mid-pull
    return c


def _total(c, **filters) -> int:
    r = c.get("/api/3/alerts", params={**filters, "$limit": 1})
    return int(r.get("hydra:totalItems", r.get("totalItems", 0)))


def _alerts_for(c, source_id: str) -> list[dict]:
    r = c.get("/api/3/alerts", params={"sourceId": source_id, "$limit": 10})
    return r.get("hydra:member", [])


def _value(v):
    return v.get("itemValue") if isinstance(v, dict) else v


def _scope_prefix(c) -> str:
    first = c.connectors.execute(CONNECTOR, "get_incident_list", config=CONFIG, params={"$top": 1}).data
    incident_id = first["value"][0]["id"]
    return incident_id.split("/providers/Microsoft.SecurityInsights/")[0] + "/providers/Microsoft.SecurityInsights"


def _put_incident(c, prefix: str, name: str, body: dict) -> None:
    c.connectors.execute(CONNECTOR, "execute_api_request", config=CONFIG,
                         params={"path": f"{prefix}/incidents/{name}", "method": "PUT", "body": body})


def _state() -> dict:
    return json.loads(STATE.read_text(encoding="utf-8")) if STATE.exists() else {}


def _save(state: dict) -> None:
    SCRATCH.mkdir(exist_ok=True)
    STATE.write_text(json.dumps(state, indent=2), encoding="utf-8")


def _record(key: str, value) -> None:
    rec = json.loads(RECORD.read_text(encoding="utf-8")) if RECORD.exists() else {}
    rec[key] = value
    RECORD.write_text(json.dumps(rec, indent=2, default=str), encoding="utf-8")


def cmd_deploy(c) -> dict:
    from pyfsr.connector_live import deploy_playbooks

    deploy_playbooks(c, json.loads(DATA.read_text(encoding="utf-8")))
    existing = c.connectors.ingestion_status(CONNECTOR, config=CONFIG).configured
    if existing:
        # Rebuild the per-configuration clone from the freshly deployed sample.
        c.connectors.remove_ingestion(CONNECTOR, config=CONFIG)
    res = c.connectors.ensure_ingestion(CONNECTOR, config=CONFIG, cron=CRON,
                                        schedule_name=SCHEDULE_NAME, enabled=False)
    st = c.connectors.ingestion_status(CONNECTOR, config=CONFIG, live_schedule=True)
    out = {"configured": st.configured, "schedule_enabled": st.schedule_enabled,
           "collection": res.collection_name, "ingest_playbooks": [p.name for p in res.playbooks]}
    assert st.schedule_enabled is False, "schedule must stay DISABLED after the proof"
    _record("deploy", out)
    return out


def cmd_create(c) -> dict:
    prefix = _scope_prefix(c)
    tag = time.strftime("%m%d%H%M%S")
    made = []
    for i, sev in enumerate(["High", "Medium", "Low"], 1):
        name = str(uuid.uuid4())
        _put_incident(c, prefix, name, {"properties": {
            "title": f"ingestion proof {tag} #{i}", "description": "fresh ingestion proof incident",
            "severity": sev, "status": "New"}})
        made.append({"name": name, "title": f"ingestion proof {tag} #{i}", "severity": sev})
    state = _state()
    state["created"] = made
    _save(state)
    out = {"created": len(made)}
    _record("create", out)
    return out


def _pull(c) -> dict:
    before = _total(c, source=SOURCE)
    resp = c.connectors.trigger_ingestion(CONNECTOR, config=CONFIG)
    tid = resp.get("task_id") or (resp.get("task_ids") or [None])[0]
    run = c.playbooks.wait(tid, timeout=900, interval=5)
    tree = c.playbooks.run_tree(tid)
    fetch = tree.children[0] if tree.children else None
    fetched = None
    if fetch is not None:
        env = c.playbooks.run_env(str(fetch.pk))
        d = env.model_dump() if hasattr(env, "model_dump") else env
        value = (((d["steps"].get("Fetch") or {}).get("result") or {}).get("data") or {}).get("value") or []
        fetched = len(value)
    after = _total(c, source=SOURCE)
    return {"run_status": run.status, "fetch_status": fetch.status if fetch else None,
            "records_fetched": fetched, "alerts_before": before, "alerts_after": after,
            "alerts_created": after - before}


def cmd_pull(c, label: str) -> dict:
    out = _pull(c)
    _record(label, out)
    return out


def cmd_edit(c) -> dict:
    state = _state()
    target = state["created"][1]  # the Medium incident
    sid = target["name"]
    alert = _alerts_for(c, sid)[0]
    pl = c.get("/api/3/picklists", params={"listName": alert["status"]["listName"], "$limit": 100})
    item = next(m for m in pl["hydra:member"] if m.get("itemValue") == ANALYST_STATUS)
    c.put(alert["@id"], data={"status": item["@id"]})
    prefix = _scope_prefix(c)
    _put_incident(c, prefix, sid, {"properties": {
        "title": target["title"] + " (edited)", "description": "edited by the ingestion proof",
        "severity": "Low", "status": "Active"}})
    out = {"analyst_status_set": ANALYST_STATUS}
    pull = _pull(c)
    now = _alerts_for(c, sid)
    a = now[0] if now else {}
    out.update({"pull": pull, "alerts_for_incident": len(now),
                "alert_name_updated": a.get("name", "").endswith("(edited)"),
                "alert_severity": _value(a.get("severity")), "alert_status": _value(a.get("status")),
                "analyst_status_kept": _value(a.get("status")) == ANALYST_STATUS})
    _record("edit", out)
    return out


def cmd_preview(c) -> dict:
    st = c.connectors.ingestion_status(CONNECTOR, config=CONFIG)
    before = _total(c, source=SOURCE)
    ing = st.playbooks.ingest.uuid
    resp = c.post(f"/api/triggers/1/notrigger/{ing}", data={"request": {"env_setup": True}})
    tid = resp.get("task_id") or (resp.get("task_ids") or [None])[0]
    c.playbooks.wait(tid, timeout=600, interval=5)
    tree = c.playbooks.run_tree(tid)
    env = c.playbooks.run_env(str(tree.pk))
    d = env.model_dump() if hasattr(env, "model_dump") else env
    sample = ((d["steps"].get("Return Sample") or {}).get("result") or {}).get("sample")
    out = {"sample_returned": isinstance(sample, dict) and bool(sample.get("name")),
           "sample_title_present": bool(((sample or {}).get("properties") or {}).get("title")),
           "alerts_before": before, "alerts_after": _total(c, source=SOURCE),
           "create_step_status": (d["steps"].get("Create Record") or {}).get("status", "not run")}
    _record("preview", out)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--instance", required=True, help="pyfsr registry alias of the box")
    ap.add_argument("phases", nargs="+",
                    choices=["deploy", "create", "pull", "pull_1", "pull_2", "edit", "preview", "all"])
    args = ap.parse_args(argv)
    c = _client(args.instance)
    if args.phases == ["all"]:
        phases = ["deploy", "create", "pull_1", "pull_2", "edit", "preview"]
    else:
        phases = args.phases
    results = {}
    for ph in phases:
        if ph == "deploy":
            results[ph] = cmd_deploy(c)
        elif ph == "create":
            results[ph] = cmd_create(c)
        elif ph in ("pull", "pull_1", "pull_2"):
            label = "pull_1" if ph == "pull" else ph
            results[label] = cmd_pull(c, label)
            ph = label  # nothing new since pull_1: pull_2 must fetch 0 and create 0
        elif ph == "edit":
            results[ph] = cmd_edit(c)
        elif ph == "preview":
            results[ph] = cmd_preview(c)
        print(f"{ph}: {json.dumps(results[ph], default=str)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
