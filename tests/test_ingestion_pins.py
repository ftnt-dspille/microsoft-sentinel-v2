"""Shipped ingestion playbooks: no box config IDs, connector pinned to info.json, wizard contract.

Reads playbooks/ingestion.json (the compiled, pinned collection the Data Ingestion Wizard clones)
and playbooks/ingestion.yaml (its source). The generator check rebuilds the YAML from
tools/build_ingestion.py and requires the committed file to match it.
"""
from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
CONNECTOR = "microsoft-sentinel-v2"


def _info():
    return json.loads((REPO / "info.json").read_text(encoding="utf-8"))


def _doc():
    return json.loads((REPO / "playbooks/ingestion.json").read_text(encoding="utf-8"))


def _workflows():
    for coll in _doc().get("data", []):
        for wf in coll.get("workflows", []):
            yield coll, wf


def _steps():
    for _coll, wf in _workflows():
        for st in wf.get("steps", []):
            yield wf["name"], st["name"], st.get("arguments") or {}


def _step(workflow_suffix, name):
    for coll, wf in _workflows():
        if wf["name"].endswith(workflow_suffix):
            for st in wf["steps"]:
                if st["name"] == name:
                    return st.get("arguments") or {}
    raise AssertionError(f"no step {name!r} in a workflow ending {workflow_suffix!r}")


def test_no_box_config_ids():
    bad = [(w, s) for w, s, a in _steps() if isinstance(a.get("config"), str) and UUID.match(a["config"])]
    assert not bad, f"box config UUIDs in ingestion.json (use config ''): {bad}"


def test_own_connector_pinned_to_info_version():
    info = _info()
    bad = [(w, s, a.get("version")) for w, s, a in _steps()
           if a.get("connector") == info["name"] and a.get("version") != info["version"]]
    assert not bad, f"steps not pinned to {info['version']}: {bad}"
    assert any(a.get("connector") == CONNECTOR for _w, _s, a in _steps()), "no step calls the connector"


def test_collection_name_matches_wizard_sample_convention():
    info = _info()
    names = [c.get("name") for c in _doc()["data"]]
    assert names == [f"Sample - {info['label']} - {info['version']}"], names


def test_ingestion_tags_present():
    info = _info()
    tagged = {wf["name"]: set(wf.get("recordTags") or []) for _c, wf in _workflows()}
    for name, tags in tagged.items():
        assert "dataingestion" in tags and info["name"] in tags, (name, tags)
    ingest = [n for n, t in tagged.items() if "ingest" in t]
    fetch = [n for n, t in tagged.items() if "fetch" in t]
    assert len(ingest) == 1 and len(fetch) == 1, (ingest, fetch)


def test_fetch_lists_incidents_modified_since_watermark():
    fetch = _step("> Microsoft Sentinel > Fetch", "Fetch")
    assert fetch["connector"] == CONNECTOR
    assert fetch["operation"] == "get_incident_list"
    params = fetch["params"]
    assert "properties/lastModifiedTimeUtc ge" in params["$filter"]
    assert "vars.window_from" in params["$filter"]
    assert params["$orderby"] == "properties/lastModifiedTimeUtc asc"
    assert "max_items" in params["$top"]


def test_window_cap_fails_the_run_rather_than_advance():
    wf = next(wf for _c, wf in _workflows() if wf["name"].endswith("> Fetch"))
    cap = next(s for s in wf["steps"] if s["name"] == "Within Cap")
    assert "max_items" in json.dumps(cap)


def test_create_record_upserts_on_source_id_and_keeps_triage():
    create = _step("Microsoft Sentinel > Ingest", "Create Record")
    assert create["operation"] == "Overwrite"  # the compiled form of is_upsert
    assert create["collection"].endswith("/alerts")
    fields = create["resource"]
    # sentinel- keeps these sourceIds distinct from the other sources' GUID-shaped ids
    assert fields["sourceId"] == "sentinel-{{ vars.item.name | string }}"
    fields_to_update = fields["__fieldsToUpdate"]
    assert "state" not in fields_to_update, fields_to_update  # triage state is never reset
    assert "status" in fields_to_update  # the vendor incident lifecycle follows the source
    assert "severity" in fields_to_update and "name" in fields_to_update


def test_watermark_advances_last():
    ingest = next(wf for _c, wf in _workflows() if "ingest" in (wf.get("recordTags") or []))
    names = [s["name"] for s in ingest["steps"]]
    assert names[-1] == "Update Last Pull Time", names
    assert names.index("Create Record") < names.index("Update Last Pull Time")


def test_generated_yaml_matches_generator():
    pytest.importorskip("fsr_playbooks.ingestion_template", reason="framework not installed")
    spec = importlib.util.spec_from_file_location("build_ingestion", REPO / "tools" / "build_ingestion.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    expected = mod.HEADER + __import__("yaml").dump(
        mod.build(), Dumper=mod._Dumper, sort_keys=False, allow_unicode=True, width=100)
    assert (REPO / "playbooks/ingestion.yaml").read_text(encoding="utf-8") == expected, \
        "playbooks/ingestion.yaml is stale: run tools/build_ingestion.py"
