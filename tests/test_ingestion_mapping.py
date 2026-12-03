"""Offline checks of the ingestion Jinja: the watermark window, the severity mapping and the sourceId.

The expressions are read from playbooks/ingestion.yaml and rendered with jinja2 over a Sentinel
incident shaped like get_incident_list's value[] entries. Two filters the FortiSOAR runtime provides
(resolveRange, picklist) are stubbed to their documented behaviour: resolveRange looks the key up in
the mapping dict, picklist returns the default it is given. The live proof is in tools/ingestion_live.py.
"""
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

import pytest

jinja2 = pytest.importorskip("jinja2")
yaml = pytest.importorskip("yaml")

REPO = Path(__file__).resolve().parent.parent
FMT = "YYYY-MM-DDTHH:mm:ss[Z]"


class _Shift:
    def __init__(self, when):
        self.when = when

    def shift(self, **kw):
        return _Shift(self.when + dt.timedelta(**kw))

    def format(self, _fmt):
        return self.when.strftime("%Y-%m-%dT%H:%M:%SZ")


class _Arrow:
    @staticmethod
    def utcnow():
        return _Shift(dt.datetime(2026, 11, 30, 12, 0, 0))


def _env():
    env = jinja2.Environment(undefined=jinja2.ChainableUndefined)
    env.filters["picklist"] = lambda _name, default: default
    env.filters["resolveRange"] = lambda value, mapping: (mapping or {}).get(value)
    env.filters["toJSON"] = lambda v: json.dumps(v)
    env.filters["e"] = lambda v: str(v)
    env.globals["arrow"] = _Arrow()
    return env


def _playbook(name_suffix):
    doc = yaml.safe_load((REPO / "playbooks/ingestion.yaml").read_text(encoding="utf-8"))
    return next(p for p in doc["playbooks"] if p["name"].endswith(name_suffix))


def _step(pb, name):
    return next(s for s in pb["steps"] if s["name"] == name)


def _incident(**props):
    base = {"title": "Sample incident", "severity": "High", "status": "New", "description": "d"}
    base.update(props)
    return {"name": "11111111-2222-3333-4444-555555555555", "properties": base}


def _window(env_setup, member):
    tpl = _env().from_string(_step(_playbook("> Fetch"), "Set Time Configuration")["vars"]["window_from"])
    ctx = {"vars": {"request": {"env_setup": env_setup}, "backfill_days": 7,
                    "steps": {"Get_Macro_Value": {"data": {"hydra:member": member}}}}}
    return tpl.render(ctx).strip()


def test_window_resumes_from_the_watermark():
    member = [{"value": "2026-11-29T08:00:00Z"}]
    assert _window(False, member) == "2026-11-29T08:00:00Z"


def test_window_cold_start_reads_the_backfill_not_the_epoch():
    assert _window(False, []) == "2026-11-23T12:00:00Z"
    assert _window(False, [{"value": "0"}]) == "2026-11-23T12:00:00Z"


def test_window_env_setup_always_reads_the_backfill():
    assert _window(True, [{"value": "2026-11-29T08:00:00Z"}]) == "2026-11-23T12:00:00Z"


def test_fetch_filter_renders_the_window():
    fetch = _step(_playbook("> Fetch"), "Fetch")
    rendered = _env().from_string(fetch["params"]["$filter"]).render(
        {"vars": {"window_from": "2026-11-29T08:00:00Z"}})
    assert rendered == "properties/lastModifiedTimeUtc ge 2026-11-29T08:00:00Z"
    top = _env().from_string(fetch["params"]["$top"]).render({"vars": {"max_items": 500}})
    assert top == "500"


@pytest.mark.parametrize("sev, want", [
    ("High", "High"), ("Medium", "Medium"), ("Low", "Low"), ("Informational", "Low"), ("Weird", "Medium"),
])
def test_severity_maps_to_the_picklist(sev, want):
    ingest = _playbook("Ingest")
    create = _step(ingest, "Create Record")
    mapping = {"high": "High", "medium": "Medium", "low": "Low", "informational": "Low"}
    tpl = _env().from_string(create["fields"]["severity"])
    got = tpl.render({"vars": {"item": _incident(severity=sev), "severity_map": mapping}})
    assert got.strip() == want


def test_source_id_is_the_prefixed_incident_arm_name():
    create = _step(_playbook("Ingest"), "Create Record")
    got = _env().from_string(create["fields"]["sourceId"]).render({"vars": {"item": _incident()}})
    assert got == "sentinel-11111111-2222-3333-4444-555555555555"


def test_name_truncates_and_defaults():
    create = _step(_playbook("Ingest"), "Create Record")
    tpl = _env().from_string(create["fields"]["name"])
    got = tpl.render({"vars": {"item": _incident(title="x" * 400)}})
    assert len(got) == 250 and got.endswith("...")  # jinja truncate counts its ellipsis
    untitled = {"name": "n", "properties": {}}
    assert tpl.render({"vars": {"item": untitled}}) == "Untitled"


def test_create_only_fields_are_not_in_fields_to_update():
    create = _step(_playbook("Ingest"), "Create Record")
    assert create["fields"]["state"] and create["fields"]["status"]
    # state (the analyst's triage) is create-only; status follows the vendor lifecycle
    # on update by decision, so it IS in __fieldsToUpdate.
    assert "state" not in create["fields"]["__fieldsToUpdate"]
    assert "status" in create["fields"]["__fieldsToUpdate"]
