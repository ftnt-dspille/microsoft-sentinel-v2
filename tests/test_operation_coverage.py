"""Coverage gate: every operation in info.json needs its input and output models, a mock that validates
against the output model (live capture, or synthetic and listed in fixtures/registry.py), an error mock,
and at least one offline test that calls it. Status-class mocks (400, 401, 403, 404, 429) are required once
for the connector.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from fixtures.registry import SYNTHETIC_ERRORS, SYNTHETIC_OPS, SYNTHETIC_STATUS  # noqa: E402
from typed import OPERATION_MODELS  # noqa: E402

INFO = json.loads((REPO / "info.json").read_text())
OPS = [o["operation"] for o in INFO["operations"]]
LIVE = REPO / "fixtures" / "live"
SYNTH = REPO / "fixtures" / "synthetic"
REQUIRED_STATUS = ("400", "401", "403", "404", "429")
GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def _test_text() -> str:
    return "\n".join(p.read_text() for p in (REPO / "tests").glob("test_*.py")
                     if p.name != "test_operation_coverage.py")


def _mock_path(op: str):
    if op in SYNTHETIC_OPS:
        return SYNTH / (op + ".json")
    return LIVE / (op + ".json")


def _error_path(op: str):
    if op in SYNTHETIC_ERRORS:
        return SYNTH / "errors" / (op + ".json")
    return LIVE / "errors" / (op + ".json")


def _declared_names(op_info) -> set:
    names = {p["name"] for p in op_info.get("parameters", [])}
    for param in op_info.get("parameters", []):
        for branch in (param.get("onchange") or {}).values():
            names.update(sub["name"] for sub in branch)
    return names


def test_every_operation_has_input_and_output_models():
    missing = [op for op in OPS if op not in OPERATION_MODELS]
    assert not missing, "no input/output model pair for: " + ", ".join(missing)


def test_input_models_match_the_declared_parameters():
    problems = []
    for op in INFO["operations"]:
        name = op["operation"]
        model_in, _ = OPERATION_MODELS[name]
        fields = {field.alias or key for key, field in model_in.model_fields.items()}
        declared = _declared_names(op)
        if declared != fields:
            problems.append("%s: info.json %s vs model %s" % (name, sorted(declared ^ fields), sorted(fields)))
    assert not problems, "\n".join(problems)


def test_every_operation_has_a_mock_that_validates():
    problems = []
    for op in OPS:
        path = _mock_path(op)
        if not path.exists():
            problems.append(op + ": no mock at " + str(path.relative_to(REPO)))
            continue
        data = json.loads(path.read_text())
        try:
            OPERATION_MODELS[op][1].model_validate(data)
        except Exception as error:
            problems.append("%s: mock does not validate (%s)" % (op, str(error).splitlines()[0][:120]))
    assert not problems, "\n".join(problems)


def test_every_operation_has_an_error_mock():
    problems = []
    for op in OPS:
        path = _error_path(op)
        if not path.exists():
            problems.append(op + ": no error mock at " + str(path.relative_to(REPO)))
            continue
        data = json.loads(path.read_text())
        if not isinstance(data.get("error"), str) or not data["error"]:
            problems.append(op + ": error mock has no error text")
        if data.get("source") not in ("live", "synthetic"):
            problems.append(op + ": error mock must say source live or synthetic")
        if data.get("source") == "synthetic" and op not in SYNTHETIC_ERRORS:
            problems.append(op + ": synthetic error mock is not explained in fixtures/registry.py")
    assert not problems, "\n".join(problems)


@pytest.mark.parametrize("code", REQUIRED_STATUS)
def test_status_class_error_mocks_exist(code):
    live = LIVE / "status" / (code + ".json")
    synth = SYNTH / "status" / (code + ".json")
    assert live.exists() or synth.exists(), "no status mock for HTTP %s" % code
    if code in SYNTHETIC_STATUS:
        assert synth.exists() and not live.exists(), "HTTP %s is synthetic: keep it in fixtures/synthetic" % code
    else:
        assert live.exists(), "HTTP %s was captured live: the live capture belongs in fixtures/live/status" % code


def test_synthetic_entries_are_explained():
    reasons = list(SYNTHETIC_OPS.values()) + list(SYNTHETIC_ERRORS.values()) + list(SYNTHETIC_STATUS.values())
    assert all(reason.strip() for reason in reasons)
    assert set(SYNTHETIC_OPS) <= set(OPS)
    assert set(SYNTHETIC_ERRORS) <= set(OPS)


def test_every_operation_is_called_by_an_offline_test():
    text = _test_text()
    untested = [op for op in OPS if not re.search(r"\b%s\b" % re.escape(op), text)]
    assert not untested, "no offline test calls: " + ", ".join(untested)


def test_fixtures_carry_no_real_identifiers():
    """Every GUID in a mock was normalised by tools/capture_sentinel.py to the zero-prefixed form."""
    bad = []
    for path in list(LIVE.rglob("*.json")) + list(SYNTH.rglob("*.json")):
        for match in GUID.findall(path.read_text()):
            if not match.lower().startswith("00000000-0000-0000-0000-"):
                bad.append("%s: %s" % (path.name, match))
    assert not bad, "GUID not sanitised: " + ", ".join(bad[:5])


def test_fixtures_carry_no_capture_dates():
    bad = []
    for path in list(LIVE.rglob("*.json")) + list(SYNTH.rglob("*.json")):
        for match in re.findall(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", path.read_text()):
            if match != "2026-01-01T00:00:00":
                bad.append("%s: %s" % (path.name, match))
    assert not bad, "timestamp not normalised: " + ", ".join(bad[:5])
