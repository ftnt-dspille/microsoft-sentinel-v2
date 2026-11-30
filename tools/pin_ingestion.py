#!/usr/bin/env python3
"""Post-compile step for playbooks/ingestion.json: pin the own connector, drop box config UUIDs.

``fsrpb compile --instance`` resolves the connector version and configuration name from the
box's catalog. A shipped playbook must not carry a box configuration UUID, and must pin the
connector to info.json's version. pyfsr.connector_live does both; this script is the thin
entry point the Makefile calls after compile.

Usage: python tools/pin_ingestion.py playbooks/ingestion.json
"""
from __future__ import annotations

import json
import pathlib
import sys

from pyfsr.connector_live import pin_own_connector, strip_box_config_ids

REPO = pathlib.Path(__file__).resolve().parents[1]


def main(argv: list[str]) -> int:
    path = pathlib.Path(argv[1]) if len(argv) > 1 else REPO / "playbooks" / "ingestion.json"
    info = json.loads((REPO / "info.json").read_text(encoding="utf-8"))
    data = json.loads(path.read_text(encoding="utf-8"))
    pinned = pin_own_connector(data, info["name"], info["version"])
    stripped = strip_box_config_ids(data)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(f"{path.name}: pinned {pinned} step(s) to {info['name']} {info['version']}, "
          f"stripped {stripped} config id(s)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
