#!/usr/bin/env python3
"""Stage the refreshed Kubernetes controls if (and only if) they differ from the
committed map. Writes the candidate over controls.json when there is a real
change, then prints a stable marker. Used by the kubernetes-refresh workflow to
decide whether to open a PR; a no-change week must produce no PR noise.

Exit codes:
  0  controls unchanged (candidate content-equivalent to committed) — nothing staged
  1  controls changed — candidate staged over controls.json (caller should PR)
  2  candidate file missing (refresh was never run)
"""

import json
import shutil
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DATA = REPO_ROOT / "data" / "kubernetes"
CONTROLS = DATA / "controls.json"
CANDIDATE = DATA / "controls.candidate.json"
MARKER = DATA / ".staged-marker"


def norm(x: str) -> str:
    return " ".join(x.split())


def equivalent(a: list, b: list) -> bool:
    if len(a) != len(b):
        return False
    by = {c["id"]: c for c in b}
    for c in a:
        d = by.get(c["id"])
        if d is None:
            return False
        if norm(c.get("title", "")) != norm(d.get("title", "")):
            return False
        if norm(c.get("remediation", "")) != norm(d.get("remediation", "")):
            return False
        if c.get("domain") != d.get("domain"):
            return False
    return True


def main() -> int:
    if not CANDIDATE.exists():
        print("no candidate; run scripts/refresh_kubernetes.py first")
        return 2
    committed = json.loads(CONTROLS.read_text())
    candidate = json.loads(CANDIDATE.read_text())
    if equivalent(committed, candidate):
        print("controls unchanged; nothing to stage")
        if MARKER.exists():
            MARKER.unlink()  # a previous change no longer applies; clear the gate
        return 0
    shutil.copy(CANDIDATE, CONTROLS)
    MARKER.write_text("changed\n")   # downstream regenerate + PR key off this file
    print("controls changed; candidate staged over controls.json")
    return 1


if __name__ == "__main__":
    sys.exit(main())