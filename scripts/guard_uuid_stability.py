#!/usr/bin/env python3
"""Guard test: prove wording-only edits never change control UUIDs.

The "no reassessment on wording change" guarantee must be verified, not
assumed. This guard regenerates the Kubernetes component-definition twice: once
from the committed maps, once from a copy in which ONLY the human-facing prose
(title/remediation of every existing control) is rewritten while source-ids and
domains are untouched. It then asserts every implemented-requirement uuid is
byte-identical across the two runs (and the component/control-implementation
uuids too). A wording-only refresh that mints new uuids fails here.

It also asserts positive controls: adding a genuinely new control mints exactly
one new requirement uuid (and no existing one moves), and removing one drops
exactly its own uuid. Runs fully offline from committed data.
"""

import json
import shutil
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DATA = REPO_ROOT / "data" / "kubernetes"
SCAFFOLD = REPO_ROOT / "kubernetes" / "kubernetes.component-definition.oscal.json"

sys.path.insert(0, str(REPO_ROOT / "scripts"))
import regenerate_kubernetes as reg


def _reqs(doc: dict):
    out = {}
    for c in doc["component-definition"]["components"]:
        for ci in c.get("control-implementations", []):
            for r in ci.get("implemented-requirements", []):
                out[r["uuid"]] = (r["control-id"], r.get("props", [{}])[1].get("value", ""))
    return out


def _component_uuids(doc: dict):
    out = {}
    for c in doc["component-definition"]["components"]:
        out[c["title"]] = c["uuid"]
        for ci in c.get("control-implementations", []):
            out[c["title"] + "/ci"] = ci["uuid"]
    return out


def main() -> int:
    baseline = json.loads(SCAFFOLD.read_text())
    with tempfile.TemporaryDirectory() as tmp:
        tdir = Path(tmp)
        # copy committed maps
        for name in ("domains.json", "controls.json", "supplements.json"):
            shutil.copy(DATA / name, tdir / name)

        # --- run 1: committed (baseline) ---
        base = reg.build(tdir)
        base_reqs = _reqs(base)
        base_comp = _component_uuids(base)

        # --- run 2: wording-only variant (rewrite prose, keep id+domain) ---
        controls = json.loads((tdir / "controls.json").read_text())
        for c in controls:
            c["title"] = "REWORDED: " + c["title"]
            c["remediation"] = "Rewritten remediation prose for " + c["id"]
        (tdir / "controls.json").write_text(json.dumps(controls, indent=1) + "\n")
        reword = reg.build(tdir)
        reword_reqs = _reqs(reword)
        reword_comp = _component_uuids(reword)

        # --- ASSERT: every uuid identical under wording-only ---
        moved = {k: (v, reword_reqs.get(k)) for k, v in base_reqs.items() if reword_reqs.get(k) != v}
        comp_moved = {k: v for k, v in base_comp.items() if reword_comp.get(k) != v}
        if moved or comp_moved:
            print(f"FAIL: wording-only edit moved {len(moved)} requirement uuids "
                  f"and {len(comp_moved)} component uuids.")
            for k, (a, b) in list(moved.items())[:3]:
                print(f"  {k[:8]} -> {b}")
            return 1
        print(f"PASS: wording-only edit preserves all {len(base_reqs)} requirement uuids "
              f"and {len(base_comp)} component/ci uuids.")

        # --- positive control: adding one control mints exactly one new uuid ---
        controls = json.loads((tdir / "controls.json").read_text())
        controls.append({"id": "9.9.9", "domain": "control-plane",
                         "title": "NEW FUTURE CONTROL", "remediation": "new"})
        (tdir / "controls.json").write_text(json.dumps(controls, indent=1) + "\n")
        added_doc = reg.build(tdir)
        added_reqs = _reqs(added_doc)
        new_set = set(added_reqs) - set(base_reqs)
        moved_after_add = {k for k in base_reqs if added_reqs.get(k) != base_reqs[k]}
        if len(new_set) != 1 or moved_after_add:
            print(f"FAIL: adding one control -> {len(new_set)} new uuids, {len(moved_after_add)} moved.")
            return 1
        print(f"PASS: adding one control mints exactly 1 new uuid; 0 existing moved.")

        # --- positive control: removing one drops exactly its uuid ---
        controls = json.loads((tdir / "controls.json").read_text())
        controls = [c for c in controls if c["id"] != "9.9.9"]
        removed_target = [c for c in controls if c["id"] == "1.1.1"]
        controls = [c for c in controls if c["id"] != "1.1.1"]
        (tdir / "controls.json").write_text(json.dumps(controls, indent=1) + "\n")
        rem_doc = reg.build(tdir)
        rem_reqs = _reqs(rem_doc)
        dropped = set(base_reqs) - set(rem_reqs)
        moved_after_rem = {k for k in set(rem_reqs) & set(base_reqs) if rem_reqs[k] != base_reqs[k]}
        if len(dropped) != 1 or moved_after_rem:
            print(f"FAIL: removing one control -> {len(dropped)} dropped uuids, {len(moved_after_rem)} moved.")
            return 1
        print(f"PASS: removing one control drops exactly 1 uuid; 0 others moved.")

    return 0


if __name__ == "__main__":
    sys.exit(main())