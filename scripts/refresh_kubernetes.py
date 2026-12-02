#!/usr/bin/env python3
"""Refresh the Kubernetes hardening controls from the live CIS source.

Purpose
-------
The threat landscape and best practices evolve, so the committed CIS control
map (data/kubernetes/controls.json) needs an explicit, reviewable refresh
path — on demand and on a schedule. This step re-fetches the authoritative
machine-readable source (the aquasecurity/kube-bench cis-2.0 config, which is
the CIS Kubernetes Benchmark v2.0 control set), re-derives the control map
keyed by the STABLE source-id (never by wording), and reports what changed:

  added            a control id we did not have before (mints NEW uuids)
  wording-only     the same control id, title/remediation text changed
                   (uuid is UNCHANGED — see below)
  removed-remapped a control id no longer in the source / renumbered to a new
                   id (reads as removed + added; the new id is a new object)

The "no reassessment on wording change" guarantee is structural: every
implemented-requirement uuid comes from v4(f"kubernetes:{domain}:req:{source_id}")
— the seed is the control's source-id and domain, never its title or
remediation text. So editing prose can only change the human-facing text; it
cannot move the uuid an assessor attached their finding to.

This step NEVER rewrites the committed scaffold (kubernetes/*.oscal.json) in
place. It writes:
  - a CANDIDATE control map   -> data/kubernetes/controls.candidate.json
  - a change report           -> data/kubernetes/refresh-report.txt
A human reviews the report, copies the candidate over controls.json if they
accept it, runs scripts/regenerate_kubernetes.py, and the gate re-checks. The
scheduled GitHub Actions job (refresh.yml) uses this same step and lands its
output in a PR for review — no auto-merge.

Deterministic from the fetch: identical source bytes yield identical candidate
bytes, so the candidate diff against the committed map is the review artefact.
"""

import argparse
import json
import sys
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DATA = REPO_ROOT / "data" / "kubernetes"
CANDIDATE = DATA / "controls.candidate.json"
REPORT = DATA / "refresh-report.txt"

# The kube-bench cis-2.0 config == the CIS Kubernetes Benchmark v2.0 controls,
# in machine-readable form, split across these files.
KUBE_BENCH_RAW = "https://raw.githubusercontent.com/aquasecurity/kube-bench/main/cfg/cis-2.0"
KUBE_BENCH_FILES = ["master.yaml", "etcd.yaml", "node.yaml", "policies.yaml"]


def _fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "cloud-services-oscal"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode()


def fetch_cis_controls() -> list[dict]:
    """Re-fetch the kube-bench cis-2.0 config and flatten to
    [{id, title, remediation}] exactly as the regenerator consumes them."""
    try:
        import yaml
    except ImportError:
        sys.exit("refresh needs PyYAML — run with .venv/bin/python (pip install yaml)")
    controls = []
    for f in KUBE_BENCH_FILES:
        data = yaml.safe_load(_fetch(f"{KUBE_BENCH_RAW}/{f}"))
        for g in data.get("groups", []) or []:
            for ch in g.get("checks", []) or []:
                cid = ch.get("id")
                if cid is None:
                    continue
                title = (ch.get("text") or "").split("\n")[0].strip()
                remediation = (ch.get("remediation") or ch.get("remedial_action") or "").strip()
                controls.append({"id": str(cid), "title": title, "remediation": remediation})
    # sort by id for byte-determinism
    controls.sort(key=lambda c: c["id"])
    return controls


def classify(committed: list[dict], fresh: list[dict]) -> dict:
    """Diff committed controls (by source-id) against fresh. A control is
    wording-only when its stripped title OR remediation text genuinely changed;
    trailing/leading whitespace and newline style are formatting noise, not
    wording edits (and never touch the uuid, which derives from source-id)."""
    def norm(s: str) -> str:
        return " ".join(s.split())

    committed_by_id = {c["id"]: c for c in committed}
    fresh_by_id = {c["id"]: c for c in fresh}

    added, wording_only, unchanged = [], [], []
    for cid in sorted(fresh_by_id):
        fresh_c = fresh_by_id[cid]
        if cid not in committed_by_id:
            added.append(cid)
        else:
            old = committed_by_id[cid]
            same_title = norm(old.get("title", "")) == norm(fresh_c.get("title", ""))
            same_remed = norm(old.get("remediation", "")) == norm(fresh_c.get("remediation", ""))
            if same_title and same_remed:
                unchanged.append(cid)
            else:
                wording_only.append({"id": cid, "old": old, "new": fresh_c})

    removed = [cid for cid in sorted(committed_by_id) if cid not in fresh_by_id]
    return {"added": added, "wording_only": wording_only, "unchanged": unchanged, "removed": removed}


def build_candidate(committed: list[dict], fresh: list[dict], changes: dict) -> list[dict]:
    """Produce the candidate map: committed entries kept in committed order,
    reworded in place (title/remediation taken from fresh, domain preserved),
    NEW controls appended with an empty domain so a human maps them before
    regenerating."""
    committed_by_id = {c["id"]: c for c in committed}
    fresh_by_id = {c["id"]: c for c in fresh}
    candidate = []
    for old in committed:
        nid = old["id"]
        if nid in fresh_by_id:
            f = fresh_by_id[nid]
            candidate.append({
                "id": old["id"],
                "domain": old["domain"],
                "title": f["title"],
                "remediation": f.get("remediation", ""),
            })
        else:
            candidate.append(old)  # removed from source: keep a record, flagged by report
    for cid in changes["added"]:
        f = fresh_by_id[cid]
        candidate.append({"id": cid, "domain": "", "title": f["title"], "remediation": f.get("remediation", "")})
    # stable order: by first-token then full id
    candidate.sort(key=lambda c: (c["id"].split(".")[0], c["id"]))
    return candidate


def write_report(changes: dict) -> None:
    from datetime import date
    lines = []
    lines.append("Kubernetes hardening refresh report")
    lines.append("=" * 60)
    lines.append(f"checked against live source: {date.today().isoformat()} (UTC)")
    lines.append(f"added (NEW uuids minted):        {len(changes['added'])}")
    for cid in changes["added"]:
        lines.append(f"    ADDED    {cid}")
    lines.append(f"removed / renumbered:            {len(changes['removed'])}")
    for cid in changes["removed"]:
        lines.append(f"    REMOVED  {cid}")
    lines.append(f"wording-only (uuid UNCHANGED):   {len(changes['wording_only'])}")
    for w in changes["wording_only"]:
        lines.append(f"    REWORD   {w['id']}")
        lines.append(f"             old: {w['old']['title'][:80]}")
        lines.append(f"             new: {w['new']['title'][:80]}")
    lines.append(f"unchanged (uuid unchanged):      {len(changes['unchanged'])}")
    lines.append("")
    lines.append("UUID-stability rule: implemented-requirement uuids derive from")
    lines.append("(domain, source-id) only. Wording-only edits below therefore do NOT")
    lines.append("move the uuid; ADDED/REMOVED entries are genuinely new/departed controls")
    lines.append("and SHOULD change the set. A added control with empty 'domain' in the")
    lines.append("candidate map must be assigned a domain by a human before regenerate.")
    REPORT.write_text("\n".join(lines) + "\n")


def main() -> int:
    ap = argparse.ArgumentParser(description="Refresh Kubernetes CIS controls from the live source")
    ap.add_argument("--no-fetch", action="store_true",
                    help="use the committed controls.json as 'fresh' input (test/train mode)")
    args = ap.parse_args()

    committed = json.loads((DATA / "controls.json").read_text())
    fresh = fetch_cis_controls() if not args.no_fetch else committed

    changes = classify(committed, fresh)
    write_report(changes)

    candidate = build_candidate(committed, fresh, changes)
    CANDIDATE.write_text(json.dumps(candidate, indent=1) + "\n")

    print(f"controls committed={len(committed)} fresh={len(fresh)}")
    print(f"  added={len(changes['added'])}  removed={len(changes['removed'])}"
          f"  wording-only={len(changes['wording_only'])}  unchanged={len(changes['unchanged'])}")
    print(f"report -> {REPORT}")
    print(f"candidate -> {CANDIDATE}   (NOT copied over controls.json; review + regenerate first)")
    if changes["added"]:
        unassigned = [c for c in candidate if c["domain"] == ""]
        print(f"NOTE: {len(unassigned)} new control(s) have empty 'domain' — assign a domain before regenerate.")
    return 0


if __name__ == "__main__":
    sys.exit(main())