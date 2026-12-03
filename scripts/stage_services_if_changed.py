#!/usr/bin/env python3
"""Stage a service-catalogue refresh only when the candidate actually differs.

Second half of the refresh process (see scripts/refresh_services.py). It compares
each provider's candidate title map with the committed one and, when they differ:

  - copies the candidate over data/<provider>/service-titles.json
  - seeds data/<provider>/service-descriptions.json with "" for every newly
    added slug, so check_gate.py names each service that still needs prose
  - writes data/<provider>/.staged-marker

A no-change run stages nothing and removes any stale marker, so a quiet week
produces no PR noise. Removals are never applied here: refresh_services.py keeps
them in the candidate, and dropping a service stays a human decision.

Exit codes
  0  no drift — nothing staged
  1  drift — title map (and description keys) staged; regenerate + PR
  2  candidate missing (refresh was never run)
"""

import argparse
import json
import shutil
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DATA = REPO_ROOT / "data"
PROVIDERS = ("aws", "azure", "gcp")


def stage(provider: str) -> int:
    data = DATA / provider
    titles = data / "service-titles.json"
    candidate = data / "service-titles.candidate.json"
    descs_path = data / "service-descriptions.json"
    marker = data / ".staged-marker"

    if not candidate.exists():
        print(f"[{provider}] no candidate; run scripts/refresh_services.py first")
        return 2

    committed = json.loads(titles.read_text())
    cand = json.loads(candidate.read_text())
    if committed == cand:
        print(f"[{provider}] unchanged; nothing to stage")
        if marker.exists():
            marker.unlink()
        return 0

    added = sorted(set(cand) - set(committed))
    retitled = [s for s in set(cand) & set(committed) if cand[s] != committed[s]]
    shutil.copy(candidate, titles)

    descs = json.loads(descs_path.read_text()) if descs_path.exists() else {}
    seeded = [s for s in added if s not in descs]
    for s in seeded:
        descs[s] = ""
    if seeded:
        descs_path.write_text(json.dumps(descs, indent=2, sort_keys=True) + "\n")

    marker.write_text("changed\n")
    print(
        f"[{provider}] staged: added={len(added)} retitled={len(retitled)} "
        f"descriptions_needed={len(seeded)}"
    )
    if seeded:
        print(f"  no description yet: {', '.join(seeded[:10])}"
              + (" ..." if len(seeded) > 10 else ""))
        print("  the gate will FAIL until each one has a sentence — that is intended")
    return 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--provider", default="all", choices=(*PROVIDERS, "all"))
    args = ap.parse_args()
    targets = PROVIDERS if args.provider == "all" else (args.provider,)
    results = [stage(p) for p in targets]
    if 2 in results:
        return 2
    return 1 if 1 in results else 0


if __name__ == "__main__":
    sys.exit(main())
