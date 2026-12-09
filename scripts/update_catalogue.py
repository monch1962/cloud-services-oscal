#!/usr/bin/env python3
"""Update a vendor catalogue end to end: the one command that keeps D9 true.

Regenerating alone is no longer enough to keep a catalogue current. Four steps
exist because skipping any one of them produced a defect that took a session to
find:

1. **Refresh** (`--refresh`) — fetch the live service lists and stage drift. Off by
   default: it hits the vendor APIs and produces a draft pull request, which is a
   deliberate, reviewed act.
2. **Documentation roots** — derived from each service's own live citations. A
   service added by a refresh has no root, so the assessment prompt falls back to
   the guessing that caused 36.9% dead links at learn.microsoft.com.
3. **Link audit** — `--audit` fetches what nothing has measured yet. Without it this
   step only re-reports from the committed measurements, which is what CI wants: no
   network, no vendor outage deciding whether the build passes. A URL nobody has
   audited publishes as `unknown`, never as `live`.
4. **Regenerate** — back-matter resources, retrieval status, and the metadata stamp.
5. **Gate** — proves the result. A newly added service with no description is
   expected to fail here; that failure is the prose being written by a human.

Usage:
    scripts/.venv/bin/python scripts/update_catalogue.py --provider aws
    scripts/.venv/bin/python scripts/update_catalogue.py --all --audit
    scripts/.venv/bin/python scripts/update_catalogue.py --all --refresh
"""

import argparse
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PROVIDERS = ("aws", "azure", "gcp", "kubernetes")


def run(label: str, *args: str, allow: tuple[int, ...] = (0,)) -> int:
    """Run one step, echoing the command so a log reads like a recipe."""
    command = " ".join(args)
    print(f"\n== {label}\n   {command}", flush=True)
    code = subprocess.run([sys.executable, *args], cwd=REPO_ROOT).returncode
    if code not in allow:
        print(f"   FAILED (exit {code})", flush=True)
    return code


def run_captured(label: str, *args: str) -> tuple[int, str]:
    """Run a step and keep its output, so a failure can be reported by name.

    The gate prints one line per check, and the reason for a failure is *which*
    check failed. Reading that from a stream is what let a description hint get
    attached to a stale-catalogue failure: the summary line asserted a cause
    nobody had verified.
    """
    command = " ".join(args)
    print(f"\n== {label}\n   {command}", flush=True)
    proc = subprocess.run([sys.executable, *args], cwd=REPO_ROOT,
                          capture_output=True, text=True)
    out = (proc.stdout or "") + (proc.stderr or "")
    print(out.rstrip(), flush=True)
    if proc.returncode:
        print(f"   FAILED (exit {proc.returncode})", flush=True)
    return proc.returncode, out


def gate_failure_report(out: str) -> list[str]:
    """Say which check failed, and name the description rule only when it fired.

    Before this, any gate failure printed "a new service with no description" --
    a cause nobody had verified. A run that failed because a *different* provider's
    catalogue was stale sent me looking for a missing sentence that did not exist.
    """
    fails = [line.strip() for line in out.splitlines() if "FAIL" in line]
    lines = ["Gate failed on: " + "; ".join(fails)] if fails else [
        "Gate failed without naming a check; see the output above."]
    if any(line.split()[0].split("-")[0] == "descriptions" for line in fails if line.split()):
        lines.append("A service with no description fails here by design: "
                     "add its sentence to data/<provider>/service-descriptions.json.")
    return lines


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--provider", choices=PROVIDERS, action="append", help="repeatable; default all assessed providers")
    ap.add_argument("--all", action="store_true", help="every provider (aws, azure, gcp, kubernetes)")
    ap.add_argument("--refresh", action="store_true", help="fetch live service lists and stage drift first")
    ap.add_argument("--audit", action="store_true", help="fetch citations nothing has measured (network)")
    ap.add_argument("--no-gate", action="store_true", help="skip the gate (for a quick local look)")
    args = ap.parse_args()

    providers = PROVIDERS if args.all else tuple(args.provider or ("aws", "azure", "gcp"))

    if args.refresh:
        joined = ",".join(providers)
        # stage_services_if_changed exits 1 when it staged drift and 0 when it did
        # not; neither is a failure of this script.
        for code in (
            run("fetch live service lists", "scripts/refresh_services.py", "--provider", joined),
            run("stage drift", "scripts/stage_services_if_changed.py", "--provider", joined, allow=(0, 1)),
        ):
            if code not in (0, 1):
                return code

    code = run("derive documentation roots", "scripts/derive_docs_roots.py")
    if code:
        return code

    audit = (
        run("audit citations (network)", "scripts/check_links.py")
        if args.audit
        else run("re-report citations from measurements", "scripts/check_links.py", "--report")
    )
    if audit:
        return audit

    for provider in providers:
        code = run(f"regenerate {provider}", f"scripts/regenerate_{provider}.py")
        if code:
            return code

    if not args.no_gate:
        code, out = run_captured("gate", "scripts/check_gate.py")
        if code:
            for line in gate_failure_report(out):
                print("\n" + line, flush=True)
            return code

    print("\nDone.", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
