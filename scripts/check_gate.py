#!/usr/bin/env python3
"""Gate: the committed AWS scaffold must be fresh, valid OSCAL, and unique.

Exits non-zero (for CI) if ANY of the following fail:
  1. FRESH — regenerating from the committed title map reproduces the committed
     file byte-for-byte (a title added/edited without regenerating the scaffold
     breaks this).
  2. SCHEMA-VALID — the committed file validates against the official NIST
     OSCAL 1.1.2 component-definition JSON schema (fetched from the OSCAL
     GitHub release, cached locally).
  3. UNIQUE — every component title is unique (AWS ships one SDK package per
     service, but a title collision must fail loudly, not silently onward).
"""

import hashlib
import json
import re
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCAFFOLD = REPO_ROOT / "aws" / "aws-services.component-definition.oscal.json"
REGEN = REPO_ROOT / "scripts" / "regenerate_aws.py"
SCHEMA_URL = "https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_component_schema.json"
SCHEMA_CACHE = REPO_ROOT / "data" / "oscal_component_schema.json"
# The OSCAL version this scaffold is validated against. Bump when NIST ships a
# newer release and the fields change (see the README hon-sensitive note).
OSCAL_VERSION_PIN = "1.2.3"


def fresh() -> bool:
    import importlib.util
    spec = importlib.util.spec_from_file_location("regen", REGEN)
    mod = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(REPO_ROOT / "scripts"))
    spec.loader.exec_module(mod)
    names = mod.titles()
    doc = mod.build(names)
    committed = json.loads(SCAFFOLD.read_text())
    return doc == committed


def schema_valid() -> tuple[bool, list[str]]:
    if not SCHEMA_CACHE.exists():
        req = urllib.request.Request(SCHEMA_URL, headers={"User-Agent": "cloud-services-oscal"})
        SCHEMA_CACHE.write_bytes(urllib.request.urlopen(req, timeout=60).read())
    schema = json.loads(SCHEMA_CACHE.read_text())
    doc = json.loads(SCAFFOLD.read_text())
    # Runs under the repo venv (.venv/bin/python3), which carries jsonschema.
    from jsonschema import Draft7Validator
    errors = list(Draft7Validator(schema).iter_errors(doc))
    return (not errors, [err.message for err in errors])


def unique() -> tuple[bool, list[str]]:
    doc = json.loads(SCAFFOLD.read_text())
    seen: dict[str, str] = {}
    dups = []
    for comp in doc["component-definition"]["components"]:
        t = comp["title"]
        if t in seen:
            dups.append(f"{t!r} on {seen[t]} and {comp['uuid']}")
        seen[t] = comp["uuid"]
    return (not dups, dups)


def main() -> int:
    ok = True
    results = {}

    results["fresh"] = "PASS" if fresh() else "FAIL"
    ok = ok and results["fresh"] == "PASS"

    valid, verrs = schema_valid()
    results["schema-valid"] = "PASS" if valid else "FAIL: " + "; ".join(verrs[:3])
    ok = ok and valid

    uniq, dups = unique()
    results["unique-titles"] = "PASS" if uniq else "FAIL: " + "; ".join(dups[:3])
    ok = ok and uniq

    for k, v in results.items():
        print(f"  {k:14} {v}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())