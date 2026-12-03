#!/usr/bin/env python3
"""Gate: every committed cloud-service scaffold must be fresh, valid OSCAL, unique.

Exits non-zero (for CI) if ANY provider fails ANY check:
  1. FRESH — regenerating from the committed title map reproduces the committed
     file byte-for-byte (a title added/edited without regenerating the scaffold
     breaks this).
  2. SCHEMA-VALID — the committed file validates against the official NIST
     OSCAL 1.2.3 component-definition JSON schema (cached under data/).
  3. UNIQUE — every component title is unique within its provider.
  4. DESCRIPTIONS — where a provider commits data/<provider>/service-descriptions.json,
     every component carries a non-empty, single-line, URL-free description.
     Inactive for providers with no such map, so the check activates with the data.
  5. VERSION — the scaffold declares the pinned OSCAL version (1.2.3).
"""

import importlib.util
import json
import sys
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_URL = "https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_component_schema.json"
SCHEMA_CACHE = REPO_ROOT / "data" / "oscal_component_schema.json"
# The OSCAL version every scaffold is validated against. Bump when NIST ships a
# newer release and the fields change (see the README honest-scaffold note).
OSCAL_VERSION_PIN = "1.2.3"

# provider -> (regenerator script name, scaffold path)
PROVIDERS = [
    ("aws", "regenerate_aws.py", "aws/aws-services.component-definition.oscal.json"),
    ("azure", "regenerate_azure.py", "azure/azure-services.component-definition.oscal.json"),
    ("gcp", "regenerate_gcp.py", "gcp/gcp-services.component-definition.oscal.json"),
    ("kubernetes", "regenerate_kubernetes.py", "kubernetes/kubernetes.component-definition.oscal.json"),
]


def _load_module(script: str):
    spec = importlib.util.spec_from_file_location(script[:-3], REPO_ROOT / "scripts" / script)
    mod = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(REPO_ROOT / "scripts"))
    spec.loader.exec_module(mod)
    return mod


def fresh(script: str, scaffold: Path) -> bool:
    mod = _load_module(script)
    if hasattr(mod, "titles"):
        names = mod.titles()  # deterministic: reads committed title map (no --refresh in argv)
        doc = mod.build(names)
    else:
        # Self-contained regenerator (kubernetes: reads committed data maps).
        doc = mod.build()
    committed = json.loads(scaffold.read_text())
    return doc == committed


def schema_valid(doc: dict) -> tuple[bool, list[str]]:
    if not SCHEMA_CACHE.exists():
        req = urllib.request.Request(SCHEMA_URL, headers={"User-Agent": "cloud-services-oscal"})
        SCHEMA_CACHE.write_bytes(urllib.request.urlopen(req, timeout=60).read())
    schema = json.loads(SCHEMA_CACHE.read_text())
    # The OSCAL schema uses Java/XSD-style \\p{L} unicode-class patterns (e.g.
    # TokenDatatype) which the stdlib `re` engine cannot compile. jsonschema's
    # `pattern` keyword calls `re.search` via jsonschema._keywords; swap in the
    # `regex` module (a drop-in supporting \\p) so schema validity is real.
    import regex as _regex
    import jsonschema._keywords as _kw
    _kw.re = _regex
    # Runs under the repo venv (.venv/bin/python3), which carries jsonschema.
    from jsonschema import Draft7Validator
    errors = list(Draft7Validator(schema).iter_errors(doc))
    return (not errors, [e.message for e in errors])


def descriptions(provider: str, doc: dict) -> tuple[bool, list[str]]:
    """Providers that commit a service-descriptions map must ship real prose.

    Active only where data/<provider>/service-descriptions.json exists, so the
    name-only AWS/Azure catalogues are unaffected. An explicit "" in the map is
    allowed at regeneration time but fails here: a committed catalogue must not
    carry empty descriptions.
    """
    if not (REPO_ROOT / "data" / provider / "service-descriptions.json").exists():
        return (True, [])
    errs = []
    for comp in doc["component-definition"]["components"]:
        d = comp.get("description", "")
        if not d.strip():
            errs.append(f"{comp['title']!r}: empty description")
        elif "\n" in d or "\t" in d:
            errs.append(f"{comp['title']!r}: description is not a single line")
        elif d != d.strip():
            errs.append(f"{comp['title']!r}: description has outer whitespace")
        elif "http://" in d or "https://" in d:
            errs.append(f"{comp['title']!r}: description embeds a URL (use links)")
    return (not errs, errs)


def unique(doc: dict) -> tuple[bool, list[str]]:
    dups = []
    # component titles unique within the provider
    seen_title: dict[str, str] = {}
    for comp in doc["component-definition"]["components"]:
        t = comp["title"]
        if t in seen_title:
            dups.append(f"title {t!r} on {seen_title[t][:8]} and {comp['uuid'][:8]}")
        seen_title[t] = comp["uuid"]
    # control-id uniqueness is per COMPONENT, not per provider: one component may
    # not claim the same control twice (across its control-implementations), but
    # two components legitimately share a control (the same AWS Security Hub
    # control can apply to several services). The earlier provider-wide rule made
    # any shared control unrepresentable.
    seen_cid: dict[tuple[str, str], str] = {}
    for comp in doc["component-definition"]["components"]:
        for ci in comp.get("control-implementations", []):
            for r in ci.get("implemented-requirements", []):
                cid = r.get("control-id", "")
                key = (comp["uuid"], cid)
                if key in seen_cid:
                    dups.append(
                        f"control-id {cid!r} claimed twice by component {comp['title']!r}"
                    )
                seen_cid[key] = comp["uuid"]
    return (not dups, dups)


def main() -> int:
    ok = True
    for provider, script, rel in PROVIDERS:
        scaffold = REPO_ROOT / rel
        print(f"[{provider}]")

        f = fresh(script, scaffold)
        print(f"  fresh          {'PASS' if f else 'FAIL'}")
        ok = ok and f

        doc = json.loads(scaffold.read_text())
        valid, verrs = schema_valid(doc)
        print(f"  schema-valid   {'PASS' if valid else 'FAIL: ' + '; '.join(verrs[:2])}")
        ok = ok and valid

        uq, dups = unique(doc)
        print(f"  unique-titles  {'PASS' if uq else 'FAIL: ' + '; '.join(dups[:3])}")
        ok = ok and uq

        dv, derrs = descriptions(provider, doc)
        if (REPO_ROOT / "data" / provider / "service-descriptions.json").exists():
            print(f"  descriptions   {'PASS' if dv else 'FAIL: ' + '; '.join(derrs[:3])}")
            ok = ok and dv

        n = len(doc["component-definition"]["components"])
        ver = doc["component-definition"]["metadata"]["oscal-version"]
        if ver != OSCAL_VERSION_PIN:
            print(f"  oscal-version  FAIL (declared {ver}, pin {OSCAL_VERSION_PIN})")
            ok = False
        else:
            print(f"  oscal-version  PASS ({ver}) — {n} components")

    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())