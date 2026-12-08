#!/usr/bin/env python3
"""Extract a flat, deterministic control map from the vendored ACSC ISM catalogue.

The ACSC publishes the Information Security Manual as an OSCAL catalog
(https://www.cyber.gov.au/ism/oscal, mirrored at
AustralianCyberSecurityCentre/ism-oscal). That catalogue nests controls two and
three groups deep, which makes it awkward to resolve a single control-id by hand.

This script reads the vendored catalogue and writes `data/ism/controls.json`:

  id            the OSCAL control id, e.g. "ism-1182"
  label         the ISM's own label where it has one, e.g. "GOV-01"
  title         the control's title
  section       the group path, e.g. "Guidelines for networking / Gateways"
  applicability classification levels the control applies to: NC, OS, P, S, TS
  essential-eight  maturity levels the control feeds, where the ISM records them
  statement     the control's statement prose

`statement` is reproduced so the gate can prove that no ISM prose leaks into a
component-definition (`check_gate.ism_prose_leak`) — the catalogue is CC BY 4.0,
attributed in `data/ism/NOTICE-ism-oscal`, and its prose must stay in this file.

Only the vendored catalogue is authoritative. Regenerate with:

    python3 scripts/extract_ism.py
"""

import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
CATALOG = REPO_ROOT / "data" / "ism" / "ISM_catalog.json"
OUT = REPO_ROOT / "data" / "ism" / "controls.json"

NS = "https://cyber.gov.au/ns/ism/oscal/3.0"
# Order the applicability values as the ISM lists them, not alphabetically.
APPLICABILITY_ORDER = ["NC", "OS", "P", "S", "TS"]
E8_ORDER = ["ML1", "ML2", "ML3"]


def walk(groups, trail=()):
    """Yield (section_path, control) for every control at any group depth."""
    for g in groups:
        path = trail + (g.get("title", ""),)
        for c in g.get("controls") or []:
            yield path, c
        if g.get("groups"):
            yield from walk(g["groups"], path)


def prop_values(control: dict, name: str) -> list[str]:
    return [
        p["value"]
        for p in control.get("props", [])
        if p.get("name") == name and p.get("ns") == NS
    ]


def statement(control: dict) -> str:
    for part in control.get("parts", []):
        if part.get("name") == "statement" and part.get("prose"):
            return part["prose"].strip()
    return ""


def build() -> dict:
    """The extraction, from the vendored catalogue. Pure: no disk writes."""
    doc = json.loads(CATALOG.read_text())
    cat = doc["catalog"]
    meta = cat["metadata"]

    controls = []
    for path, c in walk(cat.get("groups", [])):
        applicability = prop_values(c, "applicability")
        e8 = prop_values(c, "essential-eight-applicability")
        label = ""
        for p in c.get("props", []):
            if p.get("name") == "label":
                label = p["value"]
                break
        controls.append(
            {
                "id": c["id"],
                "label": label,
                "title": c.get("title", ""),
                "section": " / ".join(p for p in path if p),
                "class": c.get("class", ""),
                "applicability": [v for v in APPLICABILITY_ORDER if v in applicability],
                "essential-eight": [v for v in E8_ORDER if v in e8],
                "statement": statement(c),
            }
        )

    return {
        "upstream": {
            "title": meta.get("title", ""),
            "version": meta.get("version", ""),
            "published": meta.get("published", ""),
            "last-modified": meta.get("last-modified", ""),
            "oscal-version": meta.get("oscal-version", ""),
            "url": "https://www.cyber.gov.au/ism/oscal",
            "mirror": "https://github.com/AustralianCyberSecurityCentre/ism-oscal",
            "licence": "CC BY 4.0",
            "notice": "data/ism/NOTICE-ism-oscal",
        },
        "control-count": len(controls),
        "controls": controls,
    }


def main() -> int:
    out = build()
    OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n")
    print(
        f"{OUT.relative_to(REPO_ROOT)}: {out['control-count']} controls "
        f"from ISM {out['upstream']['version']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
