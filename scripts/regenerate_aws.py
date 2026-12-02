#!/usr/bin/env python3
"""Regenerate the AWS cloud-service component-definition scaffold.

Enumerates the canonical AWS service set from the AWS SDK for Go v2 (the most
complete machine-readable list: one service package per cloud service), maps
each slug to its display title from that package's doc.go, and emits a valid
OSCAL 1.1.2 component-definition with one `service` component per AWS service.

Only uuid/type/title are populated. uuid is deterministic (sha256 of the
service package slug, forced to v4 bits) so identical input yields identical
bytes and the catalogue diffs cleanly across regenerations. All other fields
are unpopulated. String fields are empty strings; array-valued fields (props,
links, responsible-roles, protocols, control-implementations, and the top-level
import-component-definitions / capabilities / back-matter) are OMITTED when
empty because OSCAL requires at least one item when present.

This documents the service inventory; it does not assert that any service
supports any control. The title map commits to data/aws/service-titles.json so
this script stays deterministic without re-fetching the network each run.
"""

import concurrent.futures
import hashlib
import json
import re
import sys
import urllib.request
import uuid
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
TITLES_PATH = REPO_ROOT / "data" / "aws" / "service-titles.json"
OUT_PATH = REPO_ROOT / "aws" / "aws-services.component-definition.oscal.json"

SDK_API = "https://api.github.com/repos/aws/aws-sdk-go-v2/contents/service"
SDK_RAW = "https://raw.githubusercontent.com/aws/aws-sdk-go-v2/main/service/{slug}/doc.go"

# Snapshot date of the committed catalogue (matches data/<provider>/service-titles.json).
# Fixed so regeneration is byte-identical on any machine/day (CI runs in UTC).
SNAPSHOT_DATE = "2026-12-03"

# The shared SDK support package, not a cloud service; excluded from the list.
_SKIP = {"internal"}

# Markers whose titles collide because AWS ships more than one SDK package for
# one marketing name; disambiguate the non-primary package in the title.
_TITLE_SUFFIX = {
    "elasticloadbalancingv2": " (V2)",
    "kinesisanalyticsv2": " (V2)",
    "mediapackagev2": " (V2)",
    "mediapackagevod": " (VOD)",
    "sesv2": " (V2)",
}

_MARK = re.compile(
    r"^Package (\w+) provides the API client[, ]+operations[, ]+(?:and )?parameter types(?: for)?\s*(.*)$"
)


def list_slugs() -> list[str]:
    req = urllib.request.Request(SDK_API, headers={"User-Agent": "cloud-services-oscal"})
    entries = json.load(urllib.request.urlopen(req, timeout=60))
    return sorted(e["name"] for e in entries if e["name"] not in _SKIP)


def fetch_title(slug: str) -> tuple[str, str]:
    url = SDK_RAW.format(slug=slug)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "cloud-services-oscal"})
        text = urllib.request.urlopen(req, timeout=30).read().decode("utf-8", "replace")
        comment_lines = [ln[3:].strip() for ln in text.splitlines()]
        for i, ln in enumerate(comment_lines):
            m = _MARK.match(ln)
            if m:
                parts = [m.group(2)]
                j = i + 1
                while j < len(comment_lines):
                    nxt = comment_lines[j]
                    if not nxt or nxt.startswith(("#", "[", "Package ")) or "://" in nxt:
                        break
                    parts.append(nxt)
                    if nxt.endswith(".") and (j + 1 >= len(comment_lines) or not comment_lines[j + 1]):
                        break
                    j += 1
                name = re.sub(r"\s+", " ", " ".join(p for p in parts)).strip().rstrip(".")
                name = re.sub(r"^\s*for\s+", "", name)
                return slug, name.rstrip(".")
        return slug, slug
    except Exception:
        return slug, slug


def titles() -> dict[str, str]:
    if TITLES_PATH.exists():
        names = json.loads(TITLES_PATH.read_text())
    else:
        slugs = list_slugs()
        names: dict[str, str] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
            for slug, name in ex.map(fetch_title, slugs):
                names[slug] = name
        # Manual corrections for the few doc.go titles the heuristic mangles.
        for slug, title in {
            "licensemanagerlinuxsubscriptions": "AWS License Manager Linux Subscriptions",
            "licensemanagerusersubscriptions": "AWS License Manager User Subscriptions",
            "serverlessapplicationrepository": "AWS Serverless Application Repository",
            "sagemakerinferencerouteruntime": "Amazon SageMaker Inference Router Runtime",
            "partnercentralrevenuemeasurement": "Partner Central Revenue Measurement API",
            "sagemakertrainingsessionruntime": "SageMaker Training Session Runtime",
            "mediapackage": "AWS Elemental MediaPackage",
            "odb": "AWS On-Demand Backup",
        }.items():
            names[slug] = title
        TITLES_PATH.parent.mkdir(parents=True, exist_ok=True)
        TITLES_PATH.write_text(json.dumps(names, indent=2, sort_keys=True) + "\n")
    # Apply the colliding-title disambiguation whether loaded from cache or fresh,
    # so a cached file is not silently sent through with a duplicate title.
    for slug, suffix in _TITLE_SUFFIX.items():
        names[slug] += suffix
    return names


def v4(seed: str) -> str:
    h = bytearray(hashlib.sha256(seed.encode()).digest()[:16])
    h[6] = (h[6] & 0x0F) | 0x40
    h[8] = (h[8] & 0x3F) | 0x80
    return str(uuid.UUID(bytes=bytes(h)))


def build(names: dict[str, str]) -> dict:
    now = SNAPSHOT_DATE + "T00:00:00+00:00"
    return {
        "component-definition": {
            "uuid": v4("aws-cloud-services|0.1.0"),
            "metadata": {
                "title": "AWS Cloud Services Component Definition (scaffold)",
                "published": now,
                "last-modified": now,
                "version": "0.1.0",
                "oscal-version": "1.2.3",
                "remarks": (
                    "Scaffold enumerating every AWS service in the AWS SDK for Go v2 "
                    "as an OSCAL service component. Only uuid/type/title are populated "
                    "(uuid is deterministic from the service package name; title is the "
                    "service display name; other fields are unpopulated). Fields that "
                    "accept an empty value are empty; fields that OSCAL requires to be "
                    "non-empty when present (purpose, the array-valued props, links, "
                    "responsible-roles, protocols, control-implementations, and the "
                    "top-level import-component-definitions / capabilities / back-matter) "
                    "are omitted because an empty value is schema-invalid. This records "
                    "the service inventory; it does not assert that any service supports "
                    "any control."
                ),
            },
            "components": [
                {
                    "uuid": v4("aws:" + slug),
                    "type": "service",
                    "title": names[slug],
                    "description": "",
                    # purpose omitted: MarkupLineDatatype rejects empty strings
                    "remarks": "",
                }
                for slug in sorted(names)
            ],
        }
    }


def main() -> int:
    names = titles()
    doc = build(names)
    OUT_PATH.write_text(json.dumps(doc, indent=2) + "\n")
    print(f"components: {len(doc['component-definition']['components'])}")
    print(f"wrote {OUT_PATH}")
    return 0


if __name__ == "__main__":
    sys.exit(main())