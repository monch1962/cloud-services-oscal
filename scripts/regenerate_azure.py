#!/usr/bin/env python3
"""Regenerate the Azure cloud-service component-definition scaffold.

Enumerates Azure services from the Azure SDK for Go `sdk/resourcemanager/` tree
(the one service package per Azure service, the same SDK-source approach as the
AWS scaffold). For each service it reads the arm-package README heading
("# Azure <Name> Module for Go") as the display title, and emits a valid OSCAL
1.2.3 component-definition with one `service` component per Azure service.

Only uuid/type/title are populated; uuid is deterministic (sha256 of the service
package slug forced to v4) so identical input yields identical bytes and the
catalogue diffs cleanly. All other fields are unpopulated, using the same
honest-scaffold rules as AWS: fields that accept an empty value are empty;
fields that OSCAL requires non-empty when present (purpose, all arrays) are
omitted. This records the service inventory; it does not assert control support.
"""

import concurrent.futures
import json
import re
import sys
import urllib.request
import uuid
import hashlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
TITLES_PATH = REPO_ROOT / "data" / "azure" / "service-titles.json"
OUT_PATH = REPO_ROOT / "azure" / "azure-services.component-definition.oscal.json"

TREE_URL = "https://api.github.com/repos/Azure/azure-sdk-for-go/git/trees/main?recursive=1"
RAW = "https://raw.githubusercontent.com/Azure/azure-sdk-for-go/main/{path}"

# Snapshot date of the committed catalogue (matches data/<provider>/service-titles.json).
# Fixed so regeneration is byte-identical on any machine/day (CI runs in UTC).
SNAPSHOT_DATE = "2026-12-03"


def service_slugs() -> tuple[list[str], dict[str, str]]:
    """Unique service slugs = first path component under sdk/resourcemanager/ that
    has an armpackage README. Derived from one recursive git-tree listing."""
    req = urllib.request.Request(TREE_URL, headers={"User-Agent": "cloud-services-oscal"})
    tree = json.load(urllib.request.urlopen(req, timeout=120))
    slugs: set[str] = set()
    paths: dict[str, str] = {}
    for node in tree.get("tree", []):
        p = node.get("path", "")
        parts = p.split("/")
        if len(parts) >= 4 and parts[:2] == ["sdk", "resourcemanager"] and parts[-1] == "README.md":
            slug = parts[2]
            slugs.add(slug)
            paths.setdefault(slug, p)
    return sorted(slugs), paths


def fetch_title(slug: str, path: str) -> tuple[str, str]:
    url = RAW.format(path=path)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "cloud-services-oscal"})
        t = urllib.request.urlopen(req, timeout=30).read().decode("utf-8", "replace")
        m = re.search(r"^#\s*Azure\s+(.+?)\s+Module for Go", t, re.M)
        if m:
            return slug, m.group(1).strip()
        m = re.search(r"^#\s*(.+)", t, re.M)
        return slug, (m.group(1).strip() if m else slug)
    except Exception:
        return slug, slug


# Title corrections / disambiguation (Azure ships more than one package per marketing
# name sometimes; keep every title unique). Documented in the README.
_TITLE = {
    "azurearcdata": "Azure Hybrid Data (Azure Arc)",
    "azuredata": "Azure Hybrid Data (SQL Data Plane)",
    "devtestlabs": "Azure Lab Services (DevTest Labs)",
    "labservices": "Azure Lab Services",
    "workloadssapvirtualinstance": "Azure Workloads SAP Virtual Instance",
    "sqlvirtualmachine": "Azure SQL Server on Azure Virtual Machines",
    "desktopvirtualization": "Azure Virtual Desktop",
}


def titles() -> dict[str, str]:
    if TITLES_PATH.exists():
        names = json.loads(TITLES_PATH.read_text())
    else:
        slugs, paths = service_slugs()
        names: dict[str, str] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
            for slug, name in ex.map(lambda s: fetch_title(s, paths[s]), slugs):
                names[slug] = name
        TITLES_PATH.parent.mkdir(parents=True, exist_ok=True)
        TITLES_PATH.write_text(json.dumps(names, indent=2, sort_keys=True) + "\n")
    # Apply documented title overrides whether loaded from cache or fresh.
    for slug, title in _TITLE.items():
        names[slug] = title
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
            "uuid": v4("azure-cloud-services|0.1.0"),
            "metadata": {
                "title": "Azure Cloud Services Component Definition (scaffold)",
                "published": now,
                "last-modified": now,
                "version": "0.1.0",
                "oscal-version": "1.2.3",
                "remarks": (
                    "Scaffold enumerating Azure services from the Azure SDK for Go "
                    "sdk/resourcemanager tree as OSCAL service components. Only "
                    "uuid/type/title are populated (uuid deterministic from the "
                    "service package name; title the service display name). Fields "
                    "that accept an empty value are empty; fields OSCAL requires "
                    "non-empty when present (purpose, all arrays) are omitted. "
                    "Records the service inventory; does not assert control support."
                ),
            },
            "components": [
                {
                    "uuid": v4("azure:" + slug),
                    "type": "service",
                    "title": names[slug],
                    "description": "",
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