#!/usr/bin/env python3
"""Regenerate the GCP cloud-service component-definition scaffold.

Enumerates Google Cloud services from the official Google API discovery service
(www.googleapis.com/discovery/v1/apis) and filters to Google Cloud products.

Boundary (documented, auditable):
  - baseline: an API is a Google Cloud service iff its documentationLink is
    under cloud.google.com; entries whose docs live elsewhere (YouTube, Gmail,
    Maps, Ads, Play, Chrome, Workspace, Search) are excluded.
  - explicit removals: entries that link to cloud.google.com but are not cloud
    platform services (Google Play Grouping, Gemini Enterprise CX, etc.).
  - explicit additions: genuine cloud services whose docs live on a sibling
    domain (Firebase family, Web Security Scanner).

Multiple discovery versions (v1/v1beta/... ) collapse to one service component
(preferring the 'preferred' version entry). uuid is deterministic (sha256 of
the API name forced to v4); title is the display name and description is the
curated functional sentence from data/gcp/service-descriptions.json. Validates
as OSCAL 1.2.3. Records the inventory; asserts no control support.
"""

import hashlib
import json
import sys
import urllib.request
import uuid
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
TITLES_PATH = REPO_ROOT / "data" / "gcp" / "service-titles.json"
DESCRIPTIONS_PATH = REPO_ROOT / "data" / "gcp" / "service-descriptions.json"
PROWLER_PATH = REPO_ROOT / "data" / "gcp" / "prowler-checks.json"
PROWLER_REF = "../data/gcp/prowler-checks.json"
STEAMPIPE_PATH = REPO_ROOT / "data" / "gcp" / "steampipe-controls.json"
STEAMPIPE_REF = "../data/gcp/steampipe-controls.json"
ASSESSMENTS_DIR = REPO_ROOT / "data" / "gcp" / "assessment-results"
# Published URL, not the path inside our clone: a consumer outside this repo has
# to be able to follow the provenance claim (see ism_source.py). Imported here
# because these constants are defined above the helper-import block.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import ism_source  # noqa: E402

ISM_REF = ism_source.PUBLISHED
ISM_VENDORED = ism_source.VENDORED
LINK_HEALTH_PATH = REPO_ROOT / "data" / "link-health.json"
OUT_PATH = REPO_ROOT / "gcp" / "gcp-services.component-definition.oscal.json"

# Labels for the descriptive assessment prompts, rendered into component remarks.
# The same five across providers, so the remarks read identically everywhere.
NOTES_TITLES = {
    "service_overview": "Service overview",
    "service_levels": "Service levels",
    "cost_control": "Cost control",
    "performance": "Performance",
    "regulatory_controls": "Regulatory context",
}

DISCOVERY_URL = "https://www.googleapis.com/discovery/v1/apis"

# Snapshot date of the committed catalogue (matches data/<provider>/service-titles.json).
# Fixed so regeneration is byte-identical on any machine/day (CI runs in UTC).
SNAPSHOT_DATE = "2026-12-03"          # seed only; the live values are in the sidecar
DEFAULT_VERSION = "0.1.0"
META_PATH = REPO_ROOT / "data" / "gcp" / "document-metadata.json"
sys.path.insert(0, str(Path(__file__).resolve().parent))
import document_metadata  # noqa: E402 - local helper, path set above
import oscal_links  # noqa: E402 - citation helpers (D9)

# Entries that link to cloud.google.com but are not cloud platform services.
_REMOVE = {"playgrouping", "ces", "libraryagent", "cloudchannel", "jobs"}

# Genuine cloud services with docs on a sibling domain; name -> display title.
_ADD = {
    "firebase": "Firebase Management API",
    "firebaseapphosting": "Firebase App Hosting API",
    "firebasecrashlytics": "Firebase Crashlytics API",
    "firebasedatabase": "Firebase Realtime Database Management API",
    "firebasedataconnect": "Firebase SQL Connect API",
    "firebasedynamiclinks": "Firebase Dynamic Links API",
    "firebasehosting": "Firebase Hosting API",
    "firebaseml": "Firebase ML API",
    "firebaserules": "Firebase Rules API",
    "firebasestorage": "Cloud Storage for Firebase API",
    "websecurityscanner": "Web Security Scanner API",
}

# Clean up the raw discovery title into a service display name.
_TITLE_FIX = {
    "bigtableadmin": "Cloud Bigtable",
    "container": "Google Kubernetes Engine",
    "dlp": "Sensitive Data Protection (DLP)",
    "file": "Cloud Filestore",
    "looker": "Looker (Google Cloud core)",
    "managedidentities": "Managed Service for Microsoft Active Directory",
    "managedkafka": "Managed Service for Apache Kafka",
    "memcache": "Cloud Memorystore for Memcached",
    "ml": "AI Platform Training & Prediction",
    "redis": "Cloud Memorystore for Redis",
    "speech": "Cloud Speech-to-Text",
    "sqladmin": "Cloud SQL",
    "texttospeech": "Cloud Text-to-Speech",
    "translate": "Cloud Translation",
    "vision": "Cloud Vision",
    "workflowexecutions": "Workflow Executions",
}


def discover() -> list[dict]:
    req = urllib.request.Request(DISCOVERY_URL, headers={"User-Agent": "cloud-services-oscal"})
    return json.load(urllib.request.urlopen(req, timeout=60))["items"]


def _docs_host(entry: dict) -> str:
    dl = entry.get("documentationLink") or ""
    return dl.split("/")[2] if "://" in dl else ""


def discover_titles() -> dict[str, str]:
    """Fetch the live discovery set and derive slug -> display title.

    Pure: returns the map without writing anything, so the refresh workflow can
    build a candidate instead of overwriting the committed source.
    """
    items = discover()
    # A name is a Google Cloud service if ANY of its version entries links to
    # cloud.google.com (some services tag preferred at an old developers.google.com
    # entry, e.g. compute v1); pick the preferred entry within that name for the
    # title so a fresh fetch still chooses the same canonical version.
    by_name: dict[str, list[dict]] = {}
    for a in items:
        n = a["name"]
        by_name.setdefault(n, []).append(a)
    cloud: dict[str, str] = {}
    for n, entries in by_name.items():
        if n in _REMOVE:
            continue
        if n in _ADD:
            cloud[n] = _ADD[n]
            continue
        if any(_docs_host(e).endswith("cloud.google.com") for e in entries):
            chosen = next((e for e in entries if e.get("preferred")), entries[0])
            cloud[n] = chosen.get("title") or n
    for n, fix in _TITLE_FIX.items():
        if n in cloud:
            cloud[n] = fix
    return cloud


def service_titles(refresh: bool = False) -> dict[str, str]:
    """Committed slug -> display title. refresh=True refetches and rewrites the map."""
    if TITLES_PATH.exists() and not refresh:
        return json.loads(TITLES_PATH.read_text())
    cloud = discover_titles()
    TITLES_PATH.parent.mkdir(parents=True, exist_ok=True)
    TITLES_PATH.write_text(json.dumps(cloud, indent=2, sort_keys=True) + "\n")
    return cloud


# Uniform interface shared by the gate across providers: titles() returns the
# committed service->display-name map deterministically (--refresh refetches).
titles = service_titles


def descriptions() -> dict[str, str]:
    """Committed slug -> component description (curated prose, reviewed as a diff).

    A slug may map to "" (schema-valid, and honest when nothing is known); a slug
    with NO key regenerates empty and is caught by check_gate.py's description
    check, so a newly discovered service cannot ship with unowned prose.
    """
    if not DESCRIPTIONS_PATH.exists():
        return {}
    return json.loads(DESCRIPTIONS_PATH.read_text())


def prowler_by_service() -> dict[str, list]:
    """slug -> [(check_id, metadata)] from the vendored Prowler GCP catalogue.

    Prowler names GCP services by product (cloudsql, cloudstorage, gke, kms,
    vertexai); the extraction resolved each to our discovery-derived slug through
    an explicit alias map recorded in data/gcp/prowler-checks.json.
    """
    if not PROWLER_PATH.exists():
        return {}
    raw = json.loads(PROWLER_PATH.read_text())
    out: dict[str, list] = {}
    for cid, meta in raw.items():
        out.setdefault(meta["slug"], []).append((cid, meta))
    for v in out.values():
        v.sort()
    return out


def build_prowler_ci(slug: str, items: list) -> dict:
    """Control-implementation sourced from Prowler's GCP provider (Apache-2.0)."""
    reqs = []
    for cid, meta in items:
        req = {
            "uuid": v4(f"gcp:{slug}:req:prowler:{cid}"),
            "control-id": cid,
            "description": meta.get("title") or f"Prowler check {cid}.",
            "props": [{"name": "source-id", "value": cid}],
        }
        if meta.get("severity"):
            req["props"].append({"name": "severity", "value": meta["severity"]})
        if meta.get("resource_type"):
            req["props"].append({"name": "resource-type", "value": meta["resource_type"]})
        if meta.get("url"):
            req["links"] = [{"href": meta["url"], "rel": "reference"}]
        reqs.append(req)
    return {
        "uuid": v4(f"gcp:{slug}:ci:prowler"),
        "source": PROWLER_REF,
        "description": (
            "Prowler checks this service is assessed against. Third-party content "
            "under Apache-2.0, not a Google attestation; describes check scope and "
            "asserts no live compliance."
        ),
        "implemented-requirements": reqs,
    }


def steampipe_by_service() -> dict[str, list]:
    """slug -> [(control_id, metadata)] from the vendored Steampipe policy bundle.

    turbot/steampipe-mod-gcp-compliance (Apache-2.0) defines its controls under
    policy_bundle/, each with a title and framework tags (CIS, NIST 800-53, SOC 2,
    PCI). data/gcp/steampipe-controls.json is that content, keyed by control name.
    """
    if not STEAMPIPE_PATH.exists():
        return {}
    raw = json.loads(STEAMPIPE_PATH.read_text())
    out: dict[str, list] = {}
    for cid, meta in raw.items():
        out.setdefault(meta["slug"], []).append((cid, meta))
    for v in out.values():
        v.sort(key=lambda kv: kv[0])
    return out


def build_steampipe_ci(slug: str, items: list) -> dict:
    """Control-implementation sourced from the Steampipe GCP compliance mod."""
    reqs = []
    for cid, meta in items:
        req = {
            "uuid": v4(f"gcp:{slug}:req:steampipe:{cid}"),
            "control-id": cid,
            "description": meta.get("title") or f"Steampipe control {cid}.",
            "props": [{"name": "source-id", "value": cid}],
        }
        if meta.get("frameworks"):
            req["props"].append({"name": "frameworks", "value": ",".join(meta["frameworks"])})
        reqs.append(req)
    return {
        "uuid": v4(f"gcp:{slug}:ci:steampipe"),
        "source": STEAMPIPE_REF,
        "description": (
            "Steampipe GCP compliance controls that apply to this service. "
            "Third-party content under Apache-2.0, framework-tagged rather than "
            "vendor-attested; asserts no live compliance."
        ),
        "implemented-requirements": reqs,
    }


def assessment_results() -> dict[str, dict]:
    """slug -> committed LLM assessment result (data/gcp/assessment-results/).

    Written by scripts/assess-with-llm.py --provider gcp. Absent until an
    assessment has been run, which is not an error.
    """
    out: dict[str, dict] = {}
    if not ASSESSMENTS_DIR.exists():
        return out
    for path in sorted(ASSESSMENTS_DIR.glob("*.json")):
        doc = json.loads(path.read_text())
        out[doc["service"]["slug"]] = doc
    return out


def build_ism_ci(slug: str, result: dict) -> dict:
    """Third control-implementation per service, sourced from the ACSC ISM.

    Same construction as regenerate_aws.build_ism_ci: one requirement per ISM
    control id the assessment had something to say about, with `assessed-by` and
    `model` props keeping machine opinion distinguishable from a vendor
    attestation. No ISM prose is reproduced — ids are cited as identifiers.
    """
    meta = result.get("assessment", {})
    model = meta.get("model")
    assessed = (meta.get("generated") or "")[:10]
    reqs = []
    for r in result.get("requirements", []):
        req = {
            "uuid": v4(f"gcp:{slug}:req:ism:{r['control-id']}"),
            "control-id": r["control-id"],
            "description": r["statement"],
            "props": [
                {"name": "source-id", "value": r["control-id"]},
                {"name": "implementation-status", "value": r["status"]},
                {"name": "assessed-by", "value": "llm"},
            ],
        }
        if model:
            req["props"].append({"name": "model", "value": model})
        if assessed:
            req["props"].append({"name": "assessed", "value": assessed})
        for prompt_name in r.get("from", []):
            req["props"].append({"name": "prompt", "value": prompt_name})
        links = [l for l in r.get("links", []) if l.get("href")]
        if links:
            req["links"] = [
                {k: v for k, v in {
                    "href": l["href"],
                    "rel": l.get("rel", "reference"),
                    "text": l.get("title"),
                }.items() if v}
                for l in links
            ]
        reqs.append(req)
    return {
        "uuid": v4(f"gcp:{slug}:ci:ism"),
        "source": ISM_REF,
        "props": [{"name": "vendored-copy", "value": ISM_VENDORED}],
        "description": (
            "LLM-generated assessment against ACSC ISM controls this service bears "
            "on. Machine opinion about documented capabilities, not a Google "
            "attestation and not evidence that any deployment satisfies a control."
        ),
        "implemented-requirements": reqs,
    }


def notes_remarks(result: dict) -> str:
    """The descriptive prompts, rendered as component remarks (D1: not controls)."""
    blocks = []
    for name, label in NOTES_TITLES.items():
        summary = ((result.get("notes") or {}).get(name) or {}).get("summary", "").strip()
        if summary:
            blocks.append(f"{label}: {summary}")
    if not blocks:
        return ""
    return "LLM-generated assessment notes (not control claims):\n\n" + "\n\n".join(blocks)


def notes_links(result: dict, limit: int = 10) -> list[dict]:
    """Vendor documentation links gathered from the descriptive notes."""
    seen, out = set(), []
    for note in (result.get("notes") or {}).values():
        for link in note.get("links", []):
            href = (link.get("href") or "").strip()
            if not href.startswith("http") or href in seen:
                continue
            entry = {"href": href, "rel": "reference"}
            if link.get("title"):
                entry["text"] = link["title"]
            out.append(entry)
            seen.add(href)
    out.sort(key=lambda l: l["href"])
    return out[:limit]


def v4(seed: str) -> str:
    h = bytearray(hashlib.sha256(seed.encode()).digest()[:16])
    h[6] = (h[6] & 0x0F) | 0x40
    h[8] = (h[8] & 0x3F) | 0x80
    return str(uuid.UUID(bytes=bytes(h)))


def _components(names, descs, prowler, steampipe, assessments) -> list[dict]:
    out = []
    for slug in sorted(names):
        comp = {
            "uuid": v4("gcp:" + slug),
            "type": "service",
            "title": names[slug],
            "description": descs.get(slug, ""),
            "remarks": "",
        }
        cis = []
        checks = prowler.get(slug) or []
        if checks:
            cis.append(build_prowler_ci(slug, checks))
        controls = [
            (cid, meta)
            for cid, meta in (steampipe.get(slug) or [])
            if cid not in {c for c, _ in checks}
        ]
        if controls:
            cis.append(build_steampipe_ci(slug, controls))
        result = assessments.get(slug)
        if result and result.get("requirements"):
            cis.append(build_ism_ci(slug, result))
        if result:
            remarks = notes_remarks(result)
            if remarks:
                comp["remarks"] = remarks
            links = notes_links(result)
            if links:
                comp["links"] = links
        if cis:
            comp["control-implementations"] = cis
        out.append(comp)
    return out


def link_retrieval() -> dict[str, str]:
    """URL -> live | dead | unreachable, from the committed audit (D9).

    A URL the audit never saw reads `unknown` rather than `live`: the absence of a
    measurement is not a clean bill of health.
    """
    if not LINK_HEALTH_PATH.exists():
        return {}
    return json.loads(LINK_HEALTH_PATH.read_text()).get("retrieval", {})


def build(names: dict[str, str], descs=None, prowler=None, steampipe=None, assessments=None) -> dict:
    if descs is None:
        descs = descriptions()
    if prowler is None:
        prowler = prowler_by_service()
    if steampipe is None:
        steampipe = steampipe_by_service()
    if assessments is None:
        assessments = assessment_results()
    # published / last-modified / version come from the committed sidecar so the
    # build stays reproducible; the writer path moves them (document_metadata.py).
    meta = document_metadata.load(META_PATH, SNAPSHOT_DATE, DEFAULT_VERSION)
    components = _components(names, descs, prowler, steampipe, assessments)
    # D9: citations become back-matter resources; the requirement dicts are shared
    # with `components`, so rewriting them here is what changes the document.
    requirements = [
        req
        for comp in components
        for ci in comp.get("control-implementations", [])
        for req in ci.get("implemented-requirements", [])
    ]
    resources = oscal_links.build_resources("gcp", requirements, link_retrieval())
    oscal_links.rewrite_links("gcp", requirements)
    doc: dict = {
        "component-definition": {
            "uuid": v4("gcp-cloud-services|0.1.0"),
            "metadata": {
                "title": "GCP Cloud Services Component Definition (scaffold)",
                "published": meta["published"],
                "last-modified": meta["last-modified"],
                "version": meta["version"],
                "oscal-version": "1.2.3",
                "remarks": (
                    "Scaffold enumerating Google Cloud services from the official "
                    "Google API discovery service, filtered to Google Cloud products "
                    "(documentationLink under cloud.google.com, plus the documented "
                    "correction set in scripts/regenerate_gcp.py). One OSCAL service "
                    "component per API; versions collapsed. Each component carries the "
                    "display name as title, a deterministic uuid (sha256 of the API "
                    "name forced to v4), and a curated one- or two-sentence functional "
                    "description committed in data/gcp/service-descriptions.json. "
                    "Fields that accept an empty value are empty; fields OSCAL requires "
                    "non-empty when present are omitted. Records the inventory and the "
                    "function of each service; does not assert control support, "
                    "certification, or live-system state."
                ),
            },
            "components": components,
        }
    }
    if resources:
        doc["component-definition"]["back-matter"] = {"resources": resources}
    return doc


def main() -> int:
    names = service_titles("--refresh" in sys.argv)
    descs = descriptions()
    missing = sorted(set(names) - set(descs))
    # stamp() writes the file and moves published/last-modified/version in the
    # sidecar when the content changed (it does not change when it did not).
    doc = document_metadata.stamp(
        OUT_PATH, META_PATH, lambda: build(names, descs), SNAPSHOT_DATE, DEFAULT_VERSION
    )
    print(f"components: {len(doc['component-definition']['components'])}")
    if missing:
        print(
            f"WARNING: {len(missing)} service(s) have no entry in "
            f"{DESCRIPTIONS_PATH.relative_to(REPO_ROOT)} and regenerate with an empty "
            f"description; add a key (or an explicit \"\") before committing: "
            + ", ".join(missing[:8])
            + (" ..." if len(missing) > 8 else "")
        )
    print(f"wrote {OUT_PATH}")
    return 0


if __name__ == "__main__":
    sys.exit(main())