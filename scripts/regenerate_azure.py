#!/usr/bin/env python3
"""Regenerate the Azure cloud-service component-definition scaffold.

Enumerates Azure services from the Azure SDK for Go `sdk/resourcemanager/` tree
(the one service package per Azure service, the same SDK-source approach as the
AWS scaffold). For each service it reads the arm-package README heading
("# Azure <Name> Module for Go") as the display title, and emits a valid OSCAL
1.2.3 component-definition with one `service` component per Azure service.

Only uuid/type/title are populated by derivation; description comes from the
curated map in data/azure/service-descriptions.json, and control-implementations
come from the vendored PSRule, Prowler and Azure Policy catalogues. uuid is deterministic
(sha256 of the service package slug forced to v4) so identical input yields
identical bytes and the catalogue diffs cleanly. All other fields are
unpopulated, using the same honest-scaffold rules as AWS: fields that accept an
empty value are empty; fields that OSCAL requires non-empty when present
(purpose, all arrays) are omitted. This records the service inventory; it does
not assert control support.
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
DESCRIPTIONS_PATH = REPO_ROOT / "data" / "azure" / "service-descriptions.json"
PSRULE_PATH = REPO_ROOT / "data" / "azure" / "psrule-rules.json"
PSRULE_REF = "../data/azure/psrule-rules.json"
PROWLER_PATH = REPO_ROOT / "data" / "azure" / "prowler-checks.json"
PROWLER_REF = "../data/azure/prowler-checks.json"
AZPOLICY_PATH = REPO_ROOT / "data" / "azure" / "azure-policy.json"
AZPOLICY_REF = "../data/azure/azure-policy.json"
ASSESSMENTS_DIR = REPO_ROOT / "data" / "azure" / "assessment-results"
# Published URL, not the path inside our clone: a consumer outside this repo has
# to be able to follow the provenance claim (see ism_source.py). Imported here
# because these constants are defined above the helper-import block.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import ism_source  # noqa: E402

ISM_REF = ism_source.PUBLISHED
ISM_VENDORED = ism_source.VENDORED
LINK_HEALTH_PATH = REPO_ROOT / "data" / "link-health.json"
OUT_PATH = REPO_ROOT / "azure" / "azure-services.component-definition.oscal.json"

# Labels for the descriptive assessment prompts, rendered into component remarks.
# The same five across providers, so the remarks read identically everywhere.
NOTES_TITLES = {
    "service_overview": "Service overview",
    "service_levels": "Service levels",
    "cost_control": "Cost control",
    "performance": "Performance",
    "regulatory_controls": "Regulatory context",
}

TREE_URL = "https://api.github.com/repos/Azure/azure-sdk-for-go/git/trees/main?recursive=1"
RAW = "https://raw.githubusercontent.com/Azure/azure-sdk-for-go/main/{path}"

# Snapshot date of the committed catalogue (matches data/<provider>/service-titles.json).
# Fixed so regeneration is byte-identical on any machine/day (CI runs in UTC).
SNAPSHOT_DATE = "2026-12-03"          # seed only; the live values are in the sidecar
DEFAULT_VERSION = "0.1.0"
META_PATH = REPO_ROOT / "data" / "azure" / "document-metadata.json"
sys.path.insert(0, str(Path(__file__).resolve().parent))
import document_metadata  # noqa: E402 - local helper, path set above
import oscal_links  # noqa: E402 - citation helpers (D9)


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
        # Keep the whole heading, not just the part after "Azure": the committed
        # display names are "Azure Active Directory", "Azure Advisor" and so on,
        # and stripping the prefix turned every refresh into a proposal to remove
        # it from 252 of 300 services.
        m = re.search(r"^#\s*(.+?)\s+Module for Go\s*$", t, re.M)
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
    # Corrections for names the README-heading parse mangles: run-together
    # CamelCase, truncated product names, and heading text captured verbatim.
    "apicenter": "Azure API Center",
    "appcomplianceautomation": "Azure App Compliance Automation",
    "containerserviceaimanager": "Azure Kubernetes AI Manager",
    "containerservicepreparedimgspec": "Azure Kubernetes Prepared Image Specification",
    "cosmosforpostgresql": "Azure Cosmos DB for PostgreSQL",
    "datashare": "Azure Data Share",
    "deviceregistry": "Azure Device Registry",
    "edgemarketplace": "Azure Edge Marketplace",
    "edgeoperator": "Azure Edge Operator",
    "fileshares": "Azure Files",
    "healthdataaiservices": "Azure Health Data AI Services",
    "iotfirmwaredefense": "Azure IoT Firmware Defense",
    "koreaiartemis": "Azure Kore AI Agent Platform",
    "lambdatesthyperexecute": "Azure LambdaTest HyperExecute",
    "managednetworkfabric": "Azure Managed Network Fabric",
    "mixedreality": "Azure Mixed Reality",
    "mongocluster": "Azure DocumentDB for MongoDB",
    "napsteromniagentapi": "Azure Napster Companion Agent API",
    "networkanalytics": "Azure Network Analytics",
    "pineconevectordb": "Azure Pinecone Vector Database",
    "platformvalidation": "Azure Platform Validation",
    "playwright": "Azure Playwright",
    "portalservicescopilot": "Azure Portal Services Copilot",
    "previewalertrule": "Azure Preview Alert Rule",
    "programenrollment": "Azure Program Enrollment",
    "purestorageblock": "Azure Pure Storage Block",
    "reservations": "Azure Reservations",
    "secretsstoreextension": "Azure Key Vault Secret Store CSI Driver",
    "securitydevops": "Azure Security for DevOps",
    "servicefabricmanagedclusters": "Azure Service Fabric Managed Clusters",
    "servicenetworking": "Azure Service Networking",
    "springappdiscovery": "Azure Spring App Discovery",
    "storageactions": "Azure Storage Actions",
    "storagediscovery": "Azure Storage Discovery",
    "weightsandbiases": "Azure Weights & Biases",
    "workloadorchestration": "Azure Workload Orchestration",
    "horizondb": "Azure Horizon DB",
    "informaticadatamgmt": "Azure Informatica Data Management",
    "paloaltonetworksngfw": "Azure Palo Alto Networks",
    "redhatopenshift": "Azure Red Hat OpenShift",
    "voiceservices": "Azure Voice Services",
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


def descriptions() -> dict[str, str]:
    """Committed slug -> component description (curated prose, reviewed as a diff).

    A slug may map to "" (schema-valid); a slug with NO key regenerates empty and
    is caught by check_gate.py's description check.
    """
    if not DESCRIPTIONS_PATH.exists():
        return {}
    return json.loads(DESCRIPTIONS_PATH.read_text())


def psrule_by_service() -> dict[str, list]:
    """slug -> [(ref, rule metadata)] from the vendored PSRule for Azure catalogue.

    Microsoft's PSRule.Rules.Azure (MIT) publishes one YAML rule per check with a
    stable `ref` (AZR-000005), a synopsis and the ARM resource types it targets.
    data/azure/psrule-rules.json is that content extracted and keyed by ref, with
    each rule's resource types already resolved to service slugs.
    """
    if not PSRULE_PATH.exists():
        return {}
    raw = json.loads(PSRULE_PATH.read_text())
    out: dict[str, list] = {}
    for ref, meta in raw.items():
        for slug in meta.get("slugs", []):
            out.setdefault(slug, []).append((ref, meta))
    for v in out.values():
        v.sort()
    return out


def build_psrule_ci(slug: str, items: list) -> dict:
    """Control-implementation sourced from PSRule for Azure (MIT)."""
    reqs = []
    for ref, meta in items:
        req = {
            "uuid": v4(f"azure:{slug}:req:psrule:{ref}"),
            "control-id": ref,
            "description": meta.get("title") or meta.get("name") or f"PSRule {ref}",
            "props": [
                {"name": "source-id", "value": ref},
                {"name": "rule", "value": meta.get("name") or ""},
            ],
        }
        req["props"] = [p for p in req["props"] if p["value"]]
        reqs.append(req)
    return {
        "uuid": v4(f"azure:{slug}:ci:psrule"),
        "source": PSRULE_REF,
        "description": (
            "Microsoft PSRule for Azure rules that apply to this service's resource "
            "types. Third-party content under MIT, not a Microsoft attestation; "
            "describes check scope and asserts no live compliance."
        ),
        "implemented-requirements": reqs,
    }


def prowler_by_service() -> dict[str, list]:
    """slug -> [(check_id, metadata)] from the vendored Prowler Azure catalogue.

    Prowler names Azure services by product (aks, cosmosdb, sqlserver, vm); the
    extraction resolved each to our SDK package slug through an explicit alias
    map, so the mapping is reviewable in data/azure/prowler-checks.json.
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
    """Control-implementation sourced from Prowler's Azure provider (Apache-2.0)."""
    reqs = []
    for cid, meta in items:
        req = {
            "uuid": v4(f"azure:{slug}:req:prowler:{cid}"),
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
        "uuid": v4(f"azure:{slug}:ci:prowler"),
        "source": PROWLER_REF,
        "description": (
            "Prowler checks this service is assessed against. Third-party content "
            "under Apache-2.0, not a Microsoft attestation; describes check scope "
            "and asserts no live compliance."
        ),
        "implemented-requirements": reqs,
    }


def azpolicy_by_service() -> dict[str, list]:
    """slug -> [(policy id, metadata)] from the vendored Azure Policy definitions.

    Microsoft publishes its built-in policy definitions in Azure/azure-policy
    (MIT). data/azure/azure-policy.json holds the definitions whose rules name a
    catalogued resource type, capped per service so the scaffold stays reviewable.
    """
    if not AZPOLICY_PATH.exists():
        return {}
    raw = json.loads(AZPOLICY_PATH.read_text())
    out: dict[str, list] = {}
    for cid, meta in raw.items():
        out.setdefault(meta["slug"], []).append((cid, meta))
    for v in out.values():
        v.sort()
    return out


def build_azpolicy_ci(slug: str, items: list) -> dict:
    """Control-implementation sourced from Microsoft's built-in policy definitions."""
    reqs = []
    for cid, meta in items:
        reqs.append({
            "uuid": v4(f"azure:{slug}:req:azpolicy:{cid}"),
            "control-id": cid,
            "description": meta["title"],
            "props": [
                {"name": "source-id", "value": cid},
                {"name": "category", "value": meta.get("category") or ""},
            ],
        })
    return {
        "uuid": v4(f"azure:{slug}:ci:azpolicy"),
        "source": AZPOLICY_REF,
        "description": (
            "Built-in Azure Policy definitions that govern this service's resource "
            "types. Microsoft-authored under MIT; a policy definition is an "
            "enforcement rule, not an attestation, and asserts no live compliance."
        ),
        "implemented-requirements": reqs,
    }


def assessment_results() -> dict[str, dict]:
    """slug -> committed LLM assessment result (data/azure/assessment-results/).

    Written by scripts/assess-with-llm.py --provider azure. Absent until an
    assessment has been run, which is not an error: the catalogue must regenerate
    either way.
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
            "uuid": v4(f"azure:{slug}:req:ism:{r['control-id']}"),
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
        "uuid": v4(f"azure:{slug}:ci:ism"),
        "source": ISM_REF,
        "props": [{"name": "vendored-copy", "value": ISM_VENDORED}],
        "description": (
            "LLM-generated assessment against ACSC ISM controls this service bears "
            "on. Machine opinion about documented capabilities, not a Microsoft "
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


def _components(names, descs, psrule, prowler, azpolicy, assessments) -> list[dict]:
    out = []
    for slug in sorted(names):
        comp = {
            "uuid": v4("azure:" + slug),
            "type": "service",
            "title": names[slug],
            "description": descs.get(slug, ""),
            "remarks": "",
        }
        cis = []
        rules = psrule.get(slug) or []
        if rules:
            cis.append(build_psrule_ci(slug, rules))
        checks = prowler.get(slug) or []
        if checks:
            cis.append(build_prowler_ci(slug, checks))
        policies = azpolicy.get(slug) or []
        if policies:
            cis.append(build_azpolicy_ci(slug, policies))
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


def build(names: dict[str, str], descs=None, psrule=None, prowler=None, azpolicy=None, assessments=None) -> dict:
    if descs is None:
        descs = descriptions()
    if psrule is None:
        psrule = psrule_by_service()
    if prowler is None:
        prowler = prowler_by_service()
    if azpolicy is None:
        azpolicy = azpolicy_by_service()
    if assessments is None:
        assessments = assessment_results()
    # published / last-modified / version come from the committed sidecar so the
    # build stays reproducible; the writer path moves them (document_metadata.py).
    meta = document_metadata.load(META_PATH, SNAPSHOT_DATE, DEFAULT_VERSION)
    components = _components(names, descs, psrule, prowler, azpolicy, assessments)
    # D9: citations become back-matter resources; the requirement dicts are shared
    # with `components`, so rewriting them here is what changes the document.
    requirements = [
        req
        for comp in components
        for ci in comp.get("control-implementations", [])
        for req in ci.get("implemented-requirements", [])
    ]
    resources = oscal_links.build_resources("azure", requirements, link_retrieval())
    oscal_links.rewrite_links("azure", requirements)
    doc: dict = {
        "component-definition": {
            "uuid": v4("azure-cloud-services|0.1.0"),
            "metadata": {
                "title": "Azure Cloud Services Component Definition (scaffold)",
                "published": meta["published"],
                "last-modified": meta["last-modified"],
                "version": meta["version"],
                "oscal-version": "1.2.3",
                "remarks": (
                    "Scaffold enumerating Azure services from the Azure SDK for Go "
                    "sdk/resourcemanager tree as OSCAL service components. Each "
                    "component carries a deterministic uuid (sha256 of the service "
                    "package name), the service display name as title, and a curated "
                    "one- or two-sentence functional description committed in "
                    "data/azure/service-descriptions.json. Fields that accept an "
                    "empty value are empty; fields OSCAL requires non-empty when "
                    "present (purpose, all arrays) are omitted. Records the service "
                    "inventory and each service's function; does not assert control "
                    "support, certification, or live-system state."
                ),
            },
            "components": components,
        }
    }
    if resources:
        doc["component-definition"]["back-matter"] = {"resources": resources}
    return doc


def main() -> int:
    names = titles()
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