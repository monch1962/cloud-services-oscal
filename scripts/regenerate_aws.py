#!/usr/bin/env python3
"""Regenerate the AWS cloud-service component-definition scaffold.

Enumerates the canonical AWS service set from the AWS SDK for Go v2 (the most
complete machine-readable list: one service package per cloud service), maps
each slug to its display title from that package's doc.go, and emits a valid
OSCAL 1.2.3 component-definition with one `service` component per AWS service.

Each component carries a deterministic uuid (sha256 of the slug, forced to v4),
the display name as title, a curated description from
data/aws/service-descriptions.json, and up to three control-implementations: AWS
Security Hub controls (data/aws/service-controls.json, resolved against the
vendored catalogue), Prowler checks (data/aws/prowler-checks.json, expanded
through the recorded family rollups in data/aws/prowler-rollups.json), and the
LLM assessment against ACSC ISM controls (data/aws/assessment-results/*.json,
written by assess-with-llm.py). Descriptive assessment notes become component
remarks and links, never requirements. Fields
that accept an empty value are empty strings; array-valued fields are OMITTED
when empty because OSCAL requires at least one item when present.

This records the service inventory and the controls each service is assessed
against; it does not assert that any live system satisfies them. The title map
commits to data/aws/service-titles.json so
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
DESCRIPTIONS_PATH = REPO_ROOT / "data" / "aws" / "service-descriptions.json"
CONTROLS_PATH = REPO_ROOT / "data" / "aws" / "service-controls.json"
CATALOG_PATH = REPO_ROOT / "data" / "aws" / "aws_security-hub.oscal.json"
CATALOG_REF = "../data/aws/aws_security-hub.oscal.json"
PROWLER_PATH = REPO_ROOT / "data" / "aws" / "prowler-checks.json"
PROWLER_REF = "../data/aws/prowler-checks.json"
ROLLUPS_PATH = REPO_ROOT / "data" / "aws" / "prowler-rollups.json"
ASSESSMENTS_DIR = REPO_ROOT / "data" / "aws" / "assessment-results"
# Published URL, not the path inside our clone: a consumer outside this repo has
# to be able to follow the provenance claim (see ism_source.py). Imported here
# because these constants are defined above the helper-import block.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import ism_source  # noqa: E402

ISM_REF = ism_source.PUBLISHED
ISM_VENDORED = ism_source.VENDORED

# Labels for the descriptive assessment prompts, rendered into component remarks.
# The same five across providers, so the remarks read identically everywhere.
NOTES_TITLES = {
    "service_overview": "Service overview",
    "service_levels": "Service levels",
    "cost_control": "Cost control",
    "performance": "Performance",
    "regulatory_controls": "Regulatory context",
}
OUT_PATH = REPO_ROOT / "aws" / "aws-services.component-definition.oscal.json"
LINK_HEALTH_PATH = REPO_ROOT / "data" / "link-health.json"

SDK_API = "https://api.github.com/repos/aws/aws-sdk-go-v2/contents/service"
SDK_RAW = "https://raw.githubusercontent.com/aws/aws-sdk-go-v2/main/service/{slug}/doc.go"

# Snapshot date of the committed catalogue (matches data/<provider>/service-titles.json).
# Fixed so regeneration is byte-identical on any machine/day (CI runs in UTC).
SNAPSHOT_DATE = "2026-12-03"          # seed only; the live values are in the sidecar
DEFAULT_VERSION = "0.1.0"
META_PATH = REPO_ROOT / "data" / "aws" / "document-metadata.json"
sys.path.insert(0, str(Path(__file__).resolve().parent))
import document_metadata  # noqa: E402 - local helper, path set above
import oscal_links  # noqa: E402 - citation helpers (D9)

# The shared SDK support package, not a cloud service; excluded from the list.
_SKIP = {"internal"}

# Markers whose titles collide because AWS ships more than one SDK package for
# one marketing name; disambiguate the non-primary package in the title.
# mediapackagev2/vod are absent because _TITLE_FIX now gives them distinct names.
_TITLE_SUFFIX = {
    "elasticloadbalancingv2": " (V2)",
    "kinesisanalyticsv2": " (V2)",
    "sesv2": " (V2)",
}

# Curated title corrections, applied on every run (cached or freshly fetched) so a
# refresh cannot reintroduce a mangled name. Two causes: the doc.go marker regex
# truncating or concatenating a display name, and AWS shipping several packages
# whose doc.go carries the same marketing name.
_TITLE_FIX = {
    "licensemanagerlinuxsubscriptions": "AWS License Manager Linux Subscriptions",
    "licensemanagerusersubscriptions": "AWS License Manager User Subscriptions",
    "serverlessapplicationrepository": "AWS Serverless Application Repository",
    "sagemakerinferencerouterruntime": "Amazon SageMaker Inference Router Runtime",
    "partnercentralrevenuemeasurement": "Partner Central Revenue Measurement API",
    "sagemakertrainingsessionruntime": "SageMaker Training Session Runtime",
    "mediapackage": "AWS Elemental MediaPackage",
    "odb": "AWS On-Demand Backup",
    "amplifybackend": "AWS Amplify Backend",
    "apigatewaymanagementapi": "Amazon API Gateway Management API",
    "apigatewayv2": "Amazon API Gateway V2",
    "apiportal": "AWS API Portal",
    "appfabric": "AWS AppFabric",
    "arcregionswitch": "AWS ARC - Region Switch",
    "bedrockdataautomationruntime": "Data Automation for Amazon Bedrock Runtime",
    "billingconductor": "AWS Billing Conductor",
    "connectcampaigns": "Amazon Connect Campaigns",
    "connectcampaignsv2": "Amazon Connect Campaigns V2",
    "deadline": "AWS Deadline Cloud",
    "drs": "AWS Elastic Disaster Recovery",
    "interconnect": "AWS Interconnect",
    "kafkaconnect": "Managed Streaming for Apache Kafka Connect",
    "kendra": "Amazon Kendra",
    "kinesisvideo": "Amazon Kinesis Video Streams",
    "kinesisvideoarchivedmedia": "Amazon Kinesis Video Streams Archived Media",
    "kinesisvideomedia": "Amazon Kinesis Video Streams Media",
    "m2": "AWS Mainframe Modernization",
    "mediapackagev2": "AWS Elemental MediaPackage V2",
    "mediapackagevod": "AWS Elemental MediaPackage VOD",
    "mq": "Amazon MQ",
    "mwaa": "Amazon Managed Workflows for Apache Airflow",
    "mwaaserverless": "Amazon Managed Workflows for Apache Airflow Serverless",
    "neptunedata": "Amazon Neptune Data API",
    "novaact": "Amazon Nova Act",
    "opensearchserverless": "Amazon OpenSearch Serverless",
    "personalizeruntime": "Amazon Personalize Runtime",
    "qapps": "Amazon Q Apps",
    "qbusiness": "Amazon Q Business",
    "redshiftserverless": "Amazon Redshift Serverless",
    "route53profiles": "Amazon Route 53 Profiles",
    "route53recoverycluster": "Amazon Route 53 Recovery Cluster",
    "rtbfabric": "AWS RTB Fabric",
    "sagemakerjobruntime": "Amazon SageMaker Job Runtime",
    "schemas": "Amazon EventBridge Schemas",
    "securityhub": "AWS Security Hub",
    "ssmguiconnect": "AWS Systems Manager GUI Connect",
    "supportauthz": "AWS Support Authorization",
    "trustedadvisor": "AWS Trusted Advisor",
    "uxc": "AWS User Experience Customization",
    "wafv2": "AWS WAF V2",
    "codestarconnections": "AWS CodeStar Connections",
}

# The package doc comment wraps at the generator's column, not at a phrase
# boundary: smithy-go-codegen currently breaks between "parameter" and "types",
# which a line-anchored match misses entirely and turns into a silent
# fallback-to-slug. The first comment paragraph is therefore joined before it is
# matched.
_MARK = re.compile(
    r"Package (\w+) provides the API client[, ]+operations[, ]+(?:and )?parameter types(?: for)?\s*(.*)$"
)


def list_slugs() -> list[str]:
    req = urllib.request.Request(SDK_API, headers={"User-Agent": "cloud-services-oscal"})
    entries = json.load(urllib.request.urlopen(req, timeout=60))
    return sorted(e["name"] for e in entries if e["name"] not in _SKIP)


def _first_paragraph(text: str) -> str:
    """The first comment paragraph of a doc.go, whitespace-normalised."""
    para: list[str] = []
    for line in text.splitlines():
        if not line.startswith("//"):
            continue
        body = line[2:].strip()
        if not para:
            # the codegen banner and its blank line are not part of the paragraph
            if not body or body.lower().startswith("code generated"):
                continue
        if not body:
            break
        para.append(body)
    return re.sub(r"\s+", " ", " ".join(para)).strip()


def fetch_title(slug: str) -> tuple[str, str]:
    """Display name from the package doc comment.

    Returns (slug, slug) when the comment cannot be read or does not match, which
    callers must treat as a failure rather than a name: `refresh_services.py`
    refuses to stage a refresh containing that fallback.
    """
    url = SDK_RAW.format(slug=slug)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "cloud-services-oscal"})
        text = urllib.request.urlopen(req, timeout=30).read().decode("utf-8", "replace")
        m = _MARK.search(_first_paragraph(text))
        if not m:
            return slug, slug
        name = re.sub(r"\s+", " ", m.group(2)).strip().rstrip(".")
        name = re.sub(r"^\s*for\s+", "", name)
        return slug, name.rstrip(".")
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
        TITLES_PATH.parent.mkdir(parents=True, exist_ok=True)
        TITLES_PATH.write_text(json.dumps(names, indent=2, sort_keys=True) + "\n")
    # Apply the curated corrections and the colliding-title disambiguation whether
    # the map came from cache or a fresh fetch, so a refresh cannot reintroduce a
    # mangled or duplicate display name.
    for slug, title in _TITLE_FIX.items():
        if slug in names:
            names[slug] = title
    for slug, suffix in _TITLE_SUFFIX.items():
        # idempotent: a committed map that already carries the suffix (a staged
        # candidate writes one) must not be suffixed a second time.
        if slug in names and not names[slug].endswith(suffix):
            names[slug] += suffix
    return names


def descriptions() -> dict[str, str]:
    """Committed slug -> component description (curated prose, reviewed as a diff).

    A slug may map to "" (schema-valid); a slug with NO key regenerates empty and
    is caught by check_gate.py's description check.
    """
    if not DESCRIPTIONS_PATH.exists():
        return {}
    return json.loads(DESCRIPTIONS_PATH.read_text())


def controls() -> dict[str, list[str]]:
    """Committed slug -> the AWS Security Hub control ids that service addresses.

    Sourced from awslabs/oscal-content-for-aws-services (Apache-2.0, vendored under
    data/aws/ with its NOTICE). Only services the upstream publishes a claim for
    appear here; everything else carries no control-implementations.
    """
    if not CONTROLS_PATH.exists():
        return {}
    return json.loads(CONTROLS_PATH.read_text())


def _ascii(s: str) -> str:
    """Fold typographic punctuation to ASCII so descriptions stay plain text."""
    table = {
        "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"',
        "\u2013": "-", "\u2014": "-", "\u2026": "...", "\u00a0": " ",
    }
    for k, v in table.items():
        s = s.replace(k, v)
    s = s.encode("ascii", "ignore").decode()
    return " ".join(s.split())


def catalog_index() -> dict[str, dict]:
    """id -> {text, severity, trigger, remediation} from the vendored catalog."""
    if not CATALOG_PATH.exists():
        return {}
    cat = json.loads(CATALOG_PATH.read_text())["catalog"]
    flat: list[dict] = []

    def walk(groups: list[dict]) -> None:
        for g in groups:
            flat.extend(g.get("controls", []))
            walk(g.get("groups", []))

    walk(cat.get("groups", []))
    out: dict[str, dict] = {}
    for c in flat:
        parts = {p.get("name"): (p.get("prose") or "").strip() for p in c.get("parts", [])}
        text = parts.get("statement") or parts.get("overview") or ""
        props = {p.get("name"): p.get("value") for p in c.get("props", [])}
        links = [l for l in c.get("links", []) if l.get("rel") == "remediation"]
        out[c["id"]] = {
            "text": _ascii(text) or f"AWS Security Hub control {c['id']}.",
            "severity": props.get("SeverityLabel"),
            "trigger": props.get("TriggerType"),
            "remediation": links[0]["href"] if links else None,
        }
    return out


def build_control_implementation(slug: str, ids: list[str], catalog: dict) -> dict:
    """One control-implementation per service, sourced from the vendored catalog.

    Statement text, severity and trigger come from AWS's own catalogue entry, so
    the claim is quoted rather than paraphrased. Nothing here asserts a live
    system passes the control.
    """
    reqs = []
    for cid in ids:
        meta = catalog.get(cid, {})
        req = {
            "uuid": v4(f"aws:{slug}:req:{cid}"),
            "control-id": cid,
            "description": meta.get("text") or f"AWS Security Hub control {cid}.",
            "props": [{"name": "source-id", "value": cid}],
        }
        if meta.get("severity"):
            req["props"].append({"name": "severity", "value": meta["severity"]})
        if meta.get("trigger"):
            req["props"].append({"name": "trigger-type", "value": meta["trigger"]})
        if meta.get("remediation"):
            req["links"] = [{"href": meta["remediation"], "rel": "remediation"}]
        reqs.append(req)
    return {
        "uuid": v4(f"aws:{slug}:ci:aws-security-hub"),
        "source": CATALOG_REF,
        "description": (
            "AWS Security Hub controls this service is assessed against. Describes "
            "the control surface AWS publishes; asserts no live compliance."
        ),
        "implemented-requirements": reqs,
    }


def prowler_by_service() -> dict[str, list]:
    """slug -> [(check_id, metadata)] from the vendored Prowler catalogue.

    Prowler (prowler-cloud/prowler, Apache-2.0) publishes one metadata sidecar per
    check. data/aws/prowler-checks.json is that content extracted and keyed by the
    check id, with the owning service already resolved to a slug.

    data/aws/prowler-rollups.json names the few service families where a check
    applies to more than one package we catalogue (IoT Core and its data/jobs
    planes, SageMaker and its runtimes, Connect and its participant/cases APIs,
    Bedrock and its runtime). A rolled-up requirement records the original service
    in a `rolled-up-from` prop, so the inference is visible in the output.
    """
    if not PROWLER_PATH.exists():
        return {}
    raw = json.loads(PROWLER_PATH.read_text())
    rollups = json.loads(ROLLUPS_PATH.read_text()) if ROLLUPS_PATH.exists() else {}
    out: dict[str, list] = {}
    for cid, meta in raw.items():
        owner = meta["slug"]
        for slug in [owner] + [s for s in rollups.get(owner, []) if s != owner]:
            entry = dict(meta)
            if slug != owner:
                entry["via"] = owner
            out.setdefault(slug, []).append((cid, entry))
    for v in out.values():
        v.sort(key=lambda kv: kv[0])
    return out


def build_prowler_ci(slug: str, items: list) -> dict:
    """Second control-implementation per service, sourced from Prowler.

    Kept separate from the Security Hub one so a reader can tell an AWS-published
    control from a third-party check; the two are never merged into one list.
    """
    reqs = []
    for cid, meta in items:
        req = {
            "uuid": v4(f"aws:{slug}:req:prowler:{cid}"),
            "control-id": cid,
            "description": meta["title"] or f"Prowler check {cid}.",
            "props": [{"name": "source-id", "value": cid}],
        }
        if meta.get("severity"):
            req["props"].append({"name": "severity", "value": meta["severity"]})
        if meta.get("resource_type"):
            req["props"].append({"name": "resource-type", "value": meta["resource_type"]})
        if meta.get("via"):
            req["props"].append({"name": "rolled-up-from", "value": meta["via"]})
        if meta.get("url"):
            req["links"] = [{"href": meta["url"], "rel": "reference"}]
        reqs.append(req)
    return {
        "uuid": v4(f"aws:{slug}:ci:prowler"),
        "source": PROWLER_REF,
        "description": (
            "Prowler checks this service is assessed against. Third-party content "
            "under Apache-2.0, not an AWS attestation; describes check scope and "
            "asserts no live compliance."
        ),
        "implemented-requirements": reqs,
    }


def assessment_results() -> dict[str, dict]:
    """slug -> committed LLM assessment result (data/aws/assessment-results/).

    Written by scripts/assess-with-llm.py. Absent for most services, and absent
    entirely until the assessment has been run — the catalogue must regenerate
    regardless, so a missing directory is not an error.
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

    One requirement per ISM control id the assessment found something to say
    about. The statement is the LLM's, and says so: `assessed-by` and `model`
    props keep machine opinion distinguishable from a vendor attestation, and
    `status` records whether the service supports, partly supports or does not
    support the control. No ISM prose is reproduced here — the ids are cited as
    identifiers, which is what the CC BY 4.0 basis in docs/licensing.md permits.
    """
    meta = result.get("assessment", {})
    model = meta.get("model")
    assessed = (meta.get("generated") or "")[:10]
    reqs = []
    for r in result.get("requirements", []):
        req = {
            "uuid": v4(f"aws:{slug}:req:ism:{r['control-id']}"),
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
            # OSCAL's link object has no `title`: a human label goes in `text`.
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
        "uuid": v4(f"aws:{slug}:ci:ism"),
        "source": ISM_REF,
        "props": [{"name": "vendored-copy", "value": ISM_VENDORED}],
        "description": (
            "LLM-generated assessment against ACSC ISM controls this service bears "
            "on. Machine opinion about documented capabilities, not a vendor "
            "attestation and not evidence that any deployment satisfies a control."
        ),
        "implemented-requirements": reqs,
    }


def notes_remarks(result: dict) -> str:
    """The descriptive prompts, rendered as component remarks.

    These are not controls: SLA, cost, performance, service overview and
    regulatory context are attributes of using the service, so D1 keeps them out
    of the control model. Blank unless an assessment has been run.
    """
    blocks = []
    for name, label in NOTES_TITLES.items():
        note = (result.get("notes") or {}).get(name)
        summary = (note or {}).get("summary", "").strip()
        if summary:
            blocks.append(f"{label}: {summary}")
    if not blocks:
        return ""
    return (
        "LLM-generated assessment notes (not control claims):\n\n"
        + "\n\n".join(blocks)
    )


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


def _components(names, descs, ctrls, catalog, prowler, assessments) -> list[dict]:
    out = []
    for slug in sorted(names):
        comp = {
            "uuid": v4("aws:" + slug),
            "type": "service",
            "title": names[slug],
            "description": descs.get(slug, ""),
            # purpose omitted: MarkupLineDatatype rejects empty strings
            "remarks": "",
        }
        cis = []
        ids = ctrls.get(slug) or []
        if ids:
            cis.append(build_control_implementation(slug, ids, catalog))
        checks = prowler.get(slug) or []
        if checks:
            cis.append(build_prowler_ci(slug, checks))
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


def build(names: dict[str, str], descs=None, ctrls=None, catalog=None, prowler=None, assessments=None) -> dict:
    if descs is None:
        descs = descriptions()
    if ctrls is None:
        ctrls = controls()
    if catalog is None:
        catalog = catalog_index()
    if prowler is None:
        prowler = prowler_by_service()
    if assessments is None:
        assessments = assessment_results()
    # published / last-modified / version come from the committed sidecar so the
    # build stays reproducible; the writer path moves them (document_metadata.py).
    meta = document_metadata.load(META_PATH, SNAPSHOT_DATE, DEFAULT_VERSION)
    components = _components(names, descs, ctrls, catalog, prowler, assessments)
    # D9: citations become back-matter resources. The requirement dicts are shared
    # with `components`, so rewriting them here is what changes the document.
    requirements = [
        req
        for comp in components
        for ci in comp.get("control-implementations", [])
        for req in ci.get("implemented-requirements", [])
    ]
    resources = oscal_links.build_resources("aws", requirements, link_retrieval())
    oscal_links.rewrite_links("aws", requirements)
    doc: dict = {
        "component-definition": {
            "uuid": v4("aws-cloud-services|0.1.0"),
            "metadata": {
                "title": "AWS Cloud Services Component Definition (scaffold)",
                "published": meta["published"],
                "last-modified": meta["last-modified"],
                "version": meta["version"],
                "oscal-version": "1.2.3",
                "remarks": (
                    "Scaffold enumerating every AWS service in the AWS SDK for Go v2 "
                    "as an OSCAL service component. Each component carries a "
                    "deterministic uuid (sha256 of the service package name), the "
                    "service display name as title, and a curated one- or two-sentence "
                    "functional description committed in "
                    "data/aws/service-descriptions.json. Control-implementations come "
                    "from up to three named sources: AWS's own Security Hub catalogue "
                    "(data/aws/aws_security-hub.oscal.json), the Prowler check set "
                    "(data/aws/prowler-checks.json, Apache-2.0), and an LLM assessment "
                    "against ACSC ISM control ids (data/ism/ISM_catalog.json, CC BY 4.0), "
                    "each kept as its own control-implementation so provenance is "
                    "unambiguous; LLM-generated requirements carry assessed-by/model "
                    "props and are opinion, not vendor attestation. Fields that "
                    "accept an empty value are empty; fields that OSCAL requires to be "
                    "non-empty when present (purpose, the array-valued props, links, "
                    "responsible-roles, protocols, control-implementations) are "
                    "omitted because an empty value is schema-invalid, as are the "
                    "top-level import-component-definitions and capabilities. This records "
                    "the service inventory and each service's function; it does not "
                    "assert that any service supports any control."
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