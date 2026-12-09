#!/usr/bin/env python3
"""Regenerate the Kubernetes hardening component-definition scaffold.

Enumerates Kubernetes security hardening controls from authoritative, machine-
readable sources and emits a valid OSCAL 1.2.3 component-definition with one
component per Kubernetes security domain (the official kubernetes.io Security
Checklist domains, plus Control Plane for the CIS infrastructure controls that
the checklist does not itself section).

Sources (the six-hats-selected set, committed so regeneration is deterministic):
  - CIS Kubernetes Benchmark v2.0, via the aquasecurity/kube-bench cis-2.0
    machine-readable config (126 controls with stable ids 1.x/2.x/4.x/5.x).
  - NSA/CISA Kubernetes Hardening Guidance v1.2 (CTR, Aug 2022).
  - OWASP Kubernetes Security Cheat Sheet + Kubernetes Top Ten (2025).
  - kubernetes.io /docs/concepts/security/security-checklist.

The CIS controls are mapped onto the security domains in data/kubernetes/
controls.json; domains and source links live in data/kubernetes/domains.json;
NSA/OWASP supplements for domains the CIS benchmark does not directly enumerate
(notably AppArmor/SELinux) live in data/kubernetes/supplements.json.

Each component is type "policy" and carries a control-implementation whose
implemented-requirements list the hardening controls it supports. This records
the support surface (what the domain can help satisfy per each respected
source); it asserts nothing about a live cluster being hardened. Output is byte-
deterministic: every uuid derives from a sha256->v4 of a stable seed; identical
inputs yield identical bytes, so the file diffs cleanly across revisions.
"""

import hashlib
import sys
import json
import uuid
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DATA = REPO_ROOT / "data" / "kubernetes"
LINK_HEALTH_PATH = REPO_ROOT / "data" / "link-health.json"
OUT_PATH = REPO_ROOT / "kubernetes" / "kubernetes.component-definition.oscal.json"

OSCAL_VERSION = "1.2.3"
VERSION = "0.1.0"                     # seed only; live value is in the sidecar
META_PATH = DATA / "document-metadata.json"
sys.path.insert(0, str(Path(__file__).resolve().parent))
import document_metadata  # noqa: E402 - local helper, path set above
import ism_source  # noqa: E402 - where the ISM control-implementation points
import oscal_links  # noqa: E402 - citation helpers (D9)

# Primary source URI per domain: the document that owns the listed controls.
CIS_BENCH = "https://www.cisecurity.org/benchmark/kubernetes/"
NSA_CISA = "https://media.defense.gov/2022/Aug/29/2003066362/-1/-1/0/CTR_KUBERNETES_HARDENING_GUIDANCE_1.2_20220829.PDF"


def v4(seed: str) -> str:
    h = bytearray(hashlib.sha256(seed.encode()).digest()[:16])
    h[6] = (h[6] & 0x0F) | 0x40
    h[8] = (h[8] & 0x3F) | 0x80
    return str(uuid.UUID(bytes=bytes(h)))


def _domain_source(domain_id: str) -> str:
    # CIS controls carry the CIS benchmark as their source; NSA/OWASP
    # supplements carry their own document.
    return CIS_BENCH


def link_retrieval() -> dict[str, str]:
    """URL -> live | dead | unreachable, from the committed audit (D9).

    A URL the audit never saw reads `unknown` rather than `live`: the absence of a
    measurement is not a clean bill of health.
    """
    if not LINK_HEALTH_PATH.exists():
        return {}
    return json.loads(LINK_HEALTH_PATH.read_text()).get("retrieval", {})


def build(data_dir: Path | None = None) -> dict:
    ddir = data_dir or DATA
    domains = json.loads((ddir / "domains.json").read_text())
    controls = json.loads((ddir / "controls.json").read_text())
    supps = json.loads((ddir / "supplements.json").read_text())

    # group CIS controls and supplements by domain
    by_domain: dict[str, list[dict]] = {}
    for dom in domains:
        by_domain.setdefault(dom["id"], [])

    # supplement provenance flag so the source URI can differ
    supp_sources = [s.get("source", "") for s in supps]

    for c in controls:
        by_domain.setdefault(c["domain"], []).append({
            "kind": "cis",
            "control-id": c["id"],
            "description": c["title"],
            "requirement": c["remediation"],
            "title": c["title"],
        })
    for s in supps:
        by_domain.setdefault(s["domain"], []).append({
            "kind": "supplement",
            "control-id": s["id"],
            "description": s["title"],
            "requirement": s["requirement"],
            "source": s["source"],
        })

    components = []
    for dom in domains:
        did = dom["id"]
        items = by_domain[did]
        # deterministic order by control-id
        items.sort(key=lambda x: x["control-id"])

        reqs = []
        for it in items:
            if it["kind"] == "cis":
                desc = it["requirement"] or it["title"]
                control_id = "cis-" + it["control-id"]   # TokenDatatype: must start with a letter
                source_id = str(it["control-id"])
                source = "CIS Kubernetes Benchmark v2.0"
            else:
                desc = it["requirement"]
                control_id = "sh-" + it["control-id"].split(":")[-1]
                source_id = it["control-id"]
                source = it["source"]
            reqs.append({
                "uuid": v4(f"kubernetes:{did}:req:{source_id}"),
                "control-id": control_id,
                "description": desc,
                "props": [
                    {"name": "source", "value": source},
                    {"name": "source-id", "value": source_id},
                ],
            })

        # control-implementation source: primary doc for this domain
        src = CIS_BENCH
        ci = {
            "uuid": v4(f"kubernetes:{did}:ci"),
            "source": src,
            "description": (
                f"Hardening controls this {dom['title']} component supports, "
                "from the respected sources in data/kubernetes/. Lists the "
                "support surface; asserts no live cluster is hardened."
            ),
            "implemented-requirements": reqs,
        }

        components.append({
            "uuid": v4(f"kubernetes:component:{did}"),
            "type": "policy",
            "title": dom["title"],
            "description": dom["summary"],
            "purpose": dom["summary"],
            "links": [{"href": r, "rel": "reference"} for r in dom["refs"]],
            "control-implementations": [ci],
        })

    # sort components by title for determinism
    components.sort(key=lambda c: c["title"])

    meta = document_metadata.load(META_PATH, "2026-12-03", VERSION)
    doc = {
        "component-definition": {
            "uuid": v4("kubernetes-hardening|0.1.0"),
            "metadata": {
                "title": "Kubernetes Hardening Component Definition",
                "published": meta["published"],
                "last-modified": meta["last-modified"],
                "version": meta["version"],
                "oscal-version": OSCAL_VERSION,
                "remarks": (
                    "Hardening domains for Kubernetes, each carrying the controls it "
                    "supports from respected sources: the CIS Kubernetes Benchmark v2.0 "
                    "(126 controls), NSA/CISA Kubernetes Hardening Guidance v1.2, the "
                    "OWASP Kubernetes Security Cheat Sheet and Top Ten (2025), and the "
                    "kubernetes.io Security Checklist. Each implemented-requirement "
                    "describes what the domain can help satisfy; nothing here asserts "
                    "that any live cluster is hardened or certified."
                ),
            },
            "components": components,
        }
    }
    requirements = [
        req
        for comp in components
        for ci in comp.get("control-implementations", [])
        for req in ci.get("implemented-requirements", [])
    ]
    resources = oscal_links.build_resources("kubernetes", requirements, link_retrieval())
    oscal_links.rewrite_links("kubernetes", requirements)
    if resources:
        doc["component-definition"]["back-matter"] = {"resources": resources}
    return doc


def main() -> int:
    doc = document_metadata.stamp(
        OUT_PATH, META_PATH, build, "2026-12-03", VERSION
    )
    n = len(doc["component-definition"]["components"])
    total_reqs = sum(
        len(c.get("control-implementations", [{}])[0].get("implemented-requirements", []))
        for c in doc["component-definition"]["components"]
        if c.get("control-implementations")
    )
    print(f"components: {n} | implemented-requirements: {total_reqs}")
    print(f"wrote {OUT_PATH}")
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())