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

Two checks bound the LLM-assessment content (see docs/decisions.md D4):
  6. ISM-CONTROL-IDS — every ACSC ISM control id cited in an
     ISM-sourced control-implementation resolves in data/ism/controls.json.
  7. ISM-PROSE-FREE — no ISM control statement appears verbatim in any
     scaffold: the ISM is CC BY 4.0, so its ids are cited but its prose stays
     in data/ism/ (docs/licensing.md rule 1).
  8. ISM-EXTRACT-FRESH — data/ism/controls.json still matches a fresh extraction
     from the vendored ISM catalogue.
  9. TITLES-ARE-NAMES — no committed display title is its own slug, which is the
     service fetchers' silent fallback when an upstream doc comment cannot be
     read.
"""

import importlib.util
import json
import sys
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_URL = "https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_component_schema.json"
SCHEMA_CACHE = REPO_ROOT / "data" / "oscal_component_schema.json"
# The OSCAL version every scaffold is validated against. Bump when NIST ships a
# newer release and the fields change (see the README honest-scaffold note).
OSCAL_VERSION_PIN = "1.2.3"
# Vendored ACSC ISM extraction (scripts/extract_ism.py). Used to resolve the ISM
# control ids an LLM assessment cites, and to prove no ISM prose was copied in.
ISM_CONTROLS = REPO_ROOT / "data" / "ism" / "controls.json"
ISM_MIN_PROSE = 60  # shorter strings collide with ordinary English by accident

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

    Active only where data/<provider>/service-descriptions.json exists. An explicit
    "" in the map is allowed at regeneration time but fails here: a committed
    catalogue must not carry empty descriptions.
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


def ism_ids_resolve(doc: dict) -> tuple[bool, list[str]]:
    """Every ACSC ISM control-id cited must exist in the vendored catalogue.

    An LLM can invent a plausible-looking id. An unresolvable id makes the
    requirement unverifiable, which is the claim this repository refuses to make,
    so it fails the gate rather than passing as prose.
    """
    if not ISM_CONTROLS.exists():
        return (True, [])  # nothing vendored: nothing to resolve against
    known = {c["id"] for c in json.loads(ISM_CONTROLS.read_text())["controls"]}
    errs = []
    for comp in doc["component-definition"]["components"]:
        for ci in comp.get("control-implementations", []):
            if not str(ci.get("source", "")).startswith("../data/ism/"):
                continue
            for req in ci.get("implemented-requirements", []):
                cid = req.get("control-id", "")
                if cid not in known:
                    errs.append(f"{comp['title']!r}: {cid!r} is not an ISM control id")
    return (not errs, errs)


def ism_prose_leak(doc: dict) -> tuple[bool, list[str]]:
    """No ISM control statement may appear verbatim in a catalogue.

    The ISM catalogue is CC BY 4.0 (attribution, no share-alike) and is vendored
    under data/ism/ with its NOTICE. Citing identifiers is a fact; copying the
    statement prose into a component-definition is not what we licensed it for
    here, and docs/licensing.md rule 1 says the prose stays out. This catches an
    LLM that regurgitates the control statement it was shown as context.
    """
    if not ISM_CONTROLS.exists():
        return (True, [])
    body = " ".join(json.dumps(doc, ensure_ascii=False).split()).lower()
    errs = []
    for c in json.loads(ISM_CONTROLS.read_text())["controls"]:
        statement = " ".join((c.get("statement") or "").split()).lower()
        if len(statement) >= ISM_MIN_PROSE and statement in body:
            errs.append(f"ISM {c['id']} statement reproduced verbatim")
    return (not errs, errs)


def no_placeholders(doc: dict) -> tuple[bool, list[str]]:
    """A catalogue must not carry a dry-run placeholder as if it were an assessment.

    `--dry-run` used to write result files and mark the slug complete, so a priced
    run could leave "[DRY-RUN] Placeholder statement ..." rows that the regenerator
    would happily publish and the next real run would skip as already done. The
    writer no longer does that; this catches a corpus that already did, or a result
    file edited by hand to say something of the sort.
    """
    errs = []
    for comp in doc["component-definition"]["components"]:
        for ci in comp.get("control-implementations", []):
            for req in ci.get("implemented-requirements", []):
                if "DRY-RUN" in (req.get("description") or ""):
                    errs.append(f"{comp['title']!r} {req.get('control-id')}: dry-run placeholder published")
    return (not errs, errs)


# Documentation hosts a citation may point at. A model that invents a domain is
# worse than one that invents a path: the path 404s, a bogus domain might resolve
# to somebody else's page.
DOC_HOSTS = {
    "docs.aws.amazon.com", "aws.amazon.com", "health.aws.amazon.com",
    "learn.microsoft.com", "azure.microsoft.com", "www.microsoft.com",
    "servicetrust.microsoft.com",
    "cloud.google.com", "docs.cloud.google.com", "developers.google.com",
    "support.google.com", "status.cloud.google.com",
    "docs.openshift.com", "registry.terraform.io", "karpenter.sh",
}

# `rel` is a TokenDatatype, not an enum, so any token validates — the same hole
# D6 found in `implementation-status`. `remediation` is vendor-supplied guidance
# from Security Hub and is kept as a declared extension for the same reason
# `not-supported` was: no OSCAL value means "how to fix this", and dropping the
# link would lose the evidence. D9 records the decision.
REL_VOCABULARY = {"reference", "related", "incorporated-into", "remediation"}


def document_links(node, where: str = "component-definition"):
    """Yield (location, link) for every `links` array anywhere in the document.

    The first version of this check walked implemented-requirements only, which
    left 102 AWS component-level link arrays — vendor documentation gathered from
    the descriptive notes — entirely unchecked. If a rule is worth holding, it is
    worth holding for every link the document publishes.
    """
    if isinstance(node, dict):
        label = node.get("title") or node.get("control-id")
        here = f"{where}/{label}" if label else where
        if isinstance(node.get("links"), list):
            for link in node["links"]:
                yield (here, link)
        child_where = here
        for key, value in node.items():
            if key == "links":
                continue
            yield from document_links(value, child_where)
    elif isinstance(node, list):
        for item in node:
            yield from document_links(item, where)


def link_shape(doc: dict) -> tuple[bool, list[str]]:
    """Href and rel must be shaped like a citation we stand behind.

    The OSCAL schema requires only that `href` is a URI, so it accepts `http://`,
    a made-up host, a URL with a space in it, and any `rel` token at all. This is
    the deterministic half of D9: shape and vocabulary here, reachability in the
    audit, because a gate that fetches would fail on a vendor's outage.
    """
    errs = []
    for where, link in document_links(doc["component-definition"]):
        href = link.get("href", "")
        if href.startswith("#"):
            continue  # back-matter reference, checked by back_matter_intact
        # The host allowlist exists to catch a *model* inventing a domain, so it
        # applies where the model writes: implemented-requirements. Component and
        # note links come from curated data in this repo (ACSC, OAIC, APRA,
        # kubernetes.io, OWASP, CIS) and were reviewed when authored; they are still
        # held to https, no-whitespace and the rel vocabulary.
        model_authored = "/implemented-requirements/" in where
        if any(c.isspace() for c in href):
            errs.append(f"{where}: href contains whitespace")
        elif not href.startswith("https://"):
            errs.append(f"{where}: href is not https ({href[:60]})")
        elif model_authored and urlparse(href).netloc not in DOC_HOSTS:
            errs.append(f"{where}: undeclared host {urlparse(href).netloc}")
        rel = link.get("rel")
        if rel and rel not in REL_VOCABULARY:
            errs.append(f"{where}: rel {rel!r} is not one of {sorted(REL_VOCABULARY)}")
    return (not errs, errs)


def back_matter_intact(doc: dict) -> tuple[bool, list[str]]:
    """Every internal citation resolves, and every resource says what the audit found.

    D9 moved citations into back-matter, which introduces two failure modes the
    schema cannot see: a `#uuid` that names no resource (the requirement then cites
    nothing at all, silently), and a resource with no recorded status (so a dead
    citation looks the same as a live one).
    """
    cd = doc["component-definition"]
    resources = {r["uuid"]: r for r in cd.get("back-matter", {}).get("resources", [])}
    errs, cited = [], set()
    for comp in cd["components"]:
        for ci in comp.get("control-implementations", []):
            for req in ci.get("implemented-requirements", []):
                for link in req.get("links", []):
                    href = link.get("href", "")
                    if not href.startswith("#"):
                        continue
                    cited.add(href[1:])
                    if href[1:] not in resources:
                        errs.append(
                            f"{comp['title']!r} {req.get('control-id')}: dangling "
                            f"back-matter reference {href[1:]}"
                        )
    allowed = {"live", "dead", "unreachable", "unknown"}
    for uuid_, res in resources.items():
        if not res.get("rlinks"):
            errs.append(f"resource {uuid_}: no rlinks, so it points nowhere")
            continue
        for rlink in res["rlinks"]:
            href = rlink.get("href", "")
            if not href.startswith("https://"):
                errs.append(f"resource {uuid_}: rlink is not https ({href[:50]})")
        statuses = [p["value"] for p in res.get("props", []) if p.get("name") == "retrieval-status"]
        if len(statuses) != 1:
            errs.append(f"resource {uuid_}: {len(statuses)} retrieval-status props, expected 1")
        elif statuses[0] not in allowed:
            errs.append(f"resource {uuid_}: retrieval-status {statuses[0]!r} is not one of {sorted(allowed)}")
    return (not errs, errs)


def status_vocabulary(doc: dict) -> tuple[bool, list[str]]:
    """Every `status` prop must be one of the four declared statuses.

    The vocabulary is defined in contract.control, but nothing downstream enforced
    it: regenerate_*.py copies the value straight into a prop, so a hand-edited
    result file could publish "Partially supported" and no check would notice.

    The prop is named `implementation-status` and carries NIST OSCAL's own
    vocabulary (implemented | partial | planned | alternative | not-applicable).
    `not-supported` is a declared extension for "in scope, capability absent, no
    compensating measure" — documented in D6 — because OSCAL's enum has no state
    for it and the alternatives would be untrue. Anything else is a defect.
    """
    allowed = {
        "implemented",
        "partial",
        "planned",
        "alternative",
        "not-applicable",
        "not-supported",
    }
    errs = []
    for comp in doc["component-definition"]["components"]:
        for ci in comp.get("control-implementations", []):
            for req in ci.get("implemented-requirements", []):
                for prop in req.get("props", []):
                    if prop.get("name") == "implementation-status" and prop.get("value") not in allowed:
                        errs.append(
                            f"{comp['title']!r} {req.get('control-id')}: implementation-status "
                            f"{prop.get('value')!r} is not one of {sorted(allowed)}"
                        )
    return (not errs, errs)


def requirement_shape(provider: str, doc: dict, regen) -> tuple[bool, list[str]]:
    """Every assessed service carries exactly the requirements its prompt set yields.

    The expected count is derived from data/<provider>/assessment-prompts.json, not
    pinned, so scoping or adding a prompt moves the expectation with it: 46 for an
    ordinary service, 49 for one listed in data/<provider>/database-services.json
    (the three database controls). Two prompts mapping to one control dedupe, which
    is why this counts distinct ids rather than summing prompt lengths.

    A service assessed before a contract change carries the old count and fails
    here. That is the point: without this, a half-converted corpus is green — every
    individual requirement is valid, the vocabulary is valid, and the only symptom
    is that two services in the same catalogue answer different questions.
    """
    prompts_path = REPO_ROOT / "data" / provider / "assessment-prompts.json"
    if not prompts_path.exists():
        return (True, [])
    prompts = json.loads(prompts_path.read_text())["prompts"]

    scoped_cache: dict[str, set[str]] = {}

    def slugs_for(scope: str) -> set[str]:
        if scope not in scoped_cache:
            path = REPO_ROOT / "data" / provider / f"{scope}.json"
            scoped_cache[scope] = (
                set(json.loads(path.read_text()).get("slugs", [])) if path.exists() else set()
            )
        return scoped_cache[scope]

    expected_cache: dict[str, int] = {}

    def expected(slug: str) -> int:
        if slug not in expected_cache:
            ids: set[str] = set()
            for p in prompts:
                if p.get("kind") != "control":
                    continue
                scope = p.get("applies-to")
                if scope and slug not in slugs_for(scope):
                    continue
                ids |= set(p.get("control-ids", []))
            expected_cache[slug] = len(ids)
        return expected_cache[slug]

    slug_by_title = {t: s for s, t in regen.titles().items()}
    errs: list[str] = []
    for comp in doc["component-definition"]["components"]:
        ism = [
            ci
            for ci in comp.get("control-implementations", [])
            if str(ci.get("source", "")).startswith("../data/ism/")
        ]
        if not ism:
            continue
        if len(ism) > 1:
            errs.append(f"{comp['title']!r}: {len(ism)} ISM control-implementations, expected 1")
            continue
        slug = slug_by_title.get(comp["title"])
        if slug is None:
            errs.append(f"{comp['title']!r}: assessed but absent from the committed title map")
            continue
        found = len(ism[0].get("implemented-requirements", []))
        want = expected(slug)
        if found != want:
            errs.append(
                f"{comp['title']!r}: {found} requirements, expected {want} — re-assess this "
                "service under the current prompt contract"
            )
    return (not errs, errs)


def titles_are_names(provider: str) -> tuple[bool, list[str]]:
    """No committed display title may be its own slug.

    Both service regenerators fall back to `(slug, slug)` when the upstream doc
    comment cannot be fetched or parsed, so a refresh that lost its network
    arrives looking like a page of renames. Every committed title is a
    human-readable name, so an entry equal to its own key is a machine artifact:
    the catalogue should never carry one, whoever produced it.
    """
    path = REPO_ROOT / "data" / provider / "service-titles.json"
    if not path.exists():
        return (True, [])
    titles = json.loads(path.read_text())
    bad = sorted(s for s, t in titles.items() if s == t)
    return (not bad, [f"{s!r} carries its slug as its title" for s in bad])


def ism_extract_fresh() -> tuple[bool, list[str]]:
    """data/ism/controls.json must match a fresh extraction from the vendored ISM.

    The extraction is the id index the other two checks resolve against, so a
    hand-edited or stale extraction would quietly widen what counts as a valid
    control id.
    """
    if not ISM_CONTROLS.exists():
        return (True, [])
    try:
        mod = _load_module("extract_ism.py")
    except Exception as e:  # noqa: BLE001 - report, don't crash the gate
        return (False, [f"extract_ism.py failed to load: {e}"])
    built = mod.build()
    committed = json.loads(ISM_CONTROLS.read_text())
    if built == committed:
        return (True, [])
    if built["control-count"] != committed.get("control-count"):
        return (
            False,
            [
                f"control count {committed.get('control-count')} committed vs "
                f"{built['control-count']} extracted — run scripts/extract_ism.py"
            ],
        )
    return (False, ["extraction differs from the vendored catalogue — run scripts/extract_ism.py"])


def main() -> int:
    ok = True

    ef, eerrs = ism_extract_fresh()
    print("[ism]")
    print(f"  extract-fresh  {'PASS' if ef else 'FAIL: ' + '; '.join(eerrs[:2])}")
    ok = ok and ef
    print()

    for provider, script, rel in PROVIDERS:
        scaffold = REPO_ROOT / rel
        print(f"[{provider}]")
        # Loaded once: `fresh` re-loads it for the byte comparison, and the
        # requirement-shape check needs the same slug<->title map the build used.
        regen = _load_module(script)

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

        tv, terrs = titles_are_names(provider)
        if (REPO_ROOT / "data" / provider / "service-titles.json").exists():
            print(f"  titles-are-names {'PASS' if tv else 'FAIL: ' + '; '.join(terrs[:3])}")
            ok = ok and tv

        iv, ierrs = ism_ids_resolve(doc)
        has_ism = iv and any(
            str(ci.get("source", "")).startswith("../data/ism/")
            for comp in doc["component-definition"]["components"]
            for ci in comp.get("control-implementations", [])
        )
        if has_ism or not iv:
            print(f"  ism-control-ids {'PASS' if iv else 'FAIL: ' + '; '.join(ierrs[:3])}")
            ok = ok and iv

        lv, lerrs = ism_prose_leak(doc)
        print(f"  ism-prose-free {'PASS' if lv else 'FAIL: ' + '; '.join(lerrs[:3])}")
        ok = ok and lv

        pv, perrs = no_placeholders(doc)
        print(f"  no-placeholders {'PASS' if pv else 'FAIL: ' + '; '.join(perrs[:3])}")
        ok = ok and pv

        bmv, bmerrs = back_matter_intact(doc)
        print(f"  back-matter    {'PASS' if bmv else 'FAIL: ' + '; '.join(bmerrs[:3])}")
        ok = ok and bmv

        lsv, lserrs = link_shape(doc)
        print(f"  link-shape     {'PASS' if lsv else 'FAIL: ' + '; '.join(lserrs[:3])}")
        ok = ok and lsv

        sv, serrs = status_vocabulary(doc)
        print(f"  status-vocab   {'PASS' if sv else 'FAIL: ' + '; '.join(serrs[:3])}")
        ok = ok and sv

        rs, rerrs = requirement_shape(provider, doc, regen)
        shown = f"FAIL ({len(rerrs)}): " + "; ".join(rerrs[:3]) if rerrs else "PASS"
        print(f"  requirement-shape {shown}")
        ok = ok and rs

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