# Citation structure and link health — implementation plan

> **For Hermes:** implement task by task; every task ends with a command whose output is stated. There is no pytest suite in this repo and adding one is out of scope — verification is the gate plus a dated measurement, exactly as `scripts/check_gate.py` and `scripts/check_links.py` already work.

**Goal:** every citation in the four catalogues becomes a back-matter `resource` carrying its audited retrieval status, held to a deterministic gate; new assessments cite real pages because the prompt carries the service's documentation root and the pipeline checks each link at write time.

**Architecture:** three layers, in the order D9 fixes them. Structure first (`scripts/oscal_links.py` + two gate checks), because it changes the document shape everything else writes into. Cause second (docs roots + write-time fetch), because it stops new dead links being created. Measurement last, so the before/after is a number and not an impression.

**Baseline to beat:** 6,517 distinct URLs, 1,129 dead (17.3%); Azure 33.7% of requirements citing ≥1 dead link, GCP 29.6%, AWS 2.5%. Source: `docs/link-health.md`.

---

## Phase 0 — make the audit machine-readable

### Task 0.1: emit a per-URL retrieval map from the audit

**Objective:** `data/link-health.json` gains a `retrieval` map the regenerators can read, so a citation's status travels with the document instead of living only in prose.

**Files:**
- Modify: `scripts/check_links.py` (function `report`, near the returned dict)

**Step 1: add the map**

```python
    retrieval = {
        url: {"status": ("live" if r["status"] in LIVE else
                         "dead" if r["status"] == 404 else "unreachable"),
              **({"code": r["status"]} if r["status"] not in LIVE else {})}
        for url, r in recs.items()
    }
```

and include `"retrieval": retrieval,` in the returned dict, above `"dead_urls"`.

**Step 2: regenerate from the existing cache (no network)**

Run: `scripts/.venv/bin/python scripts/check_links.py --report`
Expected: the same summary numbers as before (6,517 / 1,129 dead), `wrote data/link-health.json`.

**Step 3: confirm the shape**

Run: `python3 -c "import json;d=json.load(open('data/link-health.json'));print(len(d['retrieval']), [ (k,v) for k,v in d['retrieval'].items() if v['status']=='dead'][:1])"`
Expected: `6517 [('https://…', {'status': 'dead', 'code': 404})]`

### Task 0.2: prove the map covers every URL the corpus cites

**Objective:** catch the case where a regeneration cites a URL the audit never saw — it would silently read `unknown`.

**Step 1: probe**

```bash
scripts/.venv/bin/python - <<'PY'
import json, glob
au = json.load(open("data/link-health.json"))["retrieval"]
missing = {l["href"] for f in glob.glob("data/*/assessment-results/*.json")
           for r in json.load(open(f))["requirements"]
           for l in r.get("links", []) if l.get("href","").startswith("http")} - set(au)
print("cited but never audited:", len(missing), list(missing)[:3])
PY
```

Expected: `cited but never audited: 0 …`. If non-zero, re-run the sweep before continuing — `unknown` is a legitimate state but it must be rare enough to mean something.

---

## Phase 1 — structure: citations become back-matter resources

### Task 1.1: create the citation helper module

**Objective:** one place that turns `href`s into resources and rewrites requirement links, so four regenerators cannot drift.

**Files:**
- Create: `scripts/oscal_links.py`

**Step 1: write the module**

```python
"""Citations as OSCAL back-matter resources (D9).

A requirement's `links` point at a resource uuid inside this document rather than
at the open web. The URL, its media type and what the last audit found all live on
the resource, so a dead citation is a fact a consumer can query instead of an
implicit promise.

Deterministic: the resource uuid is seeded from provider and href, so re-running a
regenerator produces byte-identical output for unchanged input.
"""

import hashlib
import uuid

RETRIEVAL_STATUSES = {"live", "dead", "unreachable", "unknown"}


def v4(seed: str) -> str:
    h = bytearray(hashlib.sha256(seed.encode()).digest()[:16])
    h[6] = (h[6] & 0x0F) | 0x40
    h[8] = (h[8] & 0x3F) | 0x80
    return str(uuid.UUID(bytes=bytes(h)))


def resource_uuid(provider: str, href: str) -> str:
    return v4(f"{provider}:resource:{href}")


def build_resources(provider: str, requirements: list[dict], retrieval: dict) -> list[dict]:
    """One resource per distinct https href, in sorted order."""
    hrefs = sorted({l["href"] for r in requirements for l in r.get("links", [])
                    if l.get("href", "").startswith("http")})
    out = []
    for href in hrefs:
        meta = retrieval.get(href, {"status": "unknown"})
        res = {
            "uuid": resource_uuid(provider, href),
            "rlinks": [{"href": href, "media-type": "text/html"}],
            "props": [{"name": "retrieval-status", "value": meta["status"]}],
        }
        if meta.get("code"):
            res["props"].append({"name": "http-status", "value": str(meta["code"])})
        out.append(res)
    return out


def rewrite_links(provider: str, requirements: list[dict]) -> None:
    """Point each requirement at its resource; leave non-http links untouched."""
    for req in requirements:
        rewritten = []
        for link in req.get("links", []):
            href = link.get("href", "")
            if href.startswith("http"):
                new = {"href": f"#{resource_uuid(provider, href)}",
                       "rel": link.get("rel", "reference")}
                if link.get("text"):
                    new["text"] = link["text"]
                rewritten.append(new)
            else:
                rewritten.append(link)
        if rewritten:
            req["links"] = rewritten
```

**Step 2: smoke it**

Run: `scripts/.venv/bin/python -c "import sys;sys.path.insert(0,'scripts');import oscal_links as o;print(o.resource_uuid('aws','https://x'))"`
Expected: a uuid string.

### Task 1.2: add a `link-shape` gate check

**Objective:** catch the syntactic class the schema cannot — non-https, unknown host, whitespace, undeclared `rel`.

**Files:**
- Modify: `scripts/check_gate.py` (new function after `no_placeholders`; wire into the per-provider block after the `no-placeholders` line)

**Step 1: the check**

```python
DOC_HOSTS = {
    "docs.aws.amazon.com", "aws.amazon.com", "health.aws.amazon.com",
    "learn.microsoft.com", "azure.microsoft.com", "www.microsoft.com",
    "servicetrust.microsoft.com",
    "cloud.google.com", "docs.cloud.google.com", "developers.google.com",
    "support.google.com", "status.cloud.google.com",
    "docs.openshift.com", "registry.terraform.io", "karpenter.sh",
}
# D9: `remediation` is vendor-supplied guidance from Security Hub, kept as a
# declared extension for the same reason D6 kept `not-supported` - OSCAL's rel is
# a token, not an enum, and no OSCAL value says "how to fix this".
REL_VOCABULARY = {"reference", "related", "incorporated-into", "remediation"}


def link_shape(doc: dict) -> tuple[bool, list[str]]:
    errs = []
    for comp in doc["component-definition"]["components"]:
        for ci in comp.get("control-implementations", []):
            for req in ci.get("implemented-requirements", []):
                for link in req.get("links", []):
                    href = link.get("href", "")
                    if href.startswith("#"):
                        continue
                    if any(c.isspace() for c in href):
                        errs.append(f"{comp['title']!r} {req.get('control-id')}: href contains whitespace")
                    elif not href.startswith("https://"):
                        errs.append(f"{comp['title']!r} {req.get('control-id')}: href is not https: {href[:60]}")
                    elif urlparse(href).netloc not in DOC_HOSTS:
                        errs.append(f"{comp['title']!r} {req.get('control-id')}: undeclared host {urlparse(href).netloc}")
                    rel = link.get("rel")
                    if rel and rel not in REL_VOCABULARY:
                        errs.append(f"{comp['title']!r} {req.get('control-id')}: rel {rel!r} not declared")
    return (not errs, errs)
```

Add `from urllib.parse import urlparse` to the imports.

**Step 2: wire it in, next to the other checks**

```python
        lsv, lserrs = link_shape(doc)
        print(f"  link-shape     {'PASS' if lsv else 'FAIL: ' + '; '.join(lserrs[:3])}")
        ok = ok and lsv
```

**Step 3: run the gate on the un-migrated catalogues**

Run: `scripts/.venv/bin/python scripts/check_gate.py`
Expected: `link-shape PASS` on all four, or a FAIL naming the malformed URL — that URL contains a space, so a FAIL is the correct outcome and Task 1.3 fixes it.

### Task 1.3: prove the check fails when it should

**Objective:** a check nobody has seen fail is a check that might be wired to nothing.

**Files:**
- Modify: a copy, never the corpus: `/tmp/gatetest/aws/aws-services.component-definition.oscal.json`

**Step 1: inject two defects into a scratch copy**

```bash
mkdir -p /tmp/gatetest && cd /tmp/gatetest
rsync -a --exclude .git --exclude .venv ~/Projects/cloud-services-oscal/ /tmp/gatetest/
python3 - <<'PY'
import json
p="aws/aws-services.component-definition.oscal.json"
d=json.load(open(p))
req = next(r for c in d["component-definition"]["components"]
           for ci in c.get("control-implementations", [])
           for r in ci.get("implemented-requirements", []) if r.get("links"))
req["links"][0]["href"] = "http://docs.example.com/a b.html"
req["links"][0]["rel"] = "fixed-by"
json.dump(d, open(p,"w"), indent=2)
PY
```

**Step 2: run the gate there**

Run: `.venv/bin/python scripts/check_gate.py | grep -A3 "\[aws\]"`
Expected: `link-shape FAIL:` naming the non-https href, the whitespace and the undeclared rel — all three in one run, which is what makes the check useful.

**Step 3: delete the scratch tree**

Run: `rm -rf /tmp/gatetest`

### Task 1.4: emit back-matter in the AWS regenerator

**Objective:** one provider migrated end to end before touching the other three.

**Files:**
- Modify: `scripts/regenerate_aws.py` — `build()` (the `return {"component-definition": …}` block, around line 440) and the import block

**Step 1: load the retrieval map and rewrite, before returning**

```python
    retrieval = json.loads((REPO_ROOT / "data" / "link-health.json").read_text())["retrieval"] \
        if (REPO_ROOT / "data" / "link-health.json").exists() else {}
    resources = oscal_links.build_resources("aws", requirements, retrieval)
    oscal_links.rewrite_links("aws", requirements)
```

Place it immediately after `requirements` is fully assembled and before the `return`, then add to the returned dict:

```python
        "back-matter": {"resources": resources} if resources else {},
```

**Step 2: regenerate**

Run: `scripts/.venv/bin/python scripts/regenerate_aws.py`
Expected: `stamped 0.2.4 (<date>)`, `components: 456`, no traceback.

**Step 3: count what landed**

Run: `python3 -c "import json;d=json.load(open('aws/aws-services.component-definition.oscal.json'))['component-definition'];print('resources',len(d.get('back-matter',{}).get('resources',[])));h=[l['href'] for c in d['components'] for ci in c.get('control-implementations',[]) for r in ci.get('implemented-requirements',[]) for l in r.get('links',[])];print('inline https left:',sum(1 for x in h if x.startswith('http')));print('internal refs:',sum(1 for x in h if x.startswith('#')))"`
Expected: `resources 3535`, `inline https left: 0`, `internal refs: 9404` — the audit's distinct count and the citation count.

### Task 1.5: add the `back-matter-intact` check

**Objective:** hold the two properties back-matter introduces: every internal reference resolves, and every resource says what the audit found.

**Files:**
- Modify: `scripts/check_gate.py`

**Step 1: the check**

```python
def back_matter_intact(doc: dict) -> tuple[bool, list[str]]:
    cd = doc["component-definition"]
    resources = {r["uuid"]: r for r in cd.get("back-matter", {}).get("resources", [])}
    errs, cited = [], set()
    for comp in cd["components"]:
        for ci in comp.get("control-implementations", []):
            for req in ci.get("implemented-requirements", []):
                for link in req.get("links", []):
                    href = link.get("href", "")
                    if href.startswith("#"):
                        cited.add(href[1:])
                        if href[1:] not in resources:
                            errs.append(f"{comp['title']!r} {req.get('control-id')}: dangling back-matter reference {href[1:]}")
    for uuid_, res in resources.items():
        if not res.get("rlinks"):
            errs.append(f"resource {uuid_} has no rlinks")
        statuses = [p["value"] for p in res.get("props", []) if p["name"] == "retrieval-status"]
        if len(statuses) != 1:
            errs.append(f"resource {uuid_} carries {len(statuses)} retrieval-status props")
        elif statuses[0] not in oscal_links.RETRIEVAL_STATUSES:
            errs.append(f"resource {uuid_} retrieval-status {statuses[0]!r} not declared")
    return (not errs, errs)
```

**Step 2: wire and run**

Run: `scripts/.venv/bin/python scripts/check_gate.py | grep -E "\[aws\]|back-matter" -A2`
Expected: `back-matter-intact PASS` for AWS, PASS (nothing to check) for providers not yet migrated.

### Task 1.6: migrate the other three providers

**Objective:** the same three lines in each regenerator, then one regeneration.

**Files:**
- Modify: `scripts/regenerate_azure.py`, `scripts/regenerate_gcp.py`, `scripts/regenerate_kubernetes.py`

**Step 1: same call with the provider name**

For each: build resources from that provider's `requirements`, rewrite its links, add `"back-matter": {"resources": resources} if resources else {}`. Kubernetes has no assessment results, so it emits nothing — confirm rather than assume.

**Step 2: regenerate all and gate**

```bash
for p in aws azure gcp kubernetes; do scripts/.venv/bin/python scripts/regenerate_$p.py; done
scripts/.venv/bin/python scripts/check_gate.py
```

Expected: `stamped` on the three that changed, then ten checks PASS per provider plus `link-shape` and `back-matter-intact`; exit 0.

**Step 3: resource counts match distinct URLs**

Run: `python3 -c "import json;[print(p, len(json.load(open(f'{p}/{p}-services.component-definition.oscal.json'))['component-definition'].get('back-matter',{}).get('resources',[]))) for p in ('aws','azure','gcp')]"`
Expected: `aws 3535`, `azure 2338`, `gcp 644` — the per-provider distinct counts from the audit.

### Task 1.7: document the shape

**Files:**
- Modify: `docs/link-health.md` (new section "Where a citation lives"), `docs/control-implementations.md` (two rows in the gate-failure table)

Content: a requirement's `href` is `#<resource-uuid>`; the URL, `media-type` and `retrieval-status` live on the resource; the gate holds shape and integrity, never reachability; a dead citation stays in the document and says so.

Run: `scripts/.venv/bin/python scripts/check_docs.py`
Expected: `6 documents checked, 0 problem(s)`.

---

## Phase 2 — cause: stop creating dead links

### Task 2.1: derive a documentation root per service

**Objective:** the model guesses paths; give it the tree it should be citing from, derived from what already works rather than curated by hand.

**Files:**
- Create: `scripts/derive_docs_roots.py`
- Output: `data/<provider>/docs-roots.json`

**Step 1: derive from live citations**

```python
"""Root = the directory prefix shared by a service's live citations.

A hand-written table of 456 documentation roots would rot; the audit already knows
which of the model's own citations resolve, so the majority prefix among the live
ones is the tree that service's pages actually live in.
"""
import json, glob, collections
from urllib.parse import urlparse

LIVE = {"live"}
au = json.load(open("data/link-health.json"))["retrieval"]

def root_of(url: str) -> str:
    parts = urlparse(url)
    segs = [s for s in parts.path.split("/") if s]
    keep = segs[:3] if len(segs) >= 3 else segs[:-1]   # /<service>/latest/<guide>/
    return f"{parts.scheme}://{parts.netloc}/" + "/".join(keep) + "/"

for prov in ("aws", "azure", "gcp"):
    roots = {}
    for f in glob.glob(f"data/{prov}/assessment-results/*.json"):
        slug = f.split("/")[-1][:-5]
        counts = collections.Counter(
            root_of(l["href"]) for r in json.load(open(f))["requirements"]
            for l in r.get("links", [])
            if l.get("href", "").startswith("http") and au.get(l["href"], {}).get("status") == "live"
        )
        if counts:
            roots[slug] = counts.most_common(1)[0][0]
    json.dump(roots, open(f"data/{prov}/docs-roots.json", "w"), indent=2, sort_keys=True)
    print(prov, len(roots), "roots")
```

**Step 2: run it**

Run: `scripts/.venv/bin/python scripts/derive_docs_roots.py`
Expected: `aws 102 roots`, `azure ~86 roots`, `gcp 19 roots` — any service with no live citation has no root, which is itself the finding.

**Step 3: spot-check three**

Run: `python3 -c "import json;d=json.load(open('data/aws/docs-roots.json'));[print(k,v) for k,v in list(d.items())[:3]]"`
Expected: prefixes such as `https://docs.aws.amazon.com/aws-backup/latest/devguide/` — if a root looks like a single page rather than a tree, the prefix rule needs fixing before it goes into a prompt.

### Task 2.2: put the root in the prompt

**Files:**
- Modify: `scripts/assess-with-llm.py` — `control_prompt_text`, and `assess_service` to pass the root

**Step 1: append one line to the user message**

```python
def control_prompt_text(prompt: dict, service: str, permitted: dict, docs_root: str | None = None) -> str:
    ...
    text = f"Cloud service under assessment: {service}.\n\n" + prompt["prompt"].replace("{SERVICE}", service)
    if docs_root:
        text += (f"\n\nCite only pages under {docs_root} — that is where this service's "
                 "documentation lives. If a fact is not documented there, say so in `gap` "
                 "rather than inventing a page.")
    return text
```

**Step 2: thread it through**

`assess_service` loads `data/<provider>/docs-roots.json` once, passes `roots.get(slug)` into `assess_control`, and `assess_control` passes it to `control_prompt_text`. Missing file → `None` → prompt unchanged, so this is safe to land before the roots exist.

**Step 3: dry-run proves no extra calls**

Run: `scripts/.venv/bin/python scripts/assess-with-llm.py --provider aws --only-service "AWS Key Management Service" --dry-run --limit 1`
Expected: `(dry-run) would write … 46 requirement(s), 20 call(s)` — unchanged count, and nothing written.

### Task 2.3: verify links at write time, one repair round

**Objective:** the only mechanism that sees Microsoft's invented leaf pages is a fetch while the statement is still in context.

**Files:**
- Modify: `scripts/assess-with-llm.py` — after `assess_service` assembles `requirements`, before `write_result`

**Step 1: reuse the audit's checker**

```python
def repair_links(llm, prompt_name: str, findings: dict, docs_root: str | None) -> None:
    """Fetch each distinct href once; on failure, one repair round, then record.

    A 404 here is cheap to fix and expensive to discover later: 17% of the corpus's
    citations were dead before anyone looked.
    """
    checked: dict[str, dict] = {}
    dead = []
    for cid, f in findings.items():
        for link in f.get("links", []):
            href = link.get("href", "")
            if not href.startswith("http"):
                continue
            if href not in checked:
                checked[href] = check_links.check(href)
            link["retrieval-status"] = (
                "live" if checked[href]["status"] in check_links.LIVE
                else "dead" if checked[href]["status"] == 404 else "unreachable"
            )
            if link["retrieval-status"] == "dead":
                dead.append((cid, href))
    ...
```

Import `check_links` as a module (it is already in `scripts/`), reuse `check_links.check` rather than writing a second HTTP client. The repair round asks once, for the dead hrefs only, with the root restated, and records whatever comes back — no loop, no third attempt.

**Step 2: keep the status in the result file, not only the catalogue**

`result_document` writes `links` as-is, so `retrieval-status` survives into `data/<provider>/assessment-results/<slug>.json`. Task 3.1 then trusts it instead of re-fetching.

**Step 3: one service, end to end**

Run: `scripts/.venv/bin/python scripts/assess-with-llm.py --provider aws --only-service "AWS Key Management Service" --force --max-calls 4300`
Expected: `wrote … 46 requirement(s), 20 call(s)`; then `python3 -c "import json;d=json.load(open('data/aws/assessment-results/kms.json'));print(sum(1 for r in d['requirements'] for l in r['links'] if l.get('retrieval-status')=='dead'),'dead of',sum(len(r['links']) for r in d['requirements']))"` → a small number, ideally 0.

### Task 2.4: measure the delta on a sample

**Objective:** a before/after number, in the format the audit already uses.

**Files:** none — measurement only.

**Step 1: re-assess ten services with the new pipeline**

```bash
for s in kms s3 dynamodb lambda ec2 rds sns sqs iam cloudfront; do
  scripts/.venv/bin/python scripts/assess-with-llm.py --only-service "$s" --force --max-calls 5000
done
```

**Step 2: compare dead rates for those ten only**

Extend `scripts/check_links.py --report` with a `--since <file>` filter, or compute by hand: dead instances ÷ link instances for those ten before (from git) and after. Expected: measurably lower, or the root injection is not doing what G1 claimed and Task 2.2 should be reconsidered before spending 3.5 hours on a full AWS re-run.

---

## Phase 3 — close the loop

### Task 3.1: let the audit trust recorded status

**Files:** `scripts/check_links.py`

Read `retrieval-status` from result files; only fetch URLs with no recorded status or marked `unreachable`. Run: `scripts/.venv/bin/python scripts/check_links.py --report` → same summary, a fraction of the previous sweep time.

### Task 3.2: regenerate, gate, commit

```bash
for p in aws azure gcp kubernetes; do scripts/.venv/bin/python scripts/regenerate_$p.py; done
scripts/.venv/bin/python scripts/check_gate.py
scripts/.venv/bin/python scripts/check_docs.py
git worktree add -q --detach /tmp/v HEAD && (cd /tmp/v && ~/Projects/cloud-services-oscal/scripts/.venv/bin/python scripts/check_gate.py)
```

Expected: gate exit 0 in both the working tree and the clean worktree; docs 0 problems. Then commit in three pieces: structure (helper + checks + catalogues), cause (roots + prompt + write-time check), measurement (audit rewrite + docs).

### Task 3.3: update the records

- `docs/decisions.md`: D9 status → `decided, implemented`.
- `docs/link-health.md`: new before/after table.
- `cloud-services-oscal` skill: the shapes the next session needs — `oscal_links.py` exists, citations are `#uuid`, `link-shape`/`back-matter-intact` exist, and the roots file per provider.

---

## Risks and their answers

| Risk | Answer |
|---|---|
| `fresh` breaks because `build()` now reads `data/link-health.json` | The map is committed and deterministic; a missing file yields `{}` and every status becomes `unknown`, which still passes `back-matter-intact`. |
| Catalogue size grows ~600 KB across four files | Accepted: 6,517 resources at ~90 bytes each. Measure with `ls -lh` before committing and state it in the commit message. |
| A wrong root in a prompt makes the model cite worse pages | Task 2.4's sample is the gate on that claim; do not run a full provider pass until it shows an improvement. |
| Write-time fetching doubles AWS run time | Bounded: one fetch per distinct URL per service (~2) and one repair call. If the sample shows >60% overhead, batch the checks after the service rather than per prompt. |
| `remediation` is not an OSCAL rel | Kept as a declared extension in `REL_VOCABULARY` with the reason in code, mirroring D6's treatment of `not-supported`. Recorded in D9. |

## Out of scope

G8 (semantic relevance scoring) — a judge that will be wrong, output that is a lead, not a status. Revisit when a reviewer asks "does this page support this sentence?" and wants a ranking, not a verdict.
