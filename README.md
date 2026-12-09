# cloud-services-oscal

OSCAL component-definition catalogues of cloud services and Kubernetes
hardening. Each catalogue lives in its own directory as one valid OSCAL
`component-definition`:

- **`aws/`, `azure/`, `gcp/`** — one `service` component per cloud service,
  sourced from the authoritative SDK/discovery tree for each provider (455, 300
  and 186 services respectively).
- **`kubernetes/`** — a hardening component-definition: one component per
  Kubernetes security domain (11 domains) carrying 138 controls from the CIS
  Kubernetes Benchmark v2.0 (spine), NSA/CISA Hardening Guidance v1.2, the
  OWASP Cheat Sheet + Top Ten (2025) and the kubernetes.io Security Checklist.

This repository exists so a compliance team has a stable, machine-readable,
diffable inventory of cloud services and a Kubernetes hardening baseline to
build security reviews on. Every artefact is **deterministically regenerated**
from committed source maps, **validated against the NIST OSCAL 1.2.3 schema**,
and gated by a network-free CI check (freshness, schema validity, unique
titles/uuids, pinned OSCAL version). The catalogues are inventory and
describes-never-certifies: they list what a service can support, never that a
live system satisfies a control.

## What is in here

```
aws/     aws-services.component-definition.oscal.json     455 components
azure/   azure-services.component-definition.oscal.json   300 components
gcp/     gcp-services.component-definition.oscal.json     186 components
kubernetes/ kubernetes.component-definition.oscal.json   11 components (138 controls)
data/
  aws/service-titles.json          slug -> display title (commit source per provider)
  aws/service-descriptions.json    slug -> curated functional description
  aws/service-controls.json        slug -> AWS Security Hub control ids
  aws/prowler-rollups.json         service families a Prowler check rolls up into
  aws/aws_security-hub.oscal.json  vendored AWS Security Hub catalogue (452 controls)
  aws/prowler-checks.json          vendored Prowler AWS check metadata (687 checks)
  azure/service-titles.json
  azure/service-descriptions.json
  azure/psrule-rules.json          vendored PSRule for Azure rules (197)
  azure/prowler-checks.json        vendored Prowler Azure checks (210)
  azure/azure-policy.json          vendored built-in Azure Policy definitions (720)
  gcp/service-titles.json
  gcp/service-descriptions.json
  gcp/prowler-checks.json          vendored Prowler GCP checks (116)
  gcp/steampipe-controls.json      vendored Steampipe GCP policy bundle (203)
  <provider>/assessment-prompts.json   authored prompts + ISM control mapping
  <provider>/assessment-results/       committed LLM assessment output, one file per service
  ism/ISM_catalog.json             vendored ACSC ISM OSCAL catalogue (CC BY 4.0)
  ism/controls.json                flat id index extracted from it (scripts/extract_ism.py)
  ism/NOTICE-ism-oscal, LICENSE-*  upstream licence and attribution for the ISM
  kubernetes/domains.json          security domains + source links (commit source)
  kubernetes/controls.json         CIS 2.0 control -> domain / title / remediation map
  kubernetes/supplements.json      NSA/OWASP items for domains CIS does not cover
  oscal_component_schema.json      cached NIST OSCAL 1.2.3 schema for the gate
  <provider>/refresh-report.txt    last refresh's added / retitled / removed breakdown
  <provider>/LICENSE-*             upstream licence for every vendored catalogue
docs/
  decisions.md                     model decisions D1-D4
  licensing.md                     licence basis for every third-party source
scripts/
  regenerate_aws.py                deterministic regenerator (AWS)
  regenerate_azure.py              deterministic regenerator (Azure)
  regenerate_gcp.py                deterministic regenerator (GCP)
  regenerate_kubernetes.py         deterministic regenerator (Kubernetes)
  check_gate.py                    multi-provider freshness + validity + coverage gate
  extract_ism.py                   deterministic id index from the vendored ISM
  check_docs.py                    guard: docs name real scripts, flags and paths
  check_links.py                   audit the links the model cites (see docs/link-health.md)
  derive_docs_roots.py             derive each service's documentation root from its live citations
  oscal_links.py                   citations as back-matter resources (D9)
  update_catalogue.py              one command: roots, audit, regenerate, gate
  refresh_services.py              fetch live service lists, report drift (AWS/Azure/GCP)
  stage_services_if_changed.py     stage a service refresh only when it really changed
  assess-with-llm.py               LLM assessment of AWS/Azure/GCP services against ACSC ISM
```

The scaffolds are generated, not hand-authored. Each
`*-services.component-definition.oscal.json` is the single committed artifact;
everything in `data/` and `scripts/` exists so it can be reproduced and verified.
The links the model cites have been audited for reachability: 17.3% are dead, and
`docs/link-health.md` reports which and why. A live link is not a verified claim.

## What each scaffold contains

The procedure for adding, changing or removing any of this content — every source
type, the invariants, and what each gate failure means — is
[`docs/control-implementations.md`](docs/control-implementations.md).

Every provider follows the same rules: one OSCAL `service` component per cloud
service, with a deterministic `uuid` (sha256 of the service slug, forced to v4
bits — so identical input yields identical bytes and the catalogue diffs cleanly
across regenerations), the display name as `title`, and a curated functional
`description`. Where a licensed control source exists, the component also carries
**one `control-implementation` per source** — never merged, so a reader can always
tell which catalogue a claim came from. Service names are unique within each
provider, enforced by the gate.

## Coverage at a glance

Counts are as at the last regeneration; an assessed service adds 46 requirements,
or 49 if it is a data store in `data/<provider>/database-services.json`, without
changing the component or covered-service counts.

| Catalogue | Components | With controls | Requirements | Sources |
|---|---|---|---|---|
| **AWS** | 455 | **102** (22%) | 1,260 | Security Hub, Prowler, ACSC ISM |
| **Azure** | 300 | **87** (29%) | 1,127 | PSRule for Azure, Prowler, Azure Policy |
| **GCP** | 186 | **19** (10%) | 315 | Prowler, Steampipe |
| **Kubernetes** | 11 | 11 | 138 | CIS v2.0 via kube-bench, NSA/CISA, OWASP |

Every remaining service has no licence-clean source identified and is left empty.
Two ceilings are recorded rather than chased: D2 keeps ~38 partner services in
Azure out of scope, and the uncovered AWS tail is largely sub-APIs of services
already covered. Percentages are against the whole catalogue, not the
first-party subset.

| Provider | Count | Source of the service list |
|---|---|---|
| **AWS** | 455 | AWS SDK for Go v2 `service/` tree (one API package per service; the shared non-service `internal` package is excluded). |
| **Azure** | 300 | Azure SDK for Go `sdk/resourcemanager/` tree (one arm package per Azure service); display names from each arm package README. |
| **GCP** | 186 | Google API discovery service (`www.googleapis.com/discovery/v1/apis`), filtered to Google Cloud products. |
|| **Kubernetes** | 11 domains / 138 controls | See ["The Kubernetes content (read this)"](#the-kubernetes-content-read-this). |

## LLM-driven security assessment (against the ACSC ISM)

The third source of controls is an LLM assessment of each cloud service — AWS,
Azure and GCP — against the **ACSC Information security manual**, vendored in
`data/ism/` from `https://www.cyber.gov.au/ism/oscal` (CC BY 4.0, attributed). The ISM is the only
reference set this repository treats as an external control catalogue authored
neither by a cloud vendor nor by us — which is what makes an LLM statement
against it a citable claim rather than an invention (D4).

`scripts/assess-with-llm.py`:

- **Maps 16 of its 21 prompts to 49 distinct ISM controls** in an authored
  `data/<provider>/assessment-prompts.json`; the other 5 (overview, SLA, cost,
  performance, regulatory context) are not controls and produce remarks.
  All three providers share the 21 prompt identities and the mapping, so results
  are comparable control for control; only the mechanism text differs
- **Selects with `--require-vendor-controls`** to work on services that already
  carry vendor evidence — 102 of 455 on AWS, 87 of 300 on Azure, 19 of 186 on GCP
- **May only cite ids it was given** — the candidate set is the prompt's mapped
  controls, an invented id is discarded, and `check_gate.py` re-verifies every
  cited id against the vendored catalogue
- **Records an OSCAL `implementation-status` per control** (`implemented` /
  `partial` / `planned` / `alternative` / `not-applicable`, plus a documented
  `not-supported` extension): most ISM controls are obligations on the
  organisation, so `partial` is the normal, honest answer for a managed service
- **Writes a source file, not an edit** — results land in
  `data/<provider>/assessment-results/<slug>.json` and that provider's
  regenerator composes them,
  so the freshness invariant survives and an interrupted run cannot corrupt the
  catalogue
- **Is resumable and budgeted**, one call per prompt per service (~21 per service)

Every requirement it produces carries `assessed-by: llm`, `model`, `assessed` and
`prompt` props: machine opinion, never attributed to the vendor. No ISM prose is
copied — ids are cited as identifiers, and `ism-prose-free` fails the gate if a
control statement ever appears in a catalogue.

See [`ASSESSMENT.md`](ASSESSMENT.md) for usage and limitations, and
[`docs/licensing.md`](docs/licensing.md) for the CC BY 4.0 basis.

## The Kubernetes content (read this)

Kubernetes is a different kind of catalogue: instead of an inventory of cloud
services, it is a **hardening component-definition** that carries the controls
each security domain supports, sourced from respected hardening
references selected by a six-hats evaluation (White facts → Yellow benefits →
Black risks → Green options → Red gut → Blue synthesis):

- **CIS Kubernetes Benchmark v2.0** is the control spine. Its 126 controls have
  stable, unique ids (`1.1.1`, `2.1`, `5.1.2`, …) and are machine-readable via
  the `aquasecurity/kube-bench` `cis-2.0` config — the authoritative, auditable
  form. It is the only source in the set whose ids satisfy the OSCAL
  `TokenDatatype` constraint and our uniqueness gate.
- **NSA/CISA Kubernetes Hardening Guidance v1.2** (CTR, Aug 2022) and the
  **OWASP Kubernetes Security Cheat Sheet + Top Ten (2025)** supply the items
  the CIS benchmark does not directly enumerate (notably AppArmor/SELinux) and
  ride as `links`/props on every component.
- **kubernetes.io `/docs/concepts/security/security-checklist`** defines the
  component framing: one OSCAL component per checklist domain (Authentication &
  Authorization, Network Security, Pod Security, Seccomp, AppArmor/SELinux,
  Logs & Auditing, Pod Placement, Secrets, Images & Supply Chain, Admission
  Controller), plus **Control Plane** for the CIS infrastructure controls
  (file/ownership permissions, etcd, kubelet) that the checklist does not itself
  section.

Each component is `type: "policy"` and carries one `control-implementation`
whose `implemented-requirements` list the hardening controls it supports. Every
requirement records a valid OSCAL `control-id` (`cis-1.1.1`, `sh-apparmor-001`)
plus `props` carrying the authoritative `source` and the original `source-id`
(the CIS benchmark's own `1.1.1`), so the source is never lost behind a
TokenDatatype-valid alias. The boundary holds: an implemented-requirement
*describes what the domain can help satisfy*; nothing asserts a live cluster is
hardened or certified.

**Schema validity note:** the NIST OSCAL schema uses Java/XSD-style `\p{L}`
unicode-class patterns (TokenDatatype) which the Python stdlib `re` engine
cannot compile. The gate's validator therefore runs `jsonschema` with the
`regex` module swapped in for `re` (a drop-in supporting `\p`), so
`schema-valid` genuinely exercises the TokenDatatype check rather than skipping
it. `regex` is a `.venv` dependency alongside `jsonschema`.

## The GCP boundary (read this)

The Google API discovery list contains every Google API, including non-cloud
services (YouTube, Gmail, Maps, Ads, Play, Chrome, Workspace, Search). The GCP
scaffold is scoped to Google Cloud products using a documented, auditable rule —
see the boundary section of `scripts/regenerate_gcp.py`:

- **Baseline:** an API is a Google Cloud service iff its `documentationLink` is
  under `cloud.google.com`.
- **Explicit removals:** entries that link to that domain but are not cloud
  platform services (Google Play Grouping, Gemini Enterprise CX, and a few
  others).
- **Explicit additions:** genuine cloud services whose docs live on a sibling
  domain (the Firebase family, Web Security Scanner).
- Multiple discovery versions (`v1`/`v1beta`/...) collapse to one component per
  service name. A name is kept as cloud if *any* of its versions links to
  cloud.google.com (some services mark `preferred` at an old
  `developers.google.com` entry — e.g. compute — which would otherwise drop the
  service; the fix keeps those).

The GCP generator reads the committed title map deterministically day to day;
pass `--refresh` to re-fetch the live discovery set and see new/retired services
show up in `data/gcp/service-titles.json` as the diffable review artefact.

## Service descriptions (read this)

Each component in the AWS, Azure, and GCP catalogues carries a one- or two-sentence
functional `description` committed in `data/<provider>/service-descriptions.json`,
keyed by the same slug as that provider's title map. That map is the review
artefact: prose changes arrive as a diff a compliance reviewer can approve, and
neither the scaffold nor the generator holds text a human has not signed off.

- **What a description says.** What the service is and what it does, in its own
  domain's vocabulary, in the present tense. That is the OSCAL intent of the
  field: "a description of the component, including information about its
  function".
- **What it never says.** No certification or compliance status, no control
  support, no live-system state, no marketing adjectives or benchmark numbers,
  and no URLs (those belong in `links` with `rel: "reference"`). Those claims are
  either unverifiable at build time or belong to a different OSCAL surface —
  control support is `control-implementations`, not prose.
- **Where the text comes from.** For GCP, Google's own discovery `description`
  where one exists, rewritten to strip promotion and caller guidance, and
  otherwise the API's discovery REST surface (resources, methods, schema fields)
  so the statement is grounded rather than guessed. For AWS and Azure the source
  trees carry names only, so each sentence describes what the named service or
  resource provider does, at the granularity the package itself defines. The text
  records what was true when it was written and is not re-verified on every
  build — `fresh` proves reproducibility, not currency.
- **Changing text.** Edit the map, then `python3 scripts/regenerate_<provider>.py`
  and `.venv/bin/python scripts/check_gate.py`. Editing the scaffold by hand
  fails `fresh`; that is deliberate.
- **A new service.** A refreshed source list can surface a slug with no key in
  the description map. Regeneration still runs (the component gets `""`), prints
  a WARNING naming the slug, and the gate's `descriptions` check then fails — so
  a new service cannot be committed with unowned prose. Add a key, or an explicit
  `""` if nothing is known yet.
- **Gate.** `descriptions` runs for any provider that commits such a map (today:
  AWS, Azure, and GCP) and requires a non-empty, single-line, URL-free
  description on every component.

## AWS control content (read this)

The AWS catalogue draws on two licensed sources, each kept as its **own
control-implementation** so a reader can always tell an AWS-published control from
a third-party check.

**AWS Security Hub** — `awslabs/oscal-content-for-aws-services` (Apache-2.0)
publishes one component definition per AWS service, and its catalogue of Security
Hub controls carries real prose, severity and trigger metadata plus a remediation
link.

- **Vendored** at `data/aws/aws_security-hub.oscal.json` (452 controls) with the
  upstream `NOTICE` and `LICENSE-Apache-2.0` beside it. Nothing is fetched at
  build time.
- **Reach:** 57 services, 395 implemented-requirements — what upstream actually
  claims. Its files for the other services are empty shells, and inventing the
  missing claims is exactly what this repository refuses to do.

**Prowler** — `prowler-cloud/prowler` (Apache-2.0) publishes one metadata sidecar
per check: check id, title, severity, resource type and a documentation URL.

- **Vendored** at `data/aws/prowler-checks.json` — 676 checks across 90 services,
  extracted and keyed by check id with the owning service resolved to a slug. The
  upstream `LICENSE-Apache-2.0-prowler` is kept beside it; Prowler ships no NOTICE
  file, so the licence text is the attribution.
- **Reach:** 90 services, 676 checks, of which **41 services are covered by
  Prowler alone** — no Security Hub control exists for them.

**Together:** **102 of 455 services**, 1,162 implemented-requirements.
`data/aws/prowler-rollups.json` records four service families where one check
covers several packages we catalogue (IoT Core with its data and jobs planes,
SageMaker with its runtimes, Connect with participant and cases, Bedrock with
runtime); a rolled-up requirement carries `rolled-up-from` so the inference is
visible. Prowler's 11 `vpc` checks are attributed to `ec2`, which owns the VPC API.

- **Azure and Google publish no OSCAL component definitions** in their GitHub
  organisations, so their control content comes from third-party rule libraries
  rather than a vendor package. FedRAMP requires machine-readable packages from
  providers under RFC-0024, but submissions are delivered to FedRAMP and agencies
  rather than published; there is no public per-service library to reuse.
- **Gate consequence:** control-id uniqueness is now per *component*, not per
  provider. Five Security Hub controls (for example `KMS.1`) legitimately apply
  to more than one service, and the earlier provider-wide rule made that
  unrepresentable.
- **Licensing:** the source terms are checked and recorded in
  [`docs/licensing.md`](docs/licensing.md) — the Apache-2.0 basis for the vendored
  catalogue, and why AWS documentation prose is not copied even though the page
  carries a CC BY-SA 4.0 grant.

## Azure control content (read this)

Azure draws on three sources, each a separate control-implementation (and a
fourth, the ACSC ISM assessment, wherever one has been run — see
[`docs/control-implementations.md`](docs/control-implementations.md)):

**Microsoft PSRule for Azure** — `Azure/PSRule.Rules.Azure` (**MIT**) carries a
stable `ref` per rule (`AZR-000005`), a one-line synopsis and the ARM resource
types it targets.

- **Vendored** at `data/azure/psrule-rules.json` — 190 rules keyed by AZR ref,
  with `LICENSE-MIT-PSRule.Rules.Azure` beside them.
- **Attribution is by resource type.** Each rule names its `Microsoft.*` provider
  namespace, mapped to our SDK package slug with 12 explicit aliases
  (`Microsoft.Web` → `appservice`, `Microsoft.Cache` → `redis`,
  `Microsoft.DocumentDB` → `cosmos`, `Microsoft.Insights` → `monitor`, …).
  45 rules with no AZR ref and 16 targeting uncatalogued types are dropped rather
  than given invented identifiers.

**Prowler** — `prowler-cloud/prowler` (Apache-2.0), Azure provider.

- **Vendored** at `data/azure/prowler-checks.json` — 210 checks across 22 services,
  keyed by check id with the service resolved through an explicit alias map
  (`aks` → `containerservice`, `sqlserver` → `sql`, `vm` → `compute`,
  `entra` → `aad`, `defender` → `security`, `iam` → `authorization`,
  `policy` → `policyinsights`, and so on).
- Aliases were chosen after reading each service's check ids, not guessed from the
  directory name: Prowler's `app` is App Service (`app_ensure_http_is_redirected_to_https`),
  not Container Apps.

**Azure Policy** — `Azure/azure-policy` (**MIT**), Microsoft's built-in policy and
initiative library.

- **Vendored** at `data/azure/azure-policy.json` — the definitions whose rules name
  a catalogued resource type, 720 policies across 80 services, with
  `LICENSE-MIT-Azure-policy` beside them.
- **Guardrails.** Preview definitions are dropped; cross-cutting namespaces
  (`Microsoft.Authorization`, `Microsoft.Insights`, `Microsoft.Resources`,
  `GuestConfiguration`, `HybridCompute`) are excluded because they attribute
  tenant-wide policy to a "service" and swamped the distribution — authorization
  alone claimed 666 policies. Each service is capped at 25, chosen by category and
  title, so the scaffold stays reviewable.
- **Not done:** the join from policy **initiatives** (MCSB, ISO) to their member
  definitions. The repository publishes 311 initiative files that reference
  definitions by GUID, with no GUID-to-file index, so the join would mean fetching
  all 5,228 definitions to build one. That is a follow-up, not a blocker.

**Together:** **87 of 300 services**, 1,127 implemented-requirements. D2 records
that the ~38 partner services in this catalogue are out of scope, so the realistic
ceiling is about 262 first-party services.

## GCP control content (read this)

GCP has no vendor-published component definitions and no Microsoft-style rule
library, so its content comes from Prowler alone.

- **Vendored** at `data/gcp/prowler-checks.json` — 116 checks across 16 services,
  Apache-2.0, with `LICENSE-Apache-2.0-prowler` beside them.
- **Aliases matter here.** Prowler names GCP services by product, not by discovery
  API: `cloudsql` → `sqladmin`, `cloudstorage` → `storage`, `gke` → `container`,
  `kms` → `cloudkms`, `vertexai` → `aiplatform`, `cloudfunction` → `cloudfunctions`,
  `artifacts` → `artifactregistry`.
- **Two dropped:** `gcr` and `gemini` have no unambiguous slug in a
  discovery-derived catalogue, so their checks are excluded rather than guessed.
**Steampipe** — `turbot/steampipe-mod-gcp-compliance` (Apache-2.0).

- **Vendored** at `data/gcp/steampipe-controls.json` — 203 controls across 15
  services, taken from the mod's `policy_bundle/` where each control carries a
  title and framework tags (CIS, NIST 800-53, SOC 2, PCI). The framework tags ride
  along as a `frameworks` prop; they map the control, they do not claim we are
  compliant with the framework.
- **Deduplicated against Prowler**: four controls share an identifier with a
  Prowler check, so the Prowler entry wins and the Steampipe duplicate is dropped.

**Together:** **19 of 186 services**, 315 implemented-requirements. Thin, and
honestly so — 186 discovery APIs include a long tail no checker covers.

## Decisions

Model decisions — how security and operational information may be added — are
recorded in [`docs/decisions.md`](docs/decisions.md): D1 puts security controls in
`control-implementations` and operational metadata in namespaced props rather than
`capability` objects; D4 governs how the LLM assessment cites the ACSC ISM, and
why its descriptive prompts become remarks rather than requirements.

## The honest-scaffold note (read this)

"All OSCAL fields present but empty" is impossible in a *valid* OSCAL document,
and the two are reconciled as follows (against OSCAL **v1.2.3**, the current
release):

- **Fields that accept an empty value** are present as empty strings:
  `description` (required for a component, empty OK) and `remarks`.
- **Fields that must be non-empty when present are omitted.** In v1.2.3 this
  covers `purpose` (a MarkupLine field, pattern `^[^\n]+$`, rejects `""`) and
  every array-valued field (`props`, `links`, `responsible-roles`, `protocols`,
  `control-implementations`, and the top-level `import-component-definitions`,
  `capabilities`, `back-matter`), because OSCAL requires at least one item when
  an array field is present — `"props": []` is schema-invalid. Omitting an empty
  field is the correct OSCAL idiom; adding it back as an empty value breaks
  schema validation (the gate fails).

The scaffolder therefore emits every field you are allowed to leave empty as an
empty value, and documents the non-empty-when-present fields as
applicable-but-empty rather than emitting invalid JSON. When a service later
carries real controls, `control-implementations` appears populated.

Every cloud catalogue has moved past the empty value: `description` is populated
in AWS, Azure, and GCP from the curated maps described above. `purpose` and
`remarks` remain absent or empty everywhere — `purpose` is a `MarkupLine`
(`^[^\n]+$`), so it is the field most likely to be broken by an empty-string
edit.

**Version pinning:** the gate validates against and every scaffold declares
OSCAL v1.2.3 (the latest release as of 3 December 2026). NIST's schema evolves —
v1.2.x tightened `purpose` from accepting `""` (v1.1.2) to rejecting it. When a
new OSCAL release ships, bump `oscal-version` in each scaffold's metadata, the
`oscal_component_schema.json` cache, and the gate's schema URL, then re-run
`check_gate.py`.

**Boundary:** these catalogues record the service inventory. No component
asserts that any service supports or satisfies any control, and each scaffold
carries that statement in `metadata.remarks`. They are a starting point for
assessment, never a certification.

## Reproduce and verify

**One-time setup first** — every command below runs from this virtualenv, so
creating it afterwards is the first thing a reader would trip over. Use a
**Python 3.10 or newer** interpreter: the regenerators use `X | None`
annotations, and the macOS system `python3` is 3.9, which rejects them (it fails
on `regenerate_kubernetes.py` and on `guard_uuid_stability.py`).

```bash
python3 -V                          # must print 3.10 or newer — check before going on
python3 -m venv .venv
.venv/bin/pip install jsonschema regex
```

Then, from the repository root:

```bash
# Regenerate each provider's scaffold from its committed title map (deterministic;
# GCP: --refresh refetches the live discovery set to resync the title map):
.venv/bin/python scripts/regenerate_aws.py
.venv/bin/python scripts/regenerate_azure.py
.venv/bin/python scripts/regenerate_gcp.py        # or: ... --refresh
.venv/bin/python scripts/regenerate_kubernetes.py

# Gate the vendored ISM extraction, then all four providers: freshness +
# official-schema validity + unique titles + title sanity + description coverage
# (where a description map exists) + pinned OSCAL version, plus the ISM
# id-resolution and ISM-prose-leak checks that bound assessment content.
# Every line must be PASS; docs/control-implementations.md says what each
# failure means and how to fix it.
.venv/bin/python scripts/check_gate.py

# Guard: prove wording-only edits NEVER move control UUIDs (runs in CI too):
.venv/bin/python scripts/guard_uuid_stability.py

# Guard: prove the documentation still names real scripts, flags and paths:
.venv/bin/python scripts/check_docs.py
```

Regenerating also maintains `published`, `last-modified` and `version`: they come
from `data/<provider>/document-metadata.json`, and the script bumps the version and
moves both dates only when the content actually changed — a no-op run stays
byte-identical. See `docs/control-implementations.md`.

For the assessment tool rather than the gate, install the full pinned set from
`scripts/requirements.txt` instead (its header names the direct dependencies).

The gate fetches the official NIST OSCAL 1.2.3 `oscal_component_schema.json` on
first run and caches it under `data/`. `fresh` verifies each committed scaffold
regenerates byte-identically from its title map, so any title edit that forgets
to re-run the regenerator fails CI, not later. `extract-fresh` applies the same
discipline to `data/ism/controls.json`: it must still match a fresh extraction
from the vendored ISM catalogue, so a hand-edited id index cannot widen what
counts as a valid control id.

After refreshing the vendored ISM (`data/ism/ISM_catalog.json`), re-run
`python3 scripts/extract_ism.py`, then check whether any assessment result cites
an id the new release dropped — the gate names it as `ism-control-ids FAIL`.

## Adding a provider

Provider-independent layout keeps the repository growing cleanly: add a
directory, a `regenerate_<provider>.py` (same deterministic pattern, committing
a `data/<provider>/service-titles.json` and, once written,
`data/<provider>/service-descriptions.json`), an entry in `check_gate.py`'s
`PROVIDERS` list, a row in the table above, and — if the provider's service list
can be re-fetched — an extractor branch in `refresh_services.py` so the scheduled
refresh covers it.

## Refreshing the service catalogues

The upstream SDK and discovery trees move — services are added, retired, and
renamed — so the three catalogues have an explicit refresh path, on demand and on
a schedule. Neither step ever rewrites the committed baseline in place.

```bash
# 1. fetch the live lists and write a per-provider change report
python3 scripts/refresh_services.py --provider all     # or: --provider gcp
# 2. stage only what actually changed (seeds "" descriptions for new services)
python3 scripts/stage_services_if_changed.py --provider all
# 3. write prose for anything the report marks ADDED, then regenerate + gate
python3 scripts/regenerate_aws.py && python3 scripts/regenerate_azure.py \
  && python3 scripts/regenerate_gcp.py
.venv/bin/python scripts/check_gate.py
```

`refresh_services.py` writes `data/<provider>/refresh-report.txt` (added /
retitled / removed / unchanged) and a `service-titles.candidate.json`. It reuses
each regenerator's own extractor, and applies that regenerator's correction maps
to **both** sides of the comparison, so what the report calls a retitle is
upstream drift rather than the corrections themselves.

**A refresh fails rather than renames when its extractor breaks.** Each
`fetch_title` falls back to the slug when a doc comment cannot be fetched or
parsed, and that fallback is indistinguishable from a real title once it is in
the map. So a refresh finding more than a handful of slug-titled services writes
a `TITLE FETCH FAILED` report and stages nothing (`MAX_SLUG_TITLES`). Up to that
many is upstream naming a package after itself — `odb` in the AWS SDK does
exactly that — and those keep their committed display name rather than proposing
a rename to a package name. A *new* service in that state keeps the slug and
fails the gate's `titles-are-names` check, which is where a human sees it.

- **Additions** mint a new component uuid (the seed is the slug), get an empty
  description, and make the gate fail naming them — the prose is written by a
  person, never invented by the job.
- **Retitles** are display-only; UUIDs do not move. The candidate applies them and
  the diff shows old → new.
- **Removals** are reported and **retained**. The candidate is always a superset of
  the committed map, so staging can never delete a catalogue row; dropping a
  service is a deliberate hand edit of the title map. A removal on its own stages
  nothing — it is not drift in the catalogue, only a fact about the upstream list.
- **No drift** stages nothing and clears any stale marker, so a quiet week opens
  no PR.

**Scheduled.** `.github/workflows/refresh-services.yml` runs Mondays 04:00 UTC and
on demand from the Actions tab (with a provider choice). It refreshes, stages,
regenerates and opens **one pull request** carrying the three reports; when a new
service still lacks a description the PR is opened as a **draft** with the gate
output in the body, and becomes mergeable once the prose lands. It never
auto-merges. If the workflow token is not allowed to open pull requests (this
repository has `can_approve_pull_request_reviews: false`), the branch is still
pushed and the run records the compare URL as a warning and in the job summary,
so the refresh is never lost — enabling *Settings → Actions → General → "Allow
GitHub Actions to create and approve pull requests"* restores automatic PRs.

## Refreshing the Kubernetes controls

The threat landscape and best-practice docs evolve, so the Kubernetes controls
have an explicit refresh path — on demand and on a schedule — that never
destabilises existing control UUIDs.

- **Why uuids are safe.** Every implemented-requirement uuid derives from
  `sha256("kubernetes:<domain>:req:<source-id>")` — the seed is the control's
  source-id and domain, never its title or remediation text. A wording-only
  edit therefore cannot move the uuid an assessor attached a finding to; only a
  genuinely new or departed control changes the uuid set. This is **verified,
  not assumed**: `scripts/guard_uuid_stability.py` regenerates the scaffold from
  a wording-only variant of the controls and asserts byte-identical uuids (and
  that adding/removing one control mints/drops exactly one uuid). It runs in CI.
- **On demand.** Run `scripts/refresh_kubernetes.py` to pull the live source and
  emit a change report; `scripts/stage_refresh_if_changed.py` copies the
  candidate over `controls.json` only when the source actually moved, then
  regenerate + gate:
  ```bash
  .venv/bin/python scripts/refresh_kubernetes.py      # re-fetch + report
  .venv/bin/python scripts/stage_refresh_if_changed.py # stage ONLY if changed
  python3 scripts/regenerate_kubernetes.py
  .venv/bin/python scripts/check_gate.py
  ```
  The report (`data/kubernetes/refresh-report.txt`) separates **added** (mints
  NEW uuids), **wording-only** (uuid UNCHANGED), and **removed/renumbered**.
  A control the source no longer lists is kept and flagged, never silently
  dropped. A new control arrives with an empty `domain` in `controls.json` —
  assign a domain before regenerating.
- **Periodic.** `.github/workflows/refresh.yml` runs weekly (and on demand from
  the Actions tab); it re-fetches, and if the source moved, opens a PR with the
  refreshed map + regenerated scaffold + change report for a human to review and
  merge. It never auto-merges and a no-change week produces no PR noise.
- **Why the refresh never writes in place.** The committed scaffold is the
  "validated against" baseline; a silent in-place rewrite would move that
  baseline under an auditor. The refresh always publishes a diff for review
  first.

## Licence

This repository is subject to the licence in `LICENSE`. The service catalogues
were derived from the publicly published AWS SDK for Go v2, the Azure SDK for Go,
and the Google API discovery service; their names and marks belong to their
respective owners and are used here only to identify the services being
catalogued.