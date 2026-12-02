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
  aws/service-titles.json        slug -> display title (commit source per provider)
  azure/service-titles.json
  gcp/service-titles.json
  kubernetes/domains.json        security domains + source links (commit source)
  kubernetes/controls.json       CIS 2.0 control -> domain / title / remediation map
  kubernetes/supplements.json    NSA/OWASP items for domains CIS does not cover
  oscal_component_schema.json    cached NIST OSCAL 1.2.3 schema for the gate
scripts/
  regenerate_aws.py              deterministic regenerator (AWS)
  regenerate_azure.py            deterministic regenerator (Azure)
  regenerate_gcp.py              deterministic regenerator (GCP)
  regenerate_kubernetes.py       deterministic regenerator (Kubernetes)
  check_gate.py                  multi-provider freshness + validity + uniqueness gate
```

The scaffolds are generated, not hand-authored. Each
`*-services.component-definition.oscal.json` is the single committed artifact;
everything in `data/` and `scripts/` exists so it can be reproduced and verified.

## What each scaffold contains

Every provider follows the same rules: one OSCAL `service` component per cloud
service, with a deterministic `uuid` (sha256 of the service slug, forced to v4
bits — so identical input yields identical bytes and the catalogue diffs cleanly
across regenerations), the display name as `title`, and every other field
unpopulated. Service names are unique within each provider, enforced by the gate.

| Provider | Count | Source of the service list |
|---|---|---|
| **AWS** | 455 | AWS SDK for Go v2 `service/` tree (one API package per service; the shared non-service `internal` package is excluded). |
| **Azure** | 300 | Azure SDK for Go `sdk/resourcemanager/` tree (one arm package per Azure service); display names from each arm package README. |
| **GCP** | 186 | Google API discovery service (`www.googleapis.com/discovery/v1/apis`), filtered to Google Cloud products. |
| **Kubernetes** | 11 domains / 138 controls | See ["The Kubernetes content (read this)"](#the-kubernetes-content-read-this). |

## The Kubernetes content (read this)

Kubernetes is a different kind of catalogue: instead of a name-only inventory of
cloud services, it is a **hardening component-definition** that carries the
controls each security domain supports, sourced from respected hardening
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

```bash
# Regenerate each provider's scaffold from its committed title map (deterministic;
# GCP: --refresh refetches the live discovery set to resync the title map):
python3 scripts/regenerate_aws.py
python3 scripts/regenerate_azure.py
python3 scripts/regenerate_gcp.py            # or: ... regenerate_gcp.py --refresh
python3 scripts/regenerate_kubernetes.py

# Gate all four providers: freshness + official-schema validity + unique
# titles/uids + pinned OSCAL version:
.venv/bin/python scripts/check_gate.py       # all four checks per provider must be PASS
```

First run needs a virtualenv for `jsonschema` and `regex` (the OSCAL schema's
`\p{L}` patterns require the `regex` engine; see the Kubernetes note above):

```bash
python3 -m venv .venv
.venv/bin/pip install jsonschema regex
```

The gate fetches the official NIST OSCAL 1.2.3 `oscal_component_schema.json` on
first run and caches it under `data/`. `fresh` verifies each committed scaffold
regenerates byte-identically from its title map, so any title edit that forgets
to re-run the regenerator fails CI, not later.

## Adding a provider

Provider-independent layout keeps the repository growing cleanly: add a
directory, a `regenerate_<provider>.py` (same deterministic pattern, committing
a `data/<provider>/service-titles.json`), an entry in `check_gate.py`'s
`PROVIDERS` list, and a row in the table above.

## Licence

This repository is subject to the licence in `LICENSE`. The service catalogues
were derived from the publicly published AWS SDK for Go v2, the Azure SDK for Go,
and the Google API discovery service; their names and marks belong to their
respective owners and are used here only to identify the services being
catalogued.