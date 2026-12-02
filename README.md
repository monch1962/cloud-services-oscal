# cloud-services-oscal

OSCAL component-definition scaffolds of cloud service catalogues. Each cloud
provider gets a directory, each containing one valid OSCAL `component-definition`
with a single `service` component per cloud service.

This repository exists so a compliance team has a stable, machine-readable,
diffable inventory of cloud services to build security reviews on. AWS is the
first provider; Azure and GCP [are planned to follow](#adding-a-provider).

## What is in here

```
aws/
  aws-services.component-definition.oscal.json   the scaffold (455 components)
data/
  aws/service-titles.json                        slug -> display title (commit source)
  oscal_component_schema.json                    cached NIST schema for the gate
scripts/
  regenerate_aws.py                              deterministic regenerator
  check_gate.py                                  freshness + validity + uniqueness gate
```

The scaffold is generated, not hand-authored. `aws/aws-services.component-definition.oscal.json` is
the single committed artifact; everything in `data/` and `scripts/` exists so it
can be reproduced and verified.

## What the AWS scaffold contains

- **Source of the service list:** the AWS SDK for Go v2 `service/` tree — the most
  complete machine-readable enumeration of AWS cloud services (one API package per
  service). Same list as of the fetch date; the count is **455** cloud services
  (the non-service shared `internal` package is excluded).
- **One component per service**, each `type: "service"` with:
  - `uuid` — deterministic (sha256 of the service package slug, forced to v4 bits), so
    identical input produces identical bytes and the catalogue diffs cleanly across
    regenerations;
  - `title` — the service display name (e.g. `Amazon Simple Storage Service`); where AWS
    ships more than one SDK package for one marketing name, the non-primary package is
    disambiguated (e.g. `Amazon Simple Email Service (V2)`, `AWS Elemental MediaPackage (VOD)`);
  - every other field **unpopulated**.
- **Unique names:** each AWS service has a unique SDK package slug, and each component
  `title` is unique — enforced by the gate.

## The honest-scaffold note (read this)

"All OSCAL fields present but empty" is impossible in a *valid* OSCAL document,
and the two are reconciled as follows:

- **String fields** (`description`, `purpose`, `remarks`) are present as empty strings.
- **Array fields** (`props`, `links`, `responsible-roles`, `protocols`,
  `control-implementations`, and the top-level `import-component-definitions`,
  `capabilities`, `back-matter`) are **omitted when empty**, because OSCAL requires
  at least one item when a field is present — `"props": []` is schema-invalid, and a
  `prop` needs `name`/`value` we do not have. Omitting an empty array is the correct
  OSCAL idiom; adding it back as `[]` would break schema validation (the gate fails).

The scaffolder therefore emits every field you are allowed to leave empty as an empty
value, and documents the array fields as applicable-but-empty rather than emitting
invalid JSON. When a service later carries real controls, `control-implementations`
appears populated.

**Boundary:** this catalogue records the service inventory. No component asserts that
any service supports or satisfies any control, and the scaffold carries that statement
in `metadata.remarks`. It is a starting point for assessment, never a certification.

## Reproduce and verify

```bash
# Regenerate the AWS scaffold from the committed title map (deterministic):
python3 scripts/regenerate_aws.py

# Gate: freshness + official-schema validity + unique titles:
.venv/bin/python scripts/check_gate.py     # all three must be PASS
```

First run needs a virtualenv for `jsonschema`:

```bash
python3 -m venv .venv
.venv/bin/pip install jsonschema
```

The gate fetches the official NIST OSCAL 1.1.2 `oscal_component_schema.json`
on first run and caches it under `data/`. `fresh` verifies the committed scaffold
regenerates byte-identically from the title map, so any title edit that forgets to
re-run the regenerator fails CI, not later.

## Adding a provider

Provider-independent layout keeps the repository growing cleanly: add a directory
with the provider's own regenerator + gate, following the AWS pattern.

```
azure/   azure-services.component-definition.oscal.json
gcp/     gcp-services.component-definition.oscal.json
```

## Licence

This repository is subject to the licence in `LICENSE`. The AWS service catalogue was
derived from the publicly published AWS SDK for Go v2; their names and marks belong to
their respective owners and are used here only to identify the services being catalogued.