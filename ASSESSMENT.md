# LLM-based security assessment against the ACSC ISM

`scripts/assess-with-llm.py` asks an LLM how each AWS service bears on a set of
**ACSC Information security manual (ISM)** controls, and writes the answer as
OSCAL-shaped requirements that `regenerate_aws.py` composes into the catalogue.

It does not invent controls. Every requirement cites a real ISM control id from
the vendored catalogue in `data/ism/`, which is the same rule every other source
in this repository follows (see `docs/decisions.md` D1 and D4).

## Setup

```bash
cd scripts
python3.13 -m venv .venv          # any Python 3.10+; the macOS system python3 is 3.9
.venv/bin/python -m pip install -r requirements.txt
export DEEPSEEK_API_KEY="..."
```

The gate needs `jsonschema` and `regex`; the assessment needs
`langchain-deepseek` and `pydantic`. `scripts/requirements.txt` pins versions.

## Usage

Assess one service first — that is the reviewable unit:

```bash
scripts/.venv/bin/python scripts/assess-with-llm.py --only-service "Amazon Simple Storage"
```

Then regenerate and gate:

```bash
scripts/.venv/bin/python scripts/regenerate_aws.py
scripts/.venv/bin/python scripts/check_gate.py
```

A batch of 50 — the ~102 services that already carry vendor controls are the ones
worth doing, because an ISM opinion sitting next to Security Hub or Prowler evidence
can be checked against it. 21 calls each, so roughly 3.5 minutes per service:

```bash
scripts/.venv/bin/python scripts/assess-with-llm.py --require-vendor-controls --limit 50 --max-calls 2000
```

Long runs are worth detaching: the calls are sequential, and the run is resumable
service by service, so a dropped terminal costs nothing but a restart.

```bash
nohup scripts/.venv/bin/python scripts/assess-with-llm.py --require-vendor-controls --limit 50 --max-calls 2000 > /tmp/assess.log 2>&1 &
```

Whole catalogue — 455 services, alphabetically, so the obscure tail comes first:

```bash
scripts/.venv/bin/python scripts/assess-with-llm.py --max-calls 10000
```

`--limit` counts services attempted in this run; `--max-calls` counts calls
cumulatively across runs, so a resumed run continues from the budget already spent.

Other flags:

| flag | effect |
|---|---|
| `--dry-run` | no model calls; writes placeholder output so the pipeline can be exercised offline |
| `--force` | re-assess services already marked complete |
| `--commit` | commit each service's result file as it completes |
| `--only-service TEXT` | substring match on the service title |
| `--limit N` | assess at most `N` services this run — a run cap, where `--max-calls` is a cumulative budget |
| `--require-vendor-controls` | only services that already carry a Security Hub or Prowler control-implementation |
| `--max-calls N` | stop before exceeding `N` cumulative calls |

Progress is tracked in `.assessment-progress.json` (gitignored, runtime state), so
an interrupted run resumes where it stopped. Result files are ordinary committed
JSON: review them, edit them, reject them.

## How it works

1. **The prompts and the mapping are one authored file**,
   `data/aws/assessment-prompts.json`. Each of the 21 prompts is either
   `kind: "control"` with a list of ISM control ids, or `kind: "descriptive"`
   with none.
2. **Control prompts** are sent with their mapped ISM control statements as
   context. The model returns, per control id, a `status`
   (`supported` / `partial` / `not-supported`), a statement of how the service's
   capabilities bear on the control, and vendor links. The id is copied from the
   supplied candidates; a finding citing any other id is discarded, as is a
   statement under 25 words.
3. **Descriptive prompts** (service overview, SLA, cost, performance, regulatory
   context) return a summary and links. They become component `remarks` and
   `links` — attributes of using the service, not control claims.
4. **Two prompts can map to one control.** Results are merged per control id: the
   longer statement wins, the more conservative status wins, and every prompt
   name is recorded in a `prompt` prop.
5. **Requirements get deterministic UUIDs**, `sha256("aws:<slug>:req:ism:<control-id>")`
   forced to v4. Re-assessing a service keeps its uuids while the prose may
   change, so the catalogue diffs cleanly and `guard_uuid_stability.py` stays
   meaningful.
6. **Nothing is committed unless you ask.** The script writes result files; it
   never touches `aws/aws-services.component-definition.oscal.json`.

## What the output looks like

`data/aws/assessment-results/<slug>.json`:

```json
{
  "service": { "slug": "s3", "title": "Amazon Simple Storage Service", "uuid": "…" },
  "assessment": {
    "source": "LLM-generated assessment against the ACSC ISM (Australian context)",
    "model": "deepseek-chat",
    "generated": "2026-12-08T05:41:20Z",
    "ism": { "catalogue": "../data/ism/ISM_catalog.json", "version": "2026.09.4",
             "url": "https://www.cyber.gov.au/ism/oscal", "licence": "CC BY 4.0" }
  },
  "requirements": [
    {
      "control-id": "ism-1139",
      "uuid": "…",
      "status": "supported",
      "statement": "…how the service's TLS configuration bears on the control…",
      "links": [{ "href": "https://docs.aws.amazon.com/…", "rel": "reference" }],
      "from": ["data_encryption"]
    }
  ],
  "notes": {
    "service_levels": { "summary": "…", "links": [] }
  }
}
```

Which becomes, in the catalogue, a third control-implementation alongside AWS
Security Hub and Prowler:

```json
{ "control-id": "ism-1139",
  "description": "…",
  "props": [ { "name": "source-id", "value": "ism-1139" },
             { "name": "status", "value": "supported" },
             { "name": "assessed-by", "value": "llm" },
             { "name": "model", "value": "deepseek-chat" },
             { "name": "assessed", "value": "2026-12-08" },
             { "name": "prompt", "value": "data_encryption" } ],
  "links": [ { "href": "…", "rel": "reference" } ] }
```

## What the gate enforces

| check | what it catches |
|---|---|
| `fresh` | the catalogue no longer regenerates byte-for-byte from committed sources |
| `ism-control-ids` | a cited id that is not in the vendored ISM catalogue — an invented control |
| `ism-prose-free` | an ISM control statement copied verbatim into a catalogue (the ISM is CC BY 4.0; only ids travel) |
| `extract-fresh` | `data/ism/controls.json` no longer matches a fresh extraction from the vendored catalogue |

## The 21 prompts

16 are control prompts, mapped to 49 distinct ISM controls; 5 are descriptive and
produce remarks:

| prompt | kind | ISM controls |
|---|---|---|
| regulatory_controls | descriptive | — |
| service_overview | descriptive | — |
| data_encryption | control | pro-08, 1139, 1369, 1781 |
| breach_detection | control | det-01, det-02, 1030 |
| service_levels | descriptive | — |
| data_disposal | control | 0348, 1735, 1574 |
| deny_internet_access | control | pro-18, 1385, 1416, 1175 |
| access_control | control | pro-12, 1508, 1852, 1649 |
| managed_roles | control | 0445, 1263, 1689 |
| service_linked_roles | control | 2138, 2146, 2124 |
| accidental_deletion | control | 2151, pro-10, 1707, 1511 |
| data_exfiltration | control | pro-09, 0263, 1586 |
| field_level_security | control | 1255, 1268 |
| cost_control | descriptive | — |
| performance | descriptive | — |
| emergency_access | control | 1610, 1509, 2125 |
| disable_service | control | 0430, 1591, 2148 |
| anomalous_behavior | control | det-02, det-04, det-05 |
| throttling | control | 1431, 1436 |
| high_availability | control | 1580, 1579, 1581 |
| data_isolation | control | 0400, 1273, 2143 |

Edit `data/aws/assessment-prompts.json` to change any of it; the mapping is
reviewed like code because it decides what the assessment asks.

## Limits worth stating plainly

- **This is opinion, not assessment.** The statements describe documented
  capabilities. Nothing here was tested against a deployment, and nothing should
  be read as evidence of compliance. Every requirement carries `assessed-by: llm`.
- **Most ISM controls are obligations on the organisation**, so a managed service
  will legitimately come out `partial` and sometimes `not-supported`. A page of
  `partial` results is a correct outcome, not a failure of the tool.
- **Semantic deduplication is gone, deliberately.** With a fixed control set in
  its own namespace, a requirement cannot restate a Security Hub control — it is
  a different control. That also removed one LLM call per requirement.
- **AWS only.** The prompts file is per-provider; Azure and GCP would need their
  own mapping to be meaningful, since their obligations and control surfaces
  differ.
- **Cost.** One call per prompt per service — roughly 21 calls per fully assessed
  service — and statement quality is a function of the model.
