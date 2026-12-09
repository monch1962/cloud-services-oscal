# LLM-based security assessment against the ACSC ISM

`scripts/assess-with-llm.py` asks an LLM how each cloud service bears on a set of
**ACSC Information security manual (ISM)** controls, and writes the answer as
OSCAL-shaped requirements that the provider's regenerator composes into its
catalogue. It covers **AWS, Azure and GCP**; each provider has its own prompts
file, results directory and progress file, so two can be assessed at once.

It does not invent controls. Every requirement cites a real ISM control id from
the vendored catalogue in `data/ism/`, which is the same rule every other source
in this repository follows (see `docs/decisions.md` D1 and D4).

Where this sits in the wider procedure — adding a vendor source, correcting a
result by hand, retiring a source, and what each gate failure means — is
[`docs/control-implementations.md`](docs/control-implementations.md). Read that
before the first change you commit.

## Setup

```bash
cd scripts
python3 -V                        # must print 3.10 or newer; macOS system python3 is 3.9
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
export DEEPSEEK_API_KEY="..."
```

The gate needs `jsonschema` and `regex`; the assessment needs
`langchain-deepseek` and `pydantic`. `scripts/requirements.txt` pins versions.

## Usage

Assess one service first — that is the reviewable unit:

```bash
scripts/.venv/bin/python scripts/assess-with-llm.py --provider aws --only-service "Amazon Simple Storage"
```

Then regenerate and gate:

```bash
scripts/.venv/bin/python scripts/regenerate_aws.py     # or regenerate_azure / _gcp
scripts/.venv/bin/python scripts/check_gate.py
```

A batch of 50 — the ~102 services that already carry vendor controls are the ones
worth doing, because an ISM opinion sitting next to Security Hub or Prowler evidence
can be checked against it. 20–21 calls each, so roughly 3.5 minutes per service:

```bash
scripts/.venv/bin/python scripts/assess-with-llm.py --provider aws --require-vendor-controls --limit 50 --max-calls 2000
```

Long runs are worth detaching: the calls are sequential, and the run is resumable
service by service, so a dropped terminal costs nothing but a restart.

```bash
nohup scripts/.venv/bin/python scripts/assess-with-llm.py --provider aws --require-vendor-controls --limit 50 --max-calls 2000 > /tmp/assess.log 2>&1 &
```

Whole catalogue — 455 services, alphabetically, so the obscure tail comes first:

```bash
scripts/.venv/bin/python scripts/assess-with-llm.py --provider aws --max-calls 10000
```

`--limit` counts services attempted in this run; `--max-calls` counts calls
cumulatively across runs, so a resumed run continues from the budget already spent.

### Azure and GCP

Add `--provider`. Everything else is unchanged, and each provider keeps its own
progress file, so these can run alongside an AWS run (or each other):

```bash
scripts/.venv/bin/python scripts/assess-with-llm.py --provider azure --require-vendor-controls --dry-run --limit 1
scripts/.venv/bin/python scripts/assess-with-llm.py --provider gcp   --require-vendor-controls --dry-run --limit 1
```

`--require-vendor-controls` also happens to enforce D2 on Azure: the ~38 partner
services carry no PSRule, Prowler or Azure Policy content, so they are never
selected and never attract an LLM opinion.

Other flags:

| flag | effect |
|---|---|
| `--provider {aws,azure,gcp}` | which catalogue to assess (default `aws`); selects that provider's prompts, results directory and progress file |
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
   context. The model returns, per control id, a status, a statement of how the
   service's capabilities bear on the control, and vendor links. The status uses
   NIST OSCAL's `implementation-status` vocabulary, defined in `contract.control`
   in the same file because leaving it undefined made `partial` a catch-all:
   `implemented`, `partial`, `planned`, `alternative`, `not-applicable`, and a
   documented `not-supported` extension for a settled absence. The distinction
   matters — see `docs/decisions.md` D5 and D6.
   A prompt may also carry `applies-to`, in which case it runs only for the slugs
   listed in `data/<provider>/database-services.json`; every other service records
   no requirement for those ids rather than claiming a gap. The id is copied from the
   supplied candidates; a finding citing any other id is discarded, as is a
   statement under 25 words.
3. **Descriptive prompts** (service overview, SLA, cost, performance, regulatory
   context) return a summary and links. They become component `remarks` and
   `links` — attributes of using the service, not control claims.
4. **Two prompts can map to one control.** Results are merged per control id: the
   longer statement wins, the more conservative status wins (`not-applicable`
   ranks lowest, so a prompt that found a control out of scope can never override
   one that judged it), and every prompt name is recorded in a `prompt` prop.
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
             { "name": "implementation-status", "value": "implemented" },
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
| `status-vocab` | an `implementation-status` value outside OSCAL's states — usually a hand-edited result file |
| `no-placeholders` | a published requirement whose statement is a `[DRY-RUN]` placeholder — a priced run wrote results instead of only counting them |
| `requirement-shape` | an assessed service whose requirement count does not match its prompt set (46, or 49 for a data store) — it was assessed before a contract change |
| `extract-fresh` | `data/ism/controls.json` no longer matches a fresh extraction from the vendored catalogue |

## The 21 prompts

16 are control prompts, mapped to 49 distinct ISM controls, and 5 are descriptive
and produce remarks. One control prompt is scoped: `database_controls` runs only
for the services listed in `data/<provider>/database-services.json`, so a service
carries 46 requirements (20 calls), or all 49 (21 calls) if it is a data store.
**Every provider uses the same 21 prompt names and the same control mapping** — only the prompt text differs, because the mechanisms do (VPC
and Private Link on AWS, Private Endpoints and PIM on Azure, VPC Service Controls
and org policy on GCP). Keeping the identities identical means the report, the
`prompt` props and the catalogue read the same way across providers, and a
provider can be compared against another control for control:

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
| database_controls | control (scoped) | 1255, 1268, 1273 |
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
  `partial` results is a correct outcome, not a failure of the tool — but a corpus
  that is *almost entirely* `partial` is a rubric problem, which is what D5 fixed:
  after defining the vocabulary, one key-management service moved from 2 supported
  / 40 partial / 7 not-supported to 4 / 35 / 3 plus 4 not-applicable.
- **Semantic deduplication is gone, deliberately.** With a fixed control set in
  its own namespace, a requirement cannot restate a Security Hub control — it is
  a different control. That also removed one LLM call per requirement.
- **One prompts file per provider.** They share 21 prompt names and one control
  mapping, but the mechanisms differ enough that the text is authored per
  provider rather than templated. Revising the mapping means editing three files.
- **Coverage per provider differs sharply.** `--require-vendor-controls` selects
  102 of 455 on AWS, 87 of 300 on Azure and only 19 of 186 on GCP — that last
  number is the catalogue's own control coverage, not a limit of the tool.
- **Cost.** One call per prompt per service — 20 calls, or 21 for a data store —
  and statement quality is a function of the model.
- **Do not compare implemented rates across providers.** The rate is
  `implemented` / requirements, and three things push it around: coverage
  composition (GCP's 19 services are broad platform services; AWS's 102 include
  many narrow ones), the boundary between `implemented` and `partial` (which the
  model sits on for most of these controls), and sampling. Measured: the same
  prompt, service and rubric returned `implemented` 6 times in 6 for AWS IAM's
  ism-1508 when asked directly, and `partial` in two full pipeline runs. At
  temperature 0.05 one sample decides a boundary judgement, and each requirement
  records one sample. The per-provider percentages are comparable within a
  provider over time — not between providers.

