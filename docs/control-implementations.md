# Creating and updating control-implementations

This is the procedure for adding, changing or removing the control content in
`aws/`, `azure/` and `gcp/`. Every claim in those files traces back to a named
source, and that is only true if the procedure is followed — the gate enforces the
parts a machine can see, and the rest is a review obligation stated here.

Read [`decisions.md`](decisions.md) D1 and D4 first if you want the reasoning. This
page is only the how.

## The model, in five rules

1. **A component is a service.** One `component` per cloud service, with a uuid
   derived from its slug (`sha256("<provider>:<slug>")`, forced to v4 bits), so
   identical input always yields identical bytes.
2. **One `control-implementation` per source, never merged.** AWS carries Security
   Hub, Prowler and (where assessed) the ACSC ISM as three separate
   control-implementations. A reader must always be able to tell which catalogue a
   claim came from, and
   [licensing rule 4](licensing.md) depends on it.
3. **A requirement cites a control that exists.** `control-id` is an identifier in
   the source catalogue — `Account.1` in Security Hub, `cis-1.2.10` in CIS,
   `appservice-http2` in PSRule, `ism-1182` in the ISM. It is never invented, and
   for ISM content the gate proves it resolves.
4. **Requirements describe capability, not compliance.** Every
   control-implementation registers what the service can support. None of them
   asserts that a deployment is compliant, and none is evidence for an audit on its
   own.
5. **Sources are committed, generated output is reproducible.** The catalogue is
   regenerated from `data/`. If you edit a catalogue by hand the `fresh` check
   fails, which is the point: the artefact must be a function of its inputs.

## The invariants the gate checks

Run `scripts/.venv/bin/python scripts/check_gate.py` after any change. Each failure
means one specific thing:

| Check | What it proves | What to do when it fails |
|---|---|---|
| `fresh` | the committed catalogue regenerates byte-for-byte from `data/` and `scripts/` | you edited the catalogue, or changed a source without regenerating. Re-run `regenerate_<provider>.py`; if the diff is not what you intended, revert the source change |
| `schema-valid` | valid against the NIST OSCAL 1.2.3 component-definition schema | usually a field the schema does not allow — `link.title` is the classic (OSCAL uses `text`), or an empty array where OSCAL wants the field omitted |
| `unique-titles` | no two components in a catalogue share a title, and no component claims one control-id twice | two sources produced the same display name, or one requirement list repeats a control |
| `titles-are-names` | no committed title equals its own slug | a title fetch failed and the fallback was committed. See `refresh_services.py`'s `TITLE FETCH FAILED` report |
| `descriptions` | every component has a non-empty, single-line, URL-free description | a new service was added without prose in `data/<provider>/service-descriptions.json` |
| `ism-control-ids` | every ISM id cited resolves in `data/ism/controls.json` | the assessment cited an id not in the vendored catalogue — either a stale assessment or an ISM release change |
| `ism-prose-free` | no ISM control statement appears verbatim in a catalogue | ISM prose was copied into a requirement. The ISM is CC BY 4.0; cite the id, describe the service in your own words |
| `status-vocab` | every `implementation-status` prop carries one of OSCAL's states (or the declared `not-supported` extension) | a hand-edited result file used a value the contract does not define. Fix the file; do not widen the vocabulary |
| `link-shape` | every link in the document is https, free of whitespace, with a `rel` from the declared vocabulary — and a link the model wrote (inside `implemented-requirements`) must also be on a declared documentation host | a model emitted a malformed or invented URL, or a new vendor source ships a host the gate does not know. Fix the citation; add the host deliberately if it is real |
| `back-matter` | every `#uuid` reference resolves to a resource, and every resource carries one `retrieval-status` and an rlink | a citation was added without its resource, or a resource lost its audit status. Regenerate; never hand-edit back-matter |
| `no-placeholders` | no published requirement carries a `[DRY-RUN]` placeholder statement | a priced run was allowed to write results (fixed: `--dry-run` now writes nothing and marks nothing). Delete `data/<provider>/assessment-results/<slug>.json` and the slug's progress entry, then re-assess it |
| `requirement-shape` | each assessed service carries exactly the requirements its prompt set yields — 46, or 49 for a slug in `database-services.json` | the service was assessed under an older prompt contract (49 where 46 is now expected), or a finding was dropped for being too short. Re-assess the service; do not edit the count by hand |
| `extract-fresh` | `data/ism/controls.json` matches a fresh extraction | re-run `scripts/extract_ism.py` |
| `oscal-version` | every catalogue declares the pinned OSCAL version | bump the metadata and the gate's `OSCAL_VERSION_PIN` together |

`scripts/guard_uuid_stability.py` then proves the consequence that matters to
readers: a wording-only edit moves no uuid. `scripts/check_docs.py` proves this
page and the READMEs still describe the tools.

## Updating a catalogue end to end

`scripts/update_catalogue.py` is the entry point; it exists because regenerating
alone stopped being enough when D9 moved citations into back-matter:

```bash
scripts/.venv/bin/python scripts/update_catalogue.py --all              # local check
scripts/.venv/bin/python scripts/update_catalogue.py --provider aws --audit
scripts/.venv/bin/python scripts/update_catalogue.py --all --refresh    # vendor drift
```

Order and why each step is there:

1. `--refresh` fetches the live service lists and stages drift. Off by default — it
   produces a draft pull request, which is a reviewed act, not a side effect.
2. `derive_docs_roots.py` — a service added by a refresh has no documentation root,
   so its assessment prompt falls back to guessing paths.
3. `check_links.py` re-reports from the committed measurements, so CI needs no
   network; `--audit` fetches what nothing has measured yet and turns `unknown`
   into a fact. An unaudited URL never publishes as `live`.
4. `regenerate_<provider>.py` writes the back-matter resources, the retrieval
   status on each citation, and the metadata stamp.
5. `check_gate.py` proves it. A new service with no description fails here by
   design — the sentence is written by a human, not the workflow.

## Document metadata: published, last-modified, version

OSCAL's `metadata.published` and `metadata.last-modified` say when the document was
produced, and `version` which revision it is. In these catalogues they are not read
from the clock — a clock-derived timestamp would change on every rebuild and the
`fresh` check could never pass. They live in a committed sidecar,
`data/aws/document-metadata.json` (and the same file per provider), because a
committed value is reproducible:

- `build()` reads the sidecar, so the same inputs reproduce the same bytes on any
  machine and any day.
- the regenerators' writer path (`scripts/document_metadata.py`, `stamp()`) is the
  only thing that moves them. If the freshly built document differs from the
  committed one in anything **other than these three fields**, it bumps the patch
  version, sets both dates to the run time, and rewrites. A run with no content
  change writes the same bytes and moves nothing.
- so adding a requirement, refreshing a vendor source, or re-assessing a service
  moves the version; re-running a script does not.

`--dry-run` prices a run without producing one: it prints the requirement and call
counts each service would yield and writes nothing — no result file, no progress
entry. That matters because a written placeholder would be published by the
regenerator, and a marked slug would be skipped by the next real run.

**Never hand-edit the dates in a catalogue.** If a value is wrong, fix the sidecar
and regenerate — the catalogue is a function of its inputs, and a hand-edited
timestamp is exactly the drift `fresh` exists to catch.


## Path A — add a new authoritative source

A vendor or standards body publishes controls in a machine-readable form, and you
want them in the catalogue.

1. **Check the licence before any content lands.** [licensing.md](licensing.md)
   records the licence and the clause relied on. A source with no licence record
   does not enter, and share-alike content never enters an OSCAL file.
2. **Vendor the source** under `data/<provider>/` beside a `LICENSE-*` and, where
   the upstream has one, its `NOTICE`. Never edit vendored content; extract from it.
3. **Write the extractor**, mirroring `scripts/extract_ism.py`: a pure `build()`
   returning the derived map, and a `main()` that writes it. Pure-and-separate is
   what lets the gate compare the committed map with a fresh extraction.
4. **Map the source to slugs.** Which service does each control belong to? This is
   a judgement, and it belongs in a committed file, not in code —
   `data/aws/service-controls.json` is the AWS example.
5. **Add a `build_<source>_ci()` to that provider's regenerator** and append it in
   `_components()`. It must:

   - set `source` to the vendored path as the catalogue sees it,
     e.g. `../data/aws/prowler-checks.json`;
   - mint one requirement per control with
     `uuid = v4("<provider>:<slug>:req:<source>:<control-id>")`;
   - carry a `source-id` prop, plus whatever the source publishes that a reader
     needs (severity, resource type, trigger);
   - put anything human-readable in `description`, and links in `links` with a
     `rel`.
6. **Regenerate and gate**: `scripts/.venv/bin/python scripts/regenerate_<provider>.py`
   then `scripts/check_gate.py`.
7. **Update the README** section for that provider and the coverage table, and the
   licensing record for anything new.

## Path B — add or update an LLM assessment

The assessment cites ACSC ISM ids, one requirement per control, with the model's
statement as the description. See [`ASSESSMENT.md`](../ASSESSMENT.md) for the
mechanics; this is where it fits.

1. **Author the prompts and the mapping** in `data/<provider>/assessment-prompts.json`.
   Each prompt is `kind: "control"` with a list of ISM ids, or `kind: "descriptive"`
   with none. The three providers share 21 prompt names and one mapping; only the
   text differs. A prompt with a control id that is not in `data/ism/controls.json`
   stops the run at startup.
   A control prompt that only applies to some services carries
   `applies-to: "<set>"`, and the runner reads the slugs from
   `data/<provider>/<set>.json` — `database_controls` is the one case today. Resist
   adding a control to a provider-wide prompt on the grounds that the model will
   say `not-applicable`: measured, it answers `partial` by analogy instead
   (`docs/decisions.md` D5).
2. **Dry-run one service** to check the plumbing without spending calls:
   `scripts/.venv/bin/python scripts/assess-with-llm.py --provider azure --dry-run --only-service "<a real title>"`.
   `--dry-run` writes placeholder statements; delete the result file afterwards so
   placeholders never reach a catalogue.
3. **Assess one service for real**, then stop and read it. The result file is
   `data/<provider>/assessment-results/<slug>.json`: a `status` per control, one
   of OSCAL's `implementation-status` states, a statement, and links.
4. **Review the result file as content.** That file is the artifact — edit it
   directly if a statement is wrong, vague or cites a link that does not support
   the claim. You are the author; the model is a drafter. Deleting a requirement is
   allowed and is usually right when the control does not apply.
5. **Scale it.** `--require-vendor-controls` restricts to services that already
   carry vendor evidence (102 AWS, 87 Azure, 19 GCP), which is where an ISM opinion
   can be checked against something. `--limit` caps services per run, `--max-calls`
   caps calls cumulatively, `--force` re-assesses a service already marked
   complete. Runs are resumable and can overlap across providers.
6. **Regenerate, gate, commit** the result files with the catalogue.
7. **Re-assessing is safe.** The uuid is seeded from the control id, not from the
   statement, so prose can change while the requirement keeps its identity and
   readers see a diff in the text rather than a replaced object.

## Path C — correct or extend an assessment by hand

`data/<provider>/assessment-results/<slug>.json` is ordinary committed JSON, and
hand editing it is a supported path — not a workaround.

- **Safe to edit:** `statement`, `status` (one of the four declared values),
   `links`, and the `from` list of prompt names. Remove a requirement and the
   catalogue loses that requirement.
- **Keep:** `control-id` (it must resolve), and `service.slug` (it selects the
  component).
- **Do not hand-edit** the `uuid` in the result file: the regenerator derives it
  from `<provider>:<slug>:req:ism:<control-id>` and ignores the file's value, so
  editing it changes nothing and hides that fact from the next reader.
- After editing: regenerate, gate, and commit both the result and the catalogue so
  the two cannot drift.

## Path D — retire a source

Removing a source means removing every trace of it, in this order: delete the
`build_<source>_ci()` call and function from the regenerator, delete the vendored
`data/` files (or leave them unread, and say why), delete the map, regenerate, and
update the README coverage table and licensing record. The gate's `fresh` check
proves the catalogue no longer contains it. Do not leave a dead source in the
catalogue "for history" — git holds the history.

## What the shapes look like

A requirement, as it appears in the catalogue:

```json
{ "uuid": "ccbada9b-29ab-44a1-9021-5fb95e26f0f6",
  "control-id": "Account.1",
  "description": "Security contact information should be provided for an AWS account.",
  "props": [ { "name": "source-id", "value": "Account.1" },
             { "name": "severity", "value": "MEDIUM" } ],
  "links": [ { "href": "https://docs.aws.amazon.com/console/securityhub/Account.1/remediation",
               "rel": "remediation" } ] }
```

and an LLM-generated one, which says so in its props:

```json
{ "control-id": "ism-1139",
  "description": "…in the model's own words…",
  "props": [ { "name": "source-id", "value": "ism-1139" },
             { "name": "implementation-status", "value": "partial" },
             { "name": "assessed-by", "value": "llm" },
             { "name": "model", "value": "deepseek-chat" },
             { "name": "assessed", "value": "2026-12-08" },
             { "name": "prompt", "value": "data_encryption" } ] }
```

## Checklist before you commit

- [ ] the source's licence is recorded, and no third-party prose was copied into a
      catalogue
- [ ] `regenerate_<provider>.py` was run, so `fresh` passes
- [ ] `check_gate.py` is green
- [ ] `guard_uuid_stability.py` is green
- [ ] `check_docs.py` is green, if you touched documentation
- [ ] assessment results were read by a person, at least for the first few services
      of any batch
- [ ] the README coverage table and licensing record reflect the change
