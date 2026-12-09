# Third-party content and licensing

Every control or description that enters these catalogues has to come from a
source whose licence permits it. This file records what was checked, what the
licence actually says, and the rule that follows. It exists so the question is
answered once instead of re-litigated per contribution.

Checked 2026-12-03 against the live terms pages.

## Determination

| Source | Licence (as published) | Cite identifiers | Copy prose | Automate | Verdict |
|---|---|---|---|---|---|
| `awslabs/oscal-content-for-aws-services` | Apache-2.0 + NOTICE | yes | yes, with NOTICE | yes | **in use** — vendored under `data/aws/` |
| aws-samples conformance packs | MIT-0 | yes | n/a (YAML) | yes | **usable** for rule names |
| `docs.aws.amazon.com` documentation | CC BY-SA 4.0 (code: MIT-0) | yes | only under share-alike | **no** — Site Terms forbid extraction | **identifiers only** |
| AWS Control Catalog API | API terms, per-account | — | — | needs credentials | **out of scope** |
| Prowler | Apache-2.0 (no NOTICE file; licence text is the attribution) | yes | yes, with LICENSE | yes | **in use** — vendored under `data/aws/` and `data/azure/` |
| `Azure/PSRule.Rules.Azure` | MIT | yes (`AZR-#####` refs; rule name where a ref is absent) | yes, with LICENSE | yes | **in use** — vendored under `data/azure/` |
| `turbot/steampipe-mod-gcp-compliance` | Apache-2.0 | yes (control names) | yes, with LICENSE | yes | **in use** — vendored under `data/gcp/` |
| CIS Benchmarks (PDF, non-member) | **CC BY-NC-SA 4.0** — verified 2026-12-09 | yes (control ids are facts) | no: non-commercial *and* share-alike | no | **excluded** — the CIS Terms of Use additionally forbid derivative works and any claim of compliance or consistency with a CIS Benchmark. Kubernetes content comes via `aquasecurity/kube-bench` (Apache-2.0), which is the only route in use |
| CIS Benchmarks via `aquasecurity/kube-bench` | Apache-2.0 | yes | yes, with LICENSE | yes | **in use** — Kubernetes catalogue only |
| OWASP (Top Ten, cheat sheets) | **not checked** | yes | ? | — | **excluded until recorded**; OWASP projects are commonly CC BY-SA 4.0, which is a share-alike like AWS docs |
| NIST SP 800-53 / 800-190 | **not checked** | yes | ? | — | **excluded until recorded**; US Government works are usually public domain, but "usually" is not a licence position |
| CSA Cloud Controls Matrix | **not checked** | yes | ? | — | **excluded until recorded** — the download page carries no licence statement |
| ACSC Information security manual, OSCAL release | CC BY 4.0 (attribution, **no share-alike**) | yes (`ism-1182`, `ism-principle-pro-08`) | yes, with attribution | yes | **in use** — vendored under `data/ism/` |

## The clauses that decided it

**AWS Site Terms** (aws.amazon.com/terms/), verbatim:

> "The materials hosted on docs.aws.amazon.com are licensed as follows:
> documentation (e.g., user guides, developer guides, other publications) is
> licensed under CC-BY-SA-4.0, while any code therein is licensed under MIT-0."

and, in the same section:

> "…any downloading or copying of any other users' account information; or any
> use of data mining, robots, or similar data gathering and extraction tools."

The two clauses pull in different directions, and both bind. The documentation is
CC BY-SA 4.0, so the **material** may be reused with attribution — but the site
terms forbid automated harvesting, so a crawler that builds our maps from
`docs.aws.amazon.com` is not permitted even though the text itself is licensed.

**CC BY-SA 4.0 is share-alike.** Copying AWS documentation prose into an OSCAL
file would make that file a derivative of CC BY-SA material, and the repository is
MIT. That makes prose copying structurally unattractive here, independent of the
extraction question.

**`awslabs/oscal-content-for-aws-services` is Apache-2.0** with a `NOTICE`, which
is why that content could be vendored wholesale — including its control
statements — with `data/aws/NOTICE-oscal-content-for-aws-services` preserved.

## Rules that follow

1. **Identifiers are facts, prose is expression.** A control or rule ID (`S3.1`,
   `amplify-app-tagged`) may be cited freely. The sentence describing it may not
   be copied from AWS docs into this MIT repository.
2. **No crawler for `docs.aws.amazon.com`.** Rule lists come from a licensed
   machine-readable source (a `NOTICE`-carrying repository) or from a person
   reading the page, never from an automated fetch in the refresh job.
3. **Share-alike never enters an OSCAL file.** If AWS prose is ever wanted, it
   lives in a separate file marked CC BY-SA 4.0 with attribution — never merged
   into `*.component-definition.oscal.json`.
4. **One `source` per provenance.** A control-implementation cites exactly one
   upstream catalogue, so a reader can tell Apache-2.0 content from MIT-0 content
   from anything else.
5. **Record the check.** A new source is added here with its licence and the
   clause relied on before its first control lands.

## The ISM basis (checked 2026-12-08)

The ACSC publishes the *Information security manual* as an OSCAL catalog at
`https://www.cyber.gov.au/ism/oscal`, mirrored at
`AustralianCyberSecurityCentre/ism-oscal`. The copyright statement in that
publication reads, verbatim:

> "© Commonwealth of Australia 2024. With the exception of the Coat of Arms, the
> Australian Signals Directorate logo and where otherwise stated, all material
> presented in this publication is provided under a Creative Commons Attribution
> 4.0 International licence."

Also from the same statement: "For the avoidance of doubt, this means this
licence only applies to material as set out in this document."

**Why CC BY 4.0 is admissible where AWS documentation is not.** Rule 3 excludes
share-alike material from an OSCAL file because CC BY-SA would make the whole
compilation a derivative. CC BY 4.0 carries attribution but no share-alike, so
vendoring is permitted and the obligation is attribution, recorded in
`data/ism/NOTICE-ism-oscal` and reproduced in `data/ism/LICENSE-CC-BY-4.0`.

**What is actually used.** Two different things, kept apart:

1. **The catalogue itself**, vendored unmodified as `data/ism/ISM_catalog.json`,
   with the derived `data/ism/controls.json` index. Statement prose lives here
   and only here.
2. **Control identifiers** — `ism-1182`, `ism-principle-pro-08` — cited in the
   AWS component-definition by LLM-generated requirements. Identifiers are facts
   under rule 1, so citing them needs no more than attribution, which the
   control-implementation's `source` and this file provide. That `source` is the
   ACSC's published catalogue URL, not the path to our copy: a path inside this
   clone resolves for us and for nobody else, which left the provenance claim
   unverifiable in the artefact that exists to carry it. Which local copy the
   requirements were derived from is recorded as a `vendored-copy` prop on the same
   control-implementation.

`check_gate.py` enforces the separation mechanically: `ism-prose-free` fails if
any ISM statement of 60 characters or more appears verbatim in a scaffold, and
`ism-control-ids` fails if a cited id does not resolve in the vendored index.

**The assessment statements themselves are ours.** The prose an LLM writes into a
requirement is model output about a vendor's documented capability. It is not
third-party licensed content, which is why it can live in an MIT repository — but
it carries `assessed-by: llm` precisely so no reader mistakes it for vendor
attestation, and the vendor documentation it rests on is cited as links rather
than copied.

**Not done, deliberately.** No ISM statement is paraphrased into a
component-definition, and no ISM profile (classification or Essential Eight
maturity) is claimed on behalf of a service. The catalogue is used as a set of
obligations to reason against, not as an attestation target.

## Open items

- **ISM freshness.** `data/ism/` holds ISM 2026.09.4. The ACSC publishes a new
  OSCAL release roughly quarterly, and control ids do change between releases.
  `check_gate.py` proves the extraction matches the vendored catalogue, but
  nothing yet detects a *new upstream release* — refreshing the vendor file is a
  manual step. When it is refreshed, re-run `scripts/extract_ism.py`, then review
  the assessment results for ids that no longer resolve.
- **CIS Benchmarks — resolved 2026-12-09, excluded.** The terms page now reads: the
  PDFs are **CC BY-NC-SA 4.0**, and the Terms of Use for Non-Member CIS Products add
  that you may not *"create any derivative work based directly on"* a benchmark, nor
  *"represent or claim a particular level of compliance or consistency with"* one.
  Non-commercial and share-alike together rule this catalogue out, and the derivative
  and compliance-claim clauses rule out the mapping route as well. The Kubernetes
  content therefore stays sourced via `aquasecurity/kube-bench` (Apache-2.0), which
  is a licence we can redistribute under; it does not extend to other services.
- **AWS Control Catalog.** The cleanest vendor-authored source for broad service
  coverage, but it is an authenticated API with no public export; it would need a
  redistribution grant before use.
- **Coverage ceiling.** Security Hub reaches 64 of 455 AWS services; Prowler adds
  the services it does not touch, and four recorded family rollups plus the `vpc`
  attribution take the total to **102 of 455**. The remaining services have no
  licence-clean, vendor- or community-authored control source identified. The
  MIT-0 conformance packs are curated samples, not a full rule list.
