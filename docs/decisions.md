# Decisions

Design decisions that constrain how these catalogues may be extended. Each entry
records what was decided, why, and what would reopen it. Decisions here are about
the *model*, not the inventory.

## D1 — Operational metadata lives in props, not in capability objects

**Status:** decided, not yet implemented. No component carries controls today.
**Date:** 2026-12-03.

**Decision.** When security and operational information is added to the AWS,
Azure, and GCP catalogues:

- **Security controls** are `control-implementations` on the component — one
  control-implementation per source catalogue, each with a real `source` URI.
  This is the same shape the Kubernetes component-definition already uses.
- **Operational information** (availability objective, RTO/RPO, owner, launch
  stage) is carried as **namespaced `props` on the component**, under a
  documented namespace. It is *not* modelled as controls, and *not* attached to
  `capability` objects.

This is option **G2** from the six-hats review of 2026-12-03.

**Why.** The two constructs make different claims:

- A `prop` is an attribute of a thing. It is OSCAL's sanctioned extension hatch,
  deliberately outside the control model, so no consumer can mistake it for a
  conformance claim — and none will find it unless told the namespace. For a fact
  that is true of exactly one service, that is the correct weight.
- A `capability` asserts that *a set of components together* satisfies controls.
  Applied per service it degenerates into a single-member wrapper: an extra uuid
  to keep stable, a required per-member description, and the same sentence that
  would have been a prop. That is a construct used because it exists rather than
  because the thing it models is real.
- A capability links one way (capability → component). Nothing on a component
  points back, so a reader holding a service — which is how this catalogue is
  always read — would have to scan every capability to find its operational
  claims.

**Consequences.** Operational facts are not resolvable against a catalogue and are
not visible to tools that walk control-implementations. That is accepted: the
alternative is claiming control satisfaction that no catalogue supports.

**What would reopen this.** All three would have to hold:

1. A genuinely plural capability exists — several components whose *joint*
   behaviour satisfies an operational control (for example a managed analytics
   platform composed of compute, catalog, and governance services).
2. An operational catalogue with stable, resolvable IDs exists to point `source`
   at. Without one, an operational "control" is the unverifiable claim this
   repository's boundary rejects.
3. `check_gate.py` walks `capabilities`. It currently iterates
   `component-definition.components` only, so control-ids inside a capability are
   invisible to the duplicate check.

**Rejected alternatives.** G1 (operational as a second control-implementation per
service) — no catalogue to source it from. G3 (capability objects) — see above.
G4 (a second component-definition for operations) — duplicates the component
identity and splits the artefact readers already hold. G5 (only externally-catalogued
controls) — retained as a rule inside D1, not as a separate option. G6 (defer
operational entirely) — superseded by D1's props approach.

**Known blocker for the security half — RESOLVED.** `check_gate.py`'s `unique()`
used to require control-ids to be unique across *every* component in a provider,
which made a shared control such as `KMS.1` unrepresentable. It is now keyed on
`(component-uuid, control-id)`: one component may not claim the same control
twice, but two components may share one. Duplicate control-ids across components
are schema-valid — verified against the cached 1.2.3 schema — so this was always a
gate change, not a model change.

**Implemented.** The security half exists for all three cloud catalogues, each
claim traceable to a licensed source:

- **AWS** — 102 of 455 services. AWS's own Security Hub catalogue (57 services,
  395 requirements) plus Prowler (94 services), with four recorded family
  rollups (D3) and `vpc` attributed to `ec2`.
- **Azure** — 87 of 300 services. PSRule for Azure (41), Prowler (22), and
  Microsoft's built-in policy definitions (80).
- **GCP** — 19 of 186 services. Prowler (16) and the Steampipe compliance mod (15,
  deduplicated against Prowler).

Azure and Google publish no OSCAL component definitions, so none of this came from
a vendor package; the FedRAMP route is access-controlled (RFC-0024) and AWS
documentation prose is excluded by licence. `docs/licensing.md` records the basis
for each source.

## D2 — Partner and ISV services are out of scope for control content

**Status:** decided. **Date:** 2026-12-03.

**Decision.** Services delivered *through* Azure but operated by a third party are
catalogued and described, but will not receive control content here.

The Azure catalogue is built from ARM resource-provider packages, so it contains
around 38 partner services — Datadog, Confluent, Pinecone Vector Database, Pure
Storage Block, MongoDB Atlas, Dynatrace, New Relic, NGINX, Dell, Commvault,
Qumulo, LambdaTest, Weights & Biases, Astro, Informatica and similar. They are
legitimately in the inventory: they have resource providers, ARM deployments and
a place in someone's estate.

**Why out of scope.** No Microsoft, AWS or Google control library governs them.
PSRule, Azure Policy, Security Hub and Prowler all describe first-party resource
types. The only authority for a partner service's security posture is the partner's
own documentation, which is neither licence-clean to copy nor consistent in shape.
Sourcing controls from a vendor's marketing pages would put unverifiable claims in
a compliance artifact — the failure this repository exists to avoid.

**Consequences.**

1. Coverage is reported against the whole catalogue, but the denominator includes
   a slice that will never be covered. Azure's ceiling is therefore about 262
   first-party services, not 300; AWS's is close to its full 455.
2. A partner service with no `control-implementations` is *correct*, not a gap to
   be closed later.
3. If a partner ever publishes a licensed OSCAL component definition, it enters
   through the same path as every other source: a `LICENSE` check recorded in
   `docs/licensing.md`, a vendored extraction, and one control-implementation per
   source.

## D3 — Family rollup is allowed only where it is recorded

**Status:** decided. **Date:** 2026-12-03.

**Decision.** A check may be attributed to more than one component only through an
entry in `data/aws/prowler-rollups.json` (and any future equivalent), and each such
requirement carries a `rolled-up-from` prop naming the service the check actually
belongs to.

**Why the constraint.** Rollup is the one mechanism that can raise coverage without
new evidence, which makes it the easiest way to make this catalogue flatter than
it deserves. Four families were admitted — IoT Core with its data and jobs planes,
SageMaker with its runtimes, Connect with participant and cases, Bedrock with
runtime — on the test that the members are sub-APIs of one product and the check's
own metadata names the parent.

**Rejected.** Name-prefix heuristics (any service whose slug starts with the
source's), and rolling a check across unrelated members of a *marketing* family
(`marketplace*`, `partnercentral*`) where the packages are separate products.

## D4 — LLM assessments cite the ACSC ISM; descriptive prompts are not controls

**Status:** decided, implemented for AWS, Azure and GCP. **Date:** 2026-12-08.

**Decision.** The LLM security assessment (`scripts/assess-with-llm.py`) produces
`implemented-requirement`s against **ACSC ISM control ids**, in the same shape as
every other source in these catalogues. It produces no bespoke control set of its
own.

- Each assessment prompt is either a **control prompt** — mapped in
  `data/aws/assessment-prompts.json` to one or more ISM control ids — or a
  **descriptive prompt**, which maps to nothing.
- Control prompts yield one requirement per ISM control id, carrying `status`
  (`supported` / `partial` / `not-supported`), the LLM's statement, vendor
  `links`, and `assessed-by` / `model` / `assessed` / `prompt` props.
- The LLM may only cite ids supplied in its candidate set. It cannot invent one,
  and `check_gate.py` verifies every cited id resolves in the vendored catalogue.
- Descriptive prompts (service overview, SLA, cost, performance, regulatory
  context) yield component `remarks` and `links`. They are **not** requirements.
- The same 21 prompt identities and the same control mapping are used for every
  provider; only the prompt text differs, since the mechanisms do (Private Link
  on AWS, Private Endpoints and PIM on Azure, VPC Service Controls and org policy
  on GCP). Cross-provider comparison therefore works control for control, and the
  `prompt` prop means the same thing everywhere.

**Why.** D1 established that a control must point `source` at a real catalogue,
and rejected operational material as controls because no catalogue exists to
source it. The first version of this tool violated that: it wrapped each
prompt's JSON payload in a requirement whose `control-id` was `llm-<prompt>`,
referencing nothing. That is the unverifiable claim the repository's boundary
rejects, and it also made the payload a JSON blob inside a prose field.

The ISM is the right reference set for this repository's audience: it is the
Australian baseline, it is published in OSCAL as a first-class source, its ids
are stable and citable, and it is CC BY 4.0 — attribution without share-alike, so
it can be vendored (`docs/licensing.md`, "The ISM basis").

The split between control and descriptive prompts is not a convenience. It is
the same test D1 applies: an obligation that a service can bear on becomes a
requirement; an attribute of using the service (its SLA, its price behaviour, its
throughput) becomes a remark. Five prompts failed the test — and the ISM has no
control for cost control, performance tuning or SLA terms, which is independent
confirmation.

**Consequences.**

1. Requirements are generated into `data/aws/assessment-results/<slug>.json`, a
   committed source, and `regenerate_aws.py` composes them like every other
   source. The script never edits the generated catalogue, so the freshness
   invariant holds and an interrupted assessment cannot corrupt the artefact.
2. Most ISM controls are obligations on the organisation, so a managed service
   often comes out `partial` or `not-supported`. That is the honest answer and
   the one an assessor will probe; the `status` prop makes it explicit instead of
   hiding it in optimistic prose.
3. The LLM's judgement is labelled as such on every requirement it produces.
   Nothing in the catalogue attributes an implementation statement to the vendor.
4. Assessment is a manual, committed step. It is not run in CI: it needs an API
   key and money, and its output is reviewed like any other content addition.

**Rejected.** (a) A bespoke water-utility control set — no catalogue to source
it from; it was the false start this decision replaces. (b) A published OSCAL
catalog of our own controls — same objection, and it would make this repository
the standards body. (c) Mapping onto AWS Security Hub ids, which are already a
source: an LLM statement about a vendor control would sit inside a vendor
reproduction and blur what the vendor actually published. (d) NIST SP 800-53
rev5 as the reference set — licensed cleanly and already OSCAL 1.2.3, but not the
baseline this repository's audience is assessed against.

## D5 — The status vocabulary is defined, and out-of-scope controls are not asked

**Status:** decided, implemented in the prompt contract, the runner and the gate.
Re-assessment of existing results is outstanding. The status vocabulary here is
superseded by D6; the scoping of out-of-scope controls stands. **Date:** 2026-12-08.

**Decision.** `status` carries one of four declared values — `supported`,
`partial`, `not-supported`, `not-applicable` — defined in `contract.control` in
each `data/<provider>/assessment-prompts.json`. A control whose subject matter
does not exist in a service is **not asked**: the three database controls
(`ism-1255`, `ism-1268`, `ism-1273`) run only for the slugs listed in
`data/<provider>/database-services.json`.

**Why.** The contract previously named three statuses and defined none of them.
The measured consequence, after 63 services and 3,087 requirements:

- 77% of all requirements came back `partial`. A field that says the same thing
  four times in five does not discriminate, and it was the only machine-readable
  signal in the assessment.
- Two equivalent key-management services scored identically on two different
  providers (AWS KMS and GCP Cloud KMS: 2 supported, 35/40 partial, 12/7
  not-supported). Provider-independence is the signature of a rubric problem, not
  a service fact.
- A controlled re-run of one prompt with only the definitions added moved 2 of 8
  statuses, both *downward* to `not-supported`. The model's implicit boundary was
  "does this service touch the control at all", which is the permissive end and
  makes `partial` a catch-all.
- Three database controls (`ism-1255`, `ism-1268`, `ism-1273`) were mapped inside
  the provider-wide `field_level_security` and `data_isolation` prompts, so
  **100% of services** carried requirements they could not possibly satisfy: a key
  store answered "database servers for development, testing, staging and
  production are segregated". That is where the visibly strange results came from.
- Nothing enforced the vocabulary at any later stage: the regenerators copy the
  value straight into a prop, so a hand-edited result file could publish
  "Partially supported" and no check would notice.

**`not-applicable` rather than omission.** Omitting the requirement loses the
audit trail that the control was considered. Filing it as `not-supported` claims
a gap the service does not have — a key store does not fail database segregation,
it has no database. `not-applicable` records the mapping decision, is filterable,
and reserves `not-supported` for the interesting case: in scope, mechanism absent.

**Consequences.** (a) A service carries 46 requirements, or 49 if it is in
`database-services.json`; the count varies by service and that is intended. (b)
Result files written before this decision carry three statuses and are still
valid for the gate — the enum is a superset — but they will under-report
`not-applicable` and are not comparable with later runs, so the corpus is to be
re-assessed in one pass rather than topped up. (c) `check_gate.py` now proves
`status-vocab` on every catalogue. (d) Adding a status later is a contract change
reviewed against this decision, not a widening of a validator.

**Rejected.** (a) Leaving the vocabulary undefined and treating the distribution
as a model quirk — it is stable across providers and re-runs, so it is a property
of the instructions. (b) Dropping out-of-scope controls silently — loses the
audit trail. (c) Recording them as `not-supported` — converts a mapping decision
into a false capability gap. (d) Keeping the database controls provider-wide and
hoping the model says `not-applicable` — it did not: it answered `partial` by
analogy with keys instead of rows.

## D6 — the status prop becomes OSCAL's `implementation-status`

**Status:** decided, implemented. Supersedes the vocabulary in D5; D5's scoping of
out-of-scope controls stands. **Date:** 2026-12-08.

**Decision.** The per-requirement judgement is carried in a prop named
`implementation-status`, using NIST OSCAL's own states — `implemented`, `partial`,
`planned`, `alternative`, `not-applicable` — plus one declared extension,
`not-supported`. The result-file keyword stays `status` (it is our source format,
not OSCAL); `supported` migrates to `implemented` and nothing else renames.

**Why.** Read from the official OSCAL 1.2.3 component schema
(`data/oscal_component_schema.json`):

- `implementation-status` is defined in the shared implementation-common
  vocabulary with `state` enum `implemented | partial | planned | alternative |
  not-applicable`.
- **The component-definition schema never references it.** `implemented-requirement`
  has no `implementation-status` member, and `by-components` does not occur in that
  schema at all. In this document type, `props` is the only place a state can ride.
- The schema's `state` is `anyOf [TokenDatatype, enum]`, so an out-of-enum token
  validates rather than failing — which is exactly why nothing caught us inventing
  `supported`, and why the gate had to enforce the values itself.

So the vocabulary was simulatable but non-interoperable: an OSCAL consumer saw
`status: supported` and had nothing to map it to. Two of the five OSCAL states were
unreachable (`planned`, `alternative`), and one of ours had no counterpart.

**`not-supported` is retained, deliberately.** OSCAL has no state for "in scope for
this kind of service, capability absent, no compensating measure". Filing it as
`alternative` would claim a compensating control that does not exist; filing it as
`not-applicable` would conflate absence with scope — the exact error D5 was written
to prevent. It stays as a documented extension until the judgement moves to
`finding.target.status` (`satisfied` / `not-satisfied`), which is the construct
that natively expresses it (G2 in the standards-fit review).

**Consequences.** (a) `planned` and `alternative` are now available to the model;
existing results contain neither, because they predate contract v3. (b) The gate
enforces the six values on the `implementation-status` prop name. (c) Result files
were migrated mechanically, `supported` -> `implemented`; no other value changed,
so no judgement was silently altered. (d) The prompts' contract is version 3. (e)
A consumer that reads props can now interpret the state without a bespoke mapping.

**Rejected.** (a) Leaving `status`/`supported` and documenting it — the
interoperability gap is the whole point of the document format. (b) `not-supported`
-> `alternative` — asserts a control that does not exist. (c) `not-supported` ->
`not-applicable` — conflates scope with absence. (d) Putting the vocabulary in a
namespaced prop instead — correct if the intent were to declare a local extension,
but it makes the value *explicitly* unshareable, which is worse for the same fact.

**Reopen if** OSCAL adds a not-implemented state, or a consumer needs the state to
live in the component-definition after the assessment moves to `assessment-results`.

## D7 — document metadata moves with the content, from a committed sidecar

**Status:** decided, implemented in all four regenerators. **Date:** 2026-12-08.

**Decision.** `metadata.published`, `metadata.last-modified` and `metadata.version`
are read from `data/<provider>/document-metadata.json`, a committed file, not from
the clock. The regenerators bump the patch version and stamp both dates only when
the built document differs from the committed one in something other than those
three fields.

**Why.** The three fields were pinned to the scaffold date (`2026-12-03`, version
`0.1.0`), so every catalogue regenerated since then asserted a production date it
had not had — a claim OSCAL expects to be true, and the one a consumer uses to
decide whether a document is current. Reading the clock at build time is not an
option either: `check_gate.py` proves freshness by rebuilding and comparing bytes,
so a clock-derived value would make every rebuild differ and `fresh` could never
pass. A sidecar gives both properties — the build stays reproducible, and the
values still move when the content does.

**Consequences.** (a) A no-op regeneration is byte-identical and moves nothing, so
CI stays quiet; a content change is a patch bump with a fresh `last-modified`.
(b) `fresh` now catches a document whose metadata disagrees with its sidecar, not
only one whose content does. (c) The sidecar is the thing to edit if a date is
wrong — editing the catalogue is drift. (d) `published` is set to the run time of
each new revision, which is what "when this revision was produced" means.

**Rejected.** (a) Leave the fields pinned — a false claim in every document. (b)
Read the clock at build time — `fresh` becomes unprovable. (c) Derive the date from
git history — not reproducible outside a clone, and wrong for an uncommitted rebuild.
(d) Stamp only on release — the catalogue would still lie between releases, which is
when it is read.

## D8 — Instance assessment is five seams, not a converter

**Status:** decided, not yet implemented. **Date:** 2026-12-09.

**Decision.** Turning IaC into OSCAL JSON for one deployed service instance is four
jobs wearing one name: parsing a dialect, mapping controls to resource attributes,
judging, and placing the result in a document. Each gets its own layer, its own
contract and its own gate:

1. **Dialect adapter** — one per dialect, and the only dialect-specific code. In:
   `terraform show -json` on a plan or a state, a CloudFormation template plus
   `describe-stack-resources`, or ARM JSON from `bicep build`. Out: pivot records.
   Contract: every property value is `value`, `unknown` or `absent`. These formats
   are not resource graphs, they are programs — Terraform leaves unresolved values
   in `after_unknown`, CloudFormation carries `Ref`/`Fn::If`/`Fn::Sub` and
   parameters, ARM carries `[parameters('x')]`, `copy` loops, `condition` and
   inlined child resources. Evaluating each dialect is the real cost, and it
   belongs here.
2. **Pivot** — a versioned canonical resource graph: id, provider, account or
   subscription or project, region, canonical type, parent edges, property bag
   (tri-state), and provenance (source digest, dialect, commit, run). Deliberately
   thinner than OSCAL, because it has to outlive three dialect churns.
3. **Crosswalk** — committed data, not code: one row per (statement-id, resource
   type) giving the attribute path, the predicate, and the attributes that count as
   evidence. Governed like any other control content (D1): a row must cite a
   statement id that resolves in the vendored catalogue.
4. **Evaluator** — applies the crosswalk to pivot records and returns one outcome
   per (statement-id, resource) in `satisfied`, `not-satisfied` or `undetermined`.
   No clock, no network, deterministic.
5. **Emitter** — SSP inventory, assessment plan, assessment results. It writes what
   the evaluator decided and decides nothing itself.

This composes options **O4** (placement), **O6** (crosswalk over a pivot) and
**O3** (engine predicates) from the six-hats review of 2026-12-09, with **O1** and
**O2** as two runs of the same pipeline. O5 and O8 were rejected.

**Why.** Measured facts force the shape:

- `finding.target.type` is a closed enum of `statement-id` and `objective-id`
  (OSCAL 1.2.3). A resource cannot be a target type, so per-resource truth must
  exist before a finding is written. An engine that returns only "check X passed"
  cannot fill that chain, which is why a policy engine is a source of predicates
  and not of documents.
- Instance identity rides on `observation.subjects[]` → `subject-reference`, whose
  `type` enum includes `inventory-item`, and on
  `system-implementation.inventory-items` in the SSP. The chain is: inventory item
  uuid seeded from resource identity; one observation per (statement, resource)
  with `methods` (`EXAMINE` for a plan or template read, `TEST` for a deployed
  probe) and `relevant-evidence` pointing at the evaluated artefact; one finding
  per (statement, instance) linking those observations back.
- The vendored ISM catalogue (1.1.2, `data/ism/ISM_catalog.json`) has 1,192
  controls, exactly one `statement` part each (`<control-id>_smt`), no objective
  parts and no statement sub-parts. The only honest target type for this baseline
  is therefore `statement-id`; `objective-id` needs objectives we do not have and
  must not invent (D1).
- `assessment-results` requires `import-ap` with an `href`, and the plan's
  `reviewed-controls` is the denominator that makes an absent finding readable.
  Without it, "no finding" and "never assessed" are the same document.
- `finding.target.status.state` is binary. `undetermined` therefore emits an
  observation and no finding, with the reason in props; it is never recorded as
  `not-satisfied`, which would claim a failure nobody observed.
- A plan run and a deployed run are one pipeline against two adapters with
  different write rights: the plan run is advisory and every unknown is
  `undetermined`; only the deployed run may write `satisfied`. Drift is a prop on
  the inventory item comparing the two.

**Gates.** (a) *Tri-state*: a fixture whose attribute is unknown at plan time must
produce `undetermined`, and the run fails if it produces `satisfied`. (b)
*Crosswalk residency*: every statement id resolves in the vendored catalogue and
every resource type in the fixture corpus has a row. (c) *Identity stability*: a
prose-only change moves no uuid; a resource re-addressed by a module move gets a new
one, which is documented rather than suppressed. (d) *Placement*: the reference
validator passes on all three document types, with a locally resolvable `import-ap`
href — a URL source makes the verdict inconclusive, not green. Note that the SSP
schema requires only `uuid` and `control-id` on `implemented-requirement` while the
constraint tier rejects one with no `by-component`, so a JSON-Schema pass certifies
nothing. (e) *Negative test*: removing one control's configuration flips exactly one
finding and its diff touches nothing else. (f) *Contract count*: every
(statement-id, resource type) pair in scope yields one finding or one undetermined
observation, never a silent skip.

**Consequences.** (a) The work is three adapters, one pivot schema, one crosswalk
file, one evaluator and one emitter — not one converter per dialect. (b) A wrong
mapping and a wrong parser fail different gates, which is the point of the seams.
(c) The catalogues are unchanged in kind: capability claims stay in
component-definitions, and no instance data enters them — measured, neither
`implementation-status` nor `by-components` occurs anywhere in that schema (D6).
(d) The emitted documents are stamped 1.2.3 while statement ids resolve against the
1.1.2 ISM catalogue, and that difference is recorded in provenance rather than
smoothed over. (e) An unmatched resource type fails the run; `undetermined` per
resource is for a value we could not resolve, not for a type nobody modelled.

**Sequence.** First slice: three statements already mapped in
`data/aws/assessment-prompts.json`, one Terraform plan holding an S3 bucket and a
KMS key, one deliberate violation. It must produce an SSP inventory item, a plan
and a results document that validates, a uuid set that is byte-stable on re-run
apart from metadata, and exactly one finding flipping on the violation.
CloudFormation is then an adapter, Bicep third with `what-if` for predicted values.
A POA&M is a later workflow against `not-satisfied`, never an edit to the results.

**Rejected.** (a) One converter per dialect that also owns control semantics — one
failure mode whose causes are indistinguishable. (b) Results straight from IaC with
no SSP and no plan — findings with no subjects and no denominator. (c) IaC emitted
as an SSP, the state read as the statement (O5, net −0.46) — an implementation claim
read as a verdict. (d) A model mapping IaC to control assertions (O8, net −0.92) —
not reproducible, and the D5 lesson. (e) Adopting an existing pipeline end to end
(O3, net +0.42): C2P, complyctl and CATS all start from a policy document or a
verdict, and none reconstructs per-resource identity from a Terraform plan. (f)
Assessing deployed state only (O2, net +2.33 on its own) — the highest-scoring
single option, kept as the authoritative run but rejected as the whole answer
because it gives no pre-merge feedback.

**What would reopen this.** Any one of:

1. A consumer requires resource-level findings, so `target-id` can no longer be a
   statement id and the finding and status vocabulary change — a D6 amendment.
2. The ISM gains objective parts, making `objective-id` available and changing
   finding granularity.
3. A plan-time read proves unreliable for the attributes the crosswalk depends on,
   degrading the plan run to linting.
4. A dialect cannot be made tri-state — CloudFormation with macros is untested
   here — in which case that adapter ships with declared attribute coverage
   instead of implied completeness.
## D9 — citations become back-matter resources, and link health is reported not forced

**Status:** decided, implemented 2026-12-09. **Date:** 2026-12-09.

**Decision.** A requirement's citations move out of inline `links` and into
`back-matter.resources`, one resource per distinct URL, referenced from the
requirement by `href: "#<resource-uuid>"` with `resource-fragment` when the claim
depends on a page section. Each resource carries `rlinks` (with `media-type`) and
props recording what the audit found: `retrieval-status` (`live` | `dead` |
`unreachable`), `retrieved-on`, and the HTTP status when it is not 200. A gate check
then holds two lines that the OSCAL schema cannot: every `href` is https, on a
declared documentation host, free of whitespace, and every `rel` is in a declared
vocabulary.

**Why.** OSCAL 1.2.3 describes `link.href` as "a resolvable URL reference to a
resource" and then cannot enforce it: `href` is a URI string, so a 404 validates
happily. The corpus proves the gap — 6,517 distinct URLs, 1,129 dead (17.3%), with
`learn.microsoft.com` at 36.9% and `cloud.google.com` at 30.2%, and 18.1% of
requirements citing at least one dead link. An audit that lives only in a report
rots the moment the corpus grows; a retrieval status carried on the resource is a
fact a consumer can query. `rel` has the same shape of problem as `implementation-status`
had in D6: it is a token, not an enum, so this corpus was free to emit `remediation`,
which is not an OSCAL-defined relationship and which nothing caught.

**Consequences.** (a) The document grows by one resource per distinct URL; identical
citations dedupe across services, so the AWS catalogue's 3,535 distinct URLs become
3,535 resources rather than 9,404 inline links. (b) A dead citation is visible in the
artefact instead of implied by it, and a requirement left with no live source says so.
(c) Back-matter resources are addressable: a consumer can enumerate every source a
catalogue rests on without walking every requirement. (d) The gate gains a check that
is deterministic and network-free, so CI never depends on a vendor's availability.
(e) `remediation` is retired unless it is mapped to an OSCAL relationship, and the
reasoning is recorded here rather than in a commit message.

**Rejected.** (a) Bulk prefix repair — applying `aws-` turns 17 dead AWS URLs live,
but it substitutes a page nobody read for one the model chose, which manufactures the
appearance of support; permitted only with a title match as evidence. (b) Delete every
dead citation — a dead link is not an unsupported statement, and deletion destroys the
pointer a reader could have repaired. (c) Gate on reachability — CI would fail on a
vendor's outage, and a 403 from a WAF would read as a defect in our document. (d)
Leave links inline and rely on the audit report — the report is a snapshot, and the
corpus changes weekly. (e) Keep one citation per service from the vendor data only —
a service-overview page cannot support a claim about a specific configuration.

**What would reopen this.** Any one of:

1. An OSCAL release makes reachability expressible in the model itself, so a `link`
   can carry a validated status without a custom prop.
2. A consumer turns out to require inline hrefs — a tool that follows links without
   resolving back-matter — in which case the resources stay and inline links return
   alongside them.
3. The retrieval status proves unstable enough that a stale `live` misleads: then it
   is moved out of the document into the audit report, and the document carries only
   the citation.

## D10 — industry best practice is a second source, never a substitute for vendor evidence

**Status:** decided, partly implemented (the Kubernetes catalogue already does the
first role). **Date:** 2026-12-09.

**Decision.** Non-vendor industry documentation may enter this repository in three
roles and not a fourth:

1. **As its own control source.** A control-implementation whose `source` is the
   benchmark, carrying the benchmark's controls — which is what Kubernetes does with
   `https://www.cisecurity.org/benchmark/kubernetes/`. It adds breadth of documented
   guidance and changes the ISM coverage count by nothing.
2. **As prompt context.** Benchmark categories may inform what the assessment asks
   about (logging, key management, network exposure). They may not appear as the
   citation for a capability claim.
3. **As corroboration where the licence is permissive** — NIST or ACSC hardening
   guidance alongside an ISM requirement, once the licence is recorded.

And **not** as a route to ISM coverage through an authored crosswalk, until two
things exist: a licence position permitting it, and a sample-reviewed mapping.

**Why.** The measured facts decided it. A benchmark states what a deployment should
be configured to do; a requirement here states what a service can do. Mapping the
first onto the second is a two-hop inference on top of a one-hop failure we have
already measured — five sampled citations, none of which supported the claim
attached to it. Worse, the source that looked most authoritative is licensed in a way
that forbids exactly our use: CIS Benchmark PDFs are **CC BY-NC-SA 4.0**, and CIS's
Terms of Use for Non-Member Products add that you may not *"create any derivative
work based directly on"* a benchmark or *"represent or claim a particular level of
compliance or consistency with"* one. Non-commercial and share-alike together rule
out redistribution in a commercially-used catalogue; the derivative clause rules out
the crosswalk. The Kubernetes content survives only because it arrives via
`aquasecurity/kube-bench` (Apache-2.0), and that route does not extend to other
services.

**Consequences.** (a) Coverage expands through sources already licensed — Prowler
(687 AWS, 210 Azure, 116 GCP checks vendored), Steampipe (203 GCP controls), PSRule
(197) and Azure Policy (720) — not through benchmarks. (b) The benchmark route stays
available for any future provider whose community converter is permissively
licensed, on the Kubernetes pattern. (c) OWASP, NIST and CSA remain *excluded until
recorded*: absence of a licence position is treated as "no", not "probably fine".
(d) Coverage is a licence problem before it is a technique problem, which is what
`docs/licensing.md` said before this pass confirmed it.

**Rejected.** (a) Bulk CIS crosswalk into ISM — NC/SA plus the no-derivatives clause.
(b) Class-level coverage claims ("this service class is covered by benchmark X") — a
reader takes that as per-service assurance. (c) Benchmark control lists as prompt
context *without* a state-phrasing guard — a model handed a control list writes "this
is implemented", a claim about a deployment this corpus must never make. (d)
Contributed mappings — they move the licence liability without answering it, and put
unvetted inference behind our gate. (e) Vendor-agnostic-only citations (NIST, ACSC
guidance) as the main breadth lever — those documents are class-level, so they cannot
support a service-level capability claim.

**What would reopen this.** Any one of:

1. A permissive licence is recorded for a benchmark set with service-level scope.
2. A consumer requires ISM coverage above roughly 50%, which makes the crosswalk the
   only affordable route and forces the licence and mapping questions together.
3. A vendor or standards body publishes a service-level, permissively licensed
   mapping to a recognised control set — the crosswalk then arrives authored and
   licensed, which is the version worth having.
