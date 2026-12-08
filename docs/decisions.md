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

**Status:** decided, implemented for AWS. **Date:** 2026-12-08.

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
