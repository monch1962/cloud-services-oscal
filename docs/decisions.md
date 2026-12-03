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

**Implemented.** The security half now exists for the AWS catalogue: 57 services
carry one control-implementation each, sourced from the vendored AWS Security Hub
catalogue (`data/aws/aws_security-hub.oscal.json`, Apache-2.0, 452 controls), with
requirement prose, severity, trigger type and remediation links quoted from it.
Azure and Google publish no equivalent content, so those catalogues remain
description-only.
