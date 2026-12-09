# Link health

Every requirement cites one or two pages that are supposed to support its
statement. Those links are the corpus's only evidence layer, and until this audit
none of them had ever been fetched. A dead link does not make a statement false,
but it removes the thing that separates a sourced claim from an assertion — which
is the whole point of citing.

**This page reports whether a URL resolves. It says nothing about whether the page
supports the claim.** That question needs a person reading both, and no script
here attempts it.

## Result, 2026-12-09

6,517 distinct URLs across 20,441 citations in the AWS, Azure and GCP corpora:

| host | URLs | live | dead | dead |
|---|---|---|---|---|
| `docs.aws.amazon.com` | 3,510 | 3,438 | 72 | **2.1%** |
| `learn.microsoft.com` | 2,325 | 1,466 | 859 | **36.9%** |
| `cloud.google.com` | 635 | 443 | 192 | **30.2%** |
| `aws.amazon.com` | 23 | 17 | 6 | 26.1% |
| everything else (9 hosts) | 24 | 20 | 0 | 0% |

1,129 of 6,517 are dead (17.3%), and 10 could not be resolved (4 × 403 from
`docs.openshift.com`, 4 × 429, 2 × no response).

At requirement level, which is what a reader actually experiences:

| provider | requirements with links | cite ≥1 dead | cite only dead | dead link instances |
|---|---|---|---|---|
| aws | 4,713 | 120 (2.5%) | 58 (1.2%) | 155 / 9,404 (1.6%) |
| azure | 4,023 | 1,356 (33.7%) | 284 (7.1%) | 1,587 / 8,811 (18.0%) |
| gcp | 883 | 261 (29.6%) | 35 (4.0%) | 321 / 2,226 (14.4%) |

So an AWS statement is almost always backed by a page that exists, while one Azure
statement in three cites at least one page that does not, and one in fourteen cites
nothing that resolves.

## Three distinct failure modes

**1. AWS: the docs path segment is guessed, not known.** AWS documentation lives at
`docs.aws.amazon.com/<service-directory>/latest/...`, where the directory is not
always the service's own slug. The model writes `awsbackup`; the directory is
`aws-backup`. Of the 72 dead AWS URLs, 29 have that shape and **17 resolve with the
`aws-` prefix applied** (24% of all AWS dead links). This is mechanical, not a wrong
claim.

**2. Google: the domain moved under the links.** `cloud.google.com/<service>/docs/…`
now redirects to `docs.cloud.google.com/<service>/docs/…`, and a substantial number
of the specific pages the model cites do not exist at the new home either — for
example `/alloydb/docs/ha-overview` 404s at both, while `/alloydb/docs` is live.

**3. Microsoft: invented leaf pages inside real trees.** `/en-us/azure/...` is the
right shape, the product directory usually exists, and the leaf does not
(`/azure-stack/hci/manage/manage-security`, `/azure-stack/hci/manage/scale-cluster`).
There is no locale or path malformation to correct: the model is naming plausible
pages that were never written. This is the most common failure and the hardest to
detect without fetching.

One malformed URL was also found — `list_aws transfer family.html` contains a space,
so it cannot resolve for anyone.

## After D9: what changed

The tables above are the pre-migration baseline, taken before any of this was
fixed. Three services were then re-assessed under the new pipeline — the three with
the worst citation health — and the result is the argument for the design:

| service | dead citations before | after |
|---|---|---|
| `dlm` | 37 of 88 | **0** of 79 |
| `trustedadvisor` | 29 of 78 | **0** of 75 |
| `fms` | 17 of 77 | **14** of 75 |

Two reached zero because the derived documentation root plus one repair round was
enough. The third did not: the model could not name an existing page for 14
citations, and the round does not loop, because repeating until the number looks
good is how a citation stops meaning anything. Those 14 are marked `dead` in the
document.

Corpus-wide, with recorded statuses folded into the audit: 6,954 distinct URLs,
1,132 dead (16.3%), and the share of requirements citing at least one dead link has
fallen from 18.1% to 17.5% — the three-service sample, not a full re-run.

## Where a citation lives

Since D9 a requirement's `links` carry `#<resource-uuid>`, not a URL. The URL, its
`media-type` and the audit's verdict live on the resource in `back-matter`:

```json
{"uuid": "ddf1d3f4-1228-4e5a-89a2-72bdd80cd91a",
 "rlinks": [{"href": "https://aws.amazon.com/about-aws/global-infrastructure/regions_az/",
             "media-type": "text/html"}],
 "props": [{"name": "retrieval-status", "value": "live"}]}
```

`retrieval-status` is `live`, `dead`, `unreachable`, or `unknown` — the last
meaning the audit never saw that URL, which is not the same as healthy. Two gate
checks hold the result: `link-shape` (https, declared host, no whitespace, declared
`rel`) and `back-matter` (every `#uuid` resolves, every resource carries exactly one
status and at least one rlink).

**Neither check fetches anything.** Reachability is this audit's job because CI
must not fail on a vendor's outage; integrity is the gate's, because a dangling
reference is the document's own fault.

## Does the page support the claim? (first sample)

A 200 says a page exists. It does not say the page supports the sentence attached to
it, and no status code ever will. `scripts/spot_check.py` does the mechanical half:
it draws a seeded sample, fetches each cited page and prints the claim beside the
page's own title and opening text. Verdicts go in `data/review-log.json` as
`supports`, `partially`, `off-topic` or `contradicts`.

First pass, five AWS citations, reviewed by reading the page:

| verdict | count |
|---|---|
| off-topic | 2 |
| partially | 2 |
| supports | 0 |
| unreviewed | 1 |

The off-topic pair cite the Service Authorization Reference — a list of API actions —
to support claims about console behaviour and cross-account policy. The partial pair
cite a page that covers an adjacent thing (service-linked roles for an OAuth claim;
permissions for a cipher-suite claim). **Five is a queue, not a review**, and the
sample is not representative, but the direction is the one that matters: resolving
links has not made citations support their claims, and reaching that needs a
different lever from a reachability audit — the model should cite the page that
states the claim, or record a gap.

## Documentation roots help at corpus scale, and a three-service A/B nearly fooled us

The derived root (D9, G1) constrains where the model goes looking. The claim that it
hurts on Microsoft's tree looked strong on three services and was wrong:

| service | with a root | root removed |
|---|---|---|
| `communication` | 56 dead | 45 |
| `redhatopenshift` | 49 dead | 39 |
| `applicationinsights` | — (no root) | 5 from 49 |

Acting on that, `derive_docs_roots.py` emitted no root for `learn.microsoft.com` and
all 87 Azure services were re-assessed (5,421 calls). The corpus-wide result reverses
the sample:

| Azure, all 87 services | Microsoft URLs | dead | share |
|---|---|---|---|
| with roots (committed corpus) | 2,325 | 859 | 36.9% |
| no Microsoft roots (this re-run) | 3,348 | **1,456** | **43.5%** |

Removing the constraint let the model write 1,023 more Microsoft citations and 597
more dead ones. The three-service result was sampling variance: each re-run cites
different pages, and a service re-run twice will differ from itself by tens of dead
links regardless of policy. The lesson is not "roots are good" but **a corpus-wide
policy cannot be settled by a per-service A/B** — it needs a corpus-wide measurement,
which is what the link audit exists to provide.

The exclusion is therefore removed: 83 Azure roots, 101 AWS, 19 GCP.

## What this does not license

**Do not repair the links mechanically.** Applying the `aws-` prefix turns 17 dead
URLs live, but it substitutes a page this audit has not read for one the model chose;
where the substitution is wrong it manufactures the appearance of support, which is
worse than a dead link. `data/link-health.json` lists every dead URL so a reader can
see which claims lost their citation.

**Do not treat a live link as verification.** 5,378 URLs resolve; none were checked
against the statement they are attached to.

## Repeating the audit

```bash
scripts/.venv/bin/python scripts/check_links.py            # sweep, then report
scripts/.venv/bin/python scripts/check_links.py --report   # re-report from cache
```

Results cache to `~/.hermes/cache/scratch/link-check.jsonl` and `data/link-health.json`
is rewritten from it. A full sweep takes ~20 minutes.

Pace matters more than it looks: the first attempt used ten concurrent requests and
`learn.microsoft.com` answered 2,156 of 2,325 with **429**. That produced a completely
false reading — 98% of Azure requirements apparently citing dead links — which is why
the script defaults to two workers, a per-host gap, and honours `Retry-After`. A 429
measures the client, not the page.

## What would actually improve the numbers

- **Give the model the canonical docs root per service.** The service data already
  carries what it needs for most services; a prompt that says "the documentation for
  this service is at `docs.aws.amazon.com/aws-backup/latest/devguide/`" removes the
  guessing that causes failure mode 1.
- **Fetch at write time.** A link that 404s at assessment time is worth retrying then,
  while the statement is in context and the model can be asked for a page it can
  actually see.
- **Fail the gate on host, not on reachability.** A `link-hosts` check that rejects a
  URL outside the known documentation domains is deterministic and cheap; a
  reachability check would make the gate depend on the network.
