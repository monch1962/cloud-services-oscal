#!/usr/bin/env python3
"""Derive a documentation root per service from its own live citations.

A hand-written table of 456 documentation roots would rot within weeks. The audit
already knows which of the model's citations resolve, so the majority prefix among a
service's *live* citations is the tree that service's pages actually live in — and
the prompt can then say "cite only pages under this root" instead of leaving the
model to guess, which is what produced 2.1% dead AWS links and 36.9% dead Microsoft
ones (D9, G1).

A service with no live citation gets no root. That is a finding, not a failure to
paper over: it means everything the model cited for that service is dead, and the
prompt falls back to its previous behaviour.
"""

import collections
import glob
import json
from pathlib import Path
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parent.parent
LINK_HEALTH = REPO_ROOT / "data" / "link-health.json"


def root_of(url: str) -> str:
    """The directory a documentation page sits in.

    Depth is per documentation architecture, because they are not the same shape and
    one rule for all three produced a regression rather than a saving:
      AWS     /kms/latest/developerguide/what-is-kms.html -> /kms/latest/developerguide/
      Google  /alloydb/docs/ha-overview                   -> /alloydb/docs/
      Docs    /en-us/azure/storage/common/x-overview      -> /en-us/azure/storage/
    Microsoft's pages are leaves invented inside a *product* tree, so pinning the
    model to a subfolder below the product made it invent more leaves, not fewer:
    measured, Azure's dead citations rose from 18% to 23% after the first rule.
    """
    parts = urlparse(url)
    segments = [s for s in parts.path.split("/") if s]
    if parts.netloc == "learn.microsoft.com" and len(segments) >= 3:
        keep = segments[:3]  # /en-us/<azure|entra|...>/<product>/
    else:
        keep = segments[:-1] if len(segments) > 2 else segments
    if not keep:
        return f"{parts.scheme}://{parts.netloc}/"
    return f"{parts.scheme}://{parts.netloc}/" + "/".join(keep) + "/"


STOPWORDS = {
    "amazon", "aws", "azure", "google", "microsoft", "cloud", "platform",
    "service", "services", "managed", "manager", "management", "api", "docs",
    "documentation", "latest", "guide", "userguide", "devguide", "developerguide",
    "en-us", "reference", "overview", "general", "concepts", "articles",
}


def tokens(slug: str, title: str) -> set[str]:
    """Words that identify the service itself, for rejecting a shared root."""
    import re
    words = set(re.split(r"[^a-z0-9]+", f"{slug} {title}".lower()))
    return {w for w in words if len(w) >= 2 and w not in STOPWORDS}


def main() -> int:
    if not LINK_HEALTH.exists():
        raise SystemExit(f"{LINK_HEALTH} is missing: run scripts/check_links.py first")
    retrieval = json.loads(LINK_HEALTH.read_text()).get("retrieval", {})

    for provider in ("aws", "azure", "gcp"):
        per_service: dict[str, collections.Counter] = {}
        for path in sorted(glob.glob(str(REPO_ROOT / "data" / provider / "assessment-results" / "*.json"))):
            per_service[Path(path).stem] = collections.Counter(
                root_of(link["href"])
                for req in json.loads(Path(path).read_text())["requirements"]
                for link in req.get("links", [])
                if link.get("href", "").startswith("http")
                and retrieval.get(link["href"]) == "live"
            )
        # How many services each root serves. A root used by half the catalogue is
        # a shared hub (IAM, Entra), not the place this service is documented:
        # Compute citing IAM pages does not make /iam/docs its documentation.
        spread: collections.Counter[str] = collections.Counter()
        for counts in per_service.values():
            for candidate in counts:
                spread[candidate] += 1

        roots: dict[str, str] = {}
        hollow: list[str] = []
        contentious: list[str] = []
        microsoft: list[str] = []
        for slug, counts in per_service.items():
            if not counts:
                hollow.append(slug)
                continue
            own = tokens(slug, slug)
            ranked = counts.most_common()
            chosen = None
            for candidate, _ in ranked:
                # Hyphens are punctuation in a slug and structure in a URL:
                # `apimanagement` lives at `/azure/api-management/`.
                flat = candidate.lower().replace("-", "")
                if any(t in flat for t in own) or spread[candidate] <= 3:
                    chosen = candidate
                    break
            if chosen is None:
                contentious.append(slug)
            elif "learn.microsoft.com" in chosen:
                # Measured, twice: pinning the model to a Microsoft product tree
                # made it invent more leaf pages, not fewer. applicationinsights
                # (no root) went 49 -> 5 dead citations while communication (with a
                # root) went 49 -> 56 and then 45 once its root was removed. The
                # constraint helps where documentation is a stable directory tree
                # (AWS, Google) and hurts where pages are inferred from a product
                # name. Write-time verification still applies.
                microsoft.append(slug)
            else:
                roots[slug] = chosen
        out = REPO_ROOT / "data" / provider / "docs-roots.json"
        out.write_text(json.dumps(roots, indent=2, sort_keys=True) + "\n")
        print(f"{provider}: {len(roots)} roots -> {out.relative_to(REPO_ROOT)}")
        if hollow:
            print(f"  no live citation, so no root: {len(hollow)} service(s): {', '.join(hollow[:6])}")
        if contentious:
            print(f"  only shared roots, so no root: {len(contentious)} service(s): {', '.join(contentious[:6])}")
        if microsoft:
            print(f"  Microsoft documentation, so no root: {len(microsoft)} service(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
