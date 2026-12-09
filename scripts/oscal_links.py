"""Citations as OSCAL back-matter resources (D9).

A requirement's `links` point at a resource uuid inside this document rather than
straight at the open web. The URL, its media type and what the last audit found all
live on the resource, so a dead citation is a fact a consumer can query instead of
an implicit promise — and a consumer can enumerate every source a catalogue rests
on without walking every requirement.

Deterministic: the resource uuid is seeded from provider and href, so re-running a
regenerator reproduces byte-identical output for unchanged input, and the `fresh`
gate keeps working.
"""

import hashlib
import uuid

RETRIEVAL_STATUSES = {"live", "dead", "unreachable", "unknown"}


def v4(seed: str) -> str:
    h = bytearray(hashlib.sha256(seed.encode()).digest()[:16])
    h[6] = (h[6] & 0x0F) | 0x40
    h[8] = (h[8] & 0x3F) | 0x80
    return str(uuid.UUID(bytes=bytes(h)))


def resource_uuid(provider: str, href: str) -> str:
    return v4(f"{provider}:resource:{href}")


def build_resources(provider: str, requirements: list[dict], retrieval: dict[str, str]) -> list[dict]:
    """One resource per distinct https href, in sorted order.

    Sorted so the document diffs cleanly when one citation appears or goes: an
    unsorted list would rewrite the whole back-matter section.
    """
    hrefs = sorted({
        link["href"]
        for req in requirements
        for link in req.get("links", [])
        if link.get("href", "").startswith("http")
    })
    resources = []
    for href in hrefs:
        status = retrieval.get(href, "unknown")
        resources.append({
            "uuid": resource_uuid(provider, href),
            "rlinks": [{"href": href, "media-type": "text/html"}],
            "props": [{"name": "retrieval-status", "value": status}],
        })
    return resources


def rewrite_links(provider: str, requirements: list[dict]) -> None:
    """Point each requirement at its resource. Non-http links are left alone."""
    for req in requirements:
        rewritten = []
        for link in req.get("links", []):
            href = link.get("href", "")
            if href.startswith("http"):
                new = {"href": f"#{resource_uuid(provider, href)}",
                       "rel": link.get("rel", "reference")}
                if link.get("text"):
                    new["text"] = link["text"]
                rewritten.append(new)
            else:
                rewritten.append(link)
        if rewritten:
            req["links"] = rewritten
