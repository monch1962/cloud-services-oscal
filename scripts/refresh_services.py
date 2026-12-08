#!/usr/bin/env python3
"""Refresh the AWS / Azure / GCP service catalogues from their live sources.

Purpose
-------
The upstream source trees move: services are added, retired, and renamed. This
step re-fetches each provider's authoritative list, compares it with the
committed title map, and reports the difference — without touching the committed
maps or scaffolds. It is the first half of the refresh process; see
scripts/stage_services_if_changed.py for the second.

It writes, per provider:
  data/<provider>/service-titles.candidate.json   merged candidate title map
  data/<provider>/refresh-report.txt              added / retitled / removed

Merge policy (same spirit as the Kubernetes refresh): the candidate never drops
an entry. A service the upstream no longer lists is RETAINED and reported, so an
auditor's catalogue cannot silently lose a row; a human decides whether to
remove it. A retitle is display-only and never moves a component uuid (uuids are
seeded from the slug).

Fetch policy: each regenerator's `fetch_title` falls back to the slug when the
upstream doc comment cannot be fetched or parsed, and that fallback is
indistinguishable from a real title once it is in the map. A refresh in which any
title fell back while the committed title differs is therefore treated as a
failed refresh: the failures are reported and nothing is staged, rather than
presenting a page of renames for review.

Usage
-----
  python3 scripts/refresh_services.py --provider all
  python3 scripts/refresh_services.py --provider gcp --no-fetch   # no network
"""

import argparse
import datetime as dt
import importlib.util
import json
import sys
import urllib.error
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DATA = REPO_ROOT / "data"
PROVIDERS = ("aws", "azure", "gcp")


def _load(provider: str):
    name = f"regenerate_{provider}"
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(REPO_ROOT / "scripts"))
    spec.loader.exec_module(mod)
    return mod


def fresh_titles(provider: str) -> dict[str, str]:
    """Fetch the live slug -> display title map, raw.

    The curated corrections in each regenerator (`_TITLE_FIX`, `_TITLE_SUFFIX`,
    `_TITLE`) are deliberately NOT applied here. They are applied by `titles()`
    at build time, and applying them again on the refresh side made the two
    sides of the comparison disagree — it reported the three `(V2)`
    disambiguators as retitles every run, and a staged candidate would have
    baked the suffix in for `titles()` to append a second time. `post_process`
    below applies the same corrections to both sides instead.
    """
    mod = _load(provider)
    if provider == "gcp":
        return mod.discover_titles()
    if provider == "aws":
        slugs = mod.list_slugs()
        with ThreadPoolExecutor(max_workers=16) as ex:
            return dict(ex.map(mod.fetch_title, slugs))
    # azure
    slugs, paths = mod.service_slugs()
    with ThreadPoolExecutor(max_workers=16) as ex:
        return dict(ex.map(lambda s: mod.fetch_title(s, paths[s]), slugs))


def post_process(provider: str, names: dict[str, str]) -> dict[str, str]:
    """Apply the regenerator's curated corrections to a title map.

    Mirrors the order `titles()` uses: exact fixes, then disambiguating suffixes,
    then whole-map overrides. Suffix application is idempotent, so a map that
    already carries a suffix is not suffixed twice.
    """
    mod = _load(provider)
    out = dict(names)
    for slug, title in (getattr(mod, "_TITLE_FIX", None) or {}).items():
        if slug in out:
            out[slug] = title
    for slug, suffix in (getattr(mod, "_TITLE_SUFFIX", None) or {}).items():
        if slug in out and not out[slug].endswith(suffix):
            out[slug] += suffix
    for slug, title in (getattr(mod, "_TITLE", None) or {}).items():
        if slug in out:
            out[slug] = title
    return out


def classify(committed: dict, fresh: dict) -> dict:
    added = sorted(set(fresh) - set(committed))
    removed = sorted(set(committed) - set(fresh))
    retitled = sorted(
        s for s in set(committed) & set(fresh) if committed[s] != fresh[s]
    )
    unchanged = len(set(committed) & set(fresh)) - len(retitled)
    return {"added": added, "removed": removed, "retitled": retitled, "unchanged": unchanged}


# A doc comment that names the package itself is upstream being odd rather than a
# broken parser: `odb` in the AWS SDK says "parameter types for odb". A handful of
# those is preserved and noted; a page of them means the fetch or the parse broke,
# which is what 155 of 456 looked like when smithy-go-codegen changed its line
# wrap. Beyond this many, the refresh refuses to stage anything.
MAX_SLUG_TITLES = 3


class TitleFetchError(RuntimeError):
    """Titles could not all be fetched; the refresh staged nothing."""

    def __init__(self, provider: str, failed: list[str]):
        self.provider = provider
        self.failed = failed
        super().__init__(f"{len(failed)} title fetch(es) failed for {provider}")


def title_fetch_failures(committed: dict, fresh: dict) -> list[str]:
    """Slugs whose fresh title is the slug itself while the committed title differs.

    That combination is the fetcher's failure signal, not a rename: a service
    whose display name genuinely is its package name would already be committed
    that way, so `committed.get(s) in (None, s)` is exempt. Anything else means
    the upstream doc comment could not be read — 132 of 456 on the run that
    exposed this — and staging it would replace curated names with slugs.
    """
    return sorted(
        s for s, title in fresh.items() if title == s and committed.get(s) not in (None, s)
    )


def write_failure_report(
    provider: str, failed: list[str], committed: dict, path: Path
) -> None:
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        f"cloud-services-oscal — {provider.upper()} service refresh",
        f"generated: {stamp}",
        "",
        f"RESULT: TITLE FETCH FAILED — nothing staged ({len(failed)} title(s))",
        "",
        "The fetcher falls back to the slug when an upstream doc comment cannot be",
        "fetched or parsed. Those entries are fetch failures, not renames, so no",
        "candidate map was written and no scaffold will change.",
        "",
        "FAILED (the committed title is retained)",
    ]
    for s in failed[:40]:
        lines.append(f"  ! {s:38} {committed.get(s, '')}")
    if len(failed) > 40:
        lines.append(f"  ... and {len(failed) - 40} more")
    lines += [
        "",
        "NEXT",
        f"  1. re-run: python3 scripts/refresh_services.py --provider {provider}",
        "  2. if it repeats, the upstream doc comment format or the fetch itself has changed",
    ]
    path.write_text("\n".join(lines) + "\n")


def build_candidate(committed: dict, fresh: dict, ch: dict) -> dict:
    """Committed entries first (retitled where the source moved), then additions.

    Removals are deliberately retained: the candidate is a superset of what is
    committed, so staging it can never delete a catalogue row.
    """
    out = dict(committed)
    for s in ch["retitled"]:
        out[s] = fresh[s]
    for s in ch["added"]:
        out[s] = fresh[s]
    return dict(sorted(out.items()))


def write_report(
    provider: str,
    ch: dict,
    committed: dict,
    fresh: dict,
    path: Path,
    preserved: list[str] | None = None,
) -> None:
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        f"cloud-services-oscal — {provider.upper()} service refresh",
        f"generated: {stamp}",
        f"committed: {len(committed)}  fresh: {len(fresh)}",
        f"added {len(ch['added'])} | removed {len(ch['removed'])} "
        f"| retitled {len(ch['retitled'])} | unchanged {ch['unchanged']}",
        "",
    ]
    if ch["added"]:
        lines.append("ADDED (new component uuid; a description is REQUIRED before merge)")
        for s in ch["added"]:
            lines.append(f"  + {s:38} {fresh[s]}")
        lines.append("")
    if ch["retitled"]:
        lines.append("RETITLED (display only; uuids unchanged)")
        for s in ch["retitled"]:
            lines.append(f"  ~ {s:38} {committed[s]}  ->  {fresh[s]}")
        lines.append("")
    if ch["removed"]:
        lines.append("REMOVED FROM UPSTREAM (retained in the catalogue; review whether to drop)")
        for s in ch["removed"]:
            lines.append(f"  - {s:38} {committed[s]}")
        lines.append("")
    if preserved:
        lines.append(
            "UPSTREAM NAMES ITSELF (committed display name preserved; the doc comment "
            "for these packages names the package)"
        )
        for s in preserved:
            lines.append(f"  = {s:38} {committed[s]}")
        lines.append("")
    if not any(ch[k] for k in ("added", "removed", "retitled")):
        lines.append("No drift: the committed maps match the live source.")
        lines.append("")
    lines += [
        "NEXT",
        f"  1. data/{provider}/service-descriptions.json — write a sentence for each ADDED service",
        f"  2. python3 scripts/regenerate_{provider}.py",
        "  3. .venv/bin/python scripts/check_gate.py",
    ]
    path.write_text("\n".join(lines) + "\n")


def refresh(provider: str, use_network: bool) -> dict:
    data = DATA / provider
    titles_path = data / "service-titles.json"
    committed = json.loads(titles_path.read_text())
    if use_network:
        fresh = fresh_titles(provider)
    else:
        fresh = dict(committed)  # test/train mode: treat committed as the truth

    # Compare like with like: both sides carry the regenerator's corrections, so
    # the diff shows upstream drift rather than the corrections themselves.
    committed_norm = post_process(provider, committed)
    fresh_norm = post_process(provider, fresh)

    slug_titles = title_fetch_failures(committed, fresh)
    if len(slug_titles) > MAX_SLUG_TITLES:
        # Leave no candidate behind: an earlier run's candidate would be staged
        # by the next step and carry the same slug titles forward.
        (data / "service-titles.candidate.json").unlink(missing_ok=True)
        write_failure_report(provider, slug_titles, committed, data / "refresh-report.txt")
        print(
            f"[{provider}] TITLE FETCH FAILED: {len(slug_titles)} title(s) fell back to the "
            "slug; nothing staged"
        )
        raise TitleFetchError(provider, slug_titles)

    # A few packages name themselves upstream. Keep the committed display name
    # rather than proposing to rename a good name to a package name; a *new* such
    # service keeps the slug and the gate's titles-are-names check catches it.
    for slug in slug_titles:
        fresh[slug] = committed[slug]

    ch = classify(committed_norm, fresh_norm)
    # Written from the RAW committed map, so an entry the comparison calls
    # unchanged keeps the exact committed text. Seeding from the normalised view
    # baked the "(V2)" disambiguators into the map, which then showed up as three
    # phantom retitles at staging and would have been suffixed again on rebuild.
    (data / "service-titles.candidate.json").write_text(
        json.dumps(build_candidate(committed, fresh_norm, ch), indent=2, sort_keys=True) + "\n"
    )
    write_report(
        provider,
        ch,
        committed_norm,
        fresh_norm,
        data / "refresh-report.txt",
        preserved=slug_titles,
    )
    print(
        f"[{provider}] committed={len(committed)} fresh={len(fresh)} "
        f"added={len(ch['added'])} removed={len(ch['removed'])} "
        f"retitled={len(ch['retitled'])} unchanged={ch['unchanged']}"
    )
    return ch


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--provider", default="all", choices=(*PROVIDERS, "all"))
    ap.add_argument("--no-fetch", action="store_true",
                    help="skip the network; a correct tree then reports no drift")
    args = ap.parse_args()
    targets = PROVIDERS if args.provider == "all" else (args.provider,)
    failed = False
    for provider in targets:
        try:
            refresh(provider, use_network=not args.no_fetch)
        except TitleFetchError as e:
            print(
                f"[{provider}] {len(e.failed)} title(s) could not be fetched; see "
                f"data/{provider}/refresh-report.txt"
            )
            failed = True
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            print(f"[{provider}] FETCH FAILED: {e}")
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
