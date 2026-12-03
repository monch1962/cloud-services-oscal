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
    """Fetch the live slug -> display title map, with the same corrections the
    regenerator applies, so a refresh cannot reintroduce a fixed name."""
    mod = _load(provider)
    if provider == "gcp":
        return mod.discover_titles()
    if provider == "aws":
        slugs = mod.list_slugs()
        with ThreadPoolExecutor(max_workers=16) as ex:
            names = dict(ex.map(mod.fetch_title, slugs))
        for slug, title in mod._TITLE_FIX.items():
            if slug in names:
                names[slug] = title
        for slug, suffix in mod._TITLE_SUFFIX.items():
            if slug in names:
                names[slug] += suffix
        return names
    # azure
    slugs, paths = mod.service_slugs()
    with ThreadPoolExecutor(max_workers=16) as ex:
        names = dict(ex.map(lambda s: mod.fetch_title(s, paths[s]), slugs))
    for slug, title in mod._TITLE.items():
        if slug in names:
            names[slug] = title
    return names


def classify(committed: dict, fresh: dict) -> dict:
    added = sorted(set(fresh) - set(committed))
    removed = sorted(set(committed) - set(fresh))
    retitled = sorted(
        s for s in set(committed) & set(fresh) if committed[s] != fresh[s]
    )
    unchanged = len(set(committed) & set(fresh)) - len(retitled)
    return {"added": added, "removed": removed, "retitled": retitled, "unchanged": unchanged}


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


def write_report(provider: str, ch: dict, committed: dict, fresh: dict, path: Path) -> None:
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
    ch = classify(committed, fresh)
    (data / "service-titles.candidate.json").write_text(
        json.dumps(build_candidate(committed, fresh, ch), indent=2, sort_keys=True) + "\n"
    )
    write_report(provider, ch, committed, fresh, data / "refresh-report.txt")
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
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            print(f"[{provider}] FETCH FAILED: {e}")
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
