#!/usr/bin/env python3
"""Audit the links the model supplies, because they are the only evidence layer.

Every requirement cites one or two pages that are supposed to support its claim. If
those pages do not exist, the claim is an assertion wearing a citation, and a reader
has no way to tell the difference. This script answers one question — does the URL
resolve? — and deliberately nothing else: whether a reachable page actually supports
the statement is a human judgement, and is out of scope here.

Two lessons are baked in from the first sweep:

- **Pace it.** Ten concurrent requests at learn.microsoft.com returned 429 for 2,156
  of 2,325 URLs. A 429 measures the client, not the page, so the sweep must be slow
  enough that a failure means the page is gone. `--workers 2` with a per-host gap and
  `Retry-After` honouring is the default.
- **Resume.** A full sweep is ~20 minutes; results append to a cache file and an
  already-recorded URL is skipped, so an interrupted run continues.

Usage:
    scripts/.venv/bin/python scripts/check_links.py                # sweep, then report
    scripts/.venv/bin/python scripts/check_links.py --report       # report from cache only

Writes data/link-health.json (summary, per host, and the dead URLs) and prints the
same summary. The cache lives in the scratch dir, not the repo.
"""

import argparse
import collections
import glob
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

REPO_ROOT = Path(__file__).resolve().parent.parent
OUT = REPO_ROOT / "data" / "link-health.json"
CACHE = Path.home() / ".hermes" / "cache" / "scratch" / "link-check.jsonl"
UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0 Safari/537.36"
)
LIVE = {200, 301, 302}
# Requests per second, per host. Microsoft is the tight one.
GAP = {"learn.microsoft.com": 0.6, "cloud.google.com": 0.4, "docs.aws.amazon.com": 0.3}


def urls() -> list[str]:
    seen = set()
    for f in glob.glob(str(REPO_ROOT / "data/*/assessment-results/*.json")):
        for r in json.load(open(f))["requirements"]:
            for link in r.get("links", []):
                u = link.get("href") or link.get("url") or ""
                if u.startswith("http"):
                    seen.add(u)
    # Catalogues cite vendor URLs (Security Hub remediation guidance, Prowler
    # references) that no result file carries — 389 of them on AWS alone. Auditing
    # only the result files left those reading `unknown` in the document.
    for f in glob.glob(str(REPO_ROOT / "*/*-services.component-definition.oscal.json")):
        cd = json.load(open(f))["component-definition"]
        for res in cd.get("back-matter", {}).get("resources", []):
            for rlink in res.get("rlinks", []):
                if rlink.get("href", "").startswith("http"):
                    seen.add(rlink["href"])
        for comp in cd["components"]:
            for ci in comp.get("control-implementations", []):
                for req in ci.get("implemented-requirements", []):
                    for link in req.get("links", []):
                        if link.get("href", "").startswith("http"):
                            seen.add(link["href"])
    return sorted(seen)


def recorded_statuses() -> dict[str, str]:
    """What the assessments already measured, so a sweep need not repeat it.

    D9 records retrieval-status on every citation at write time. Re-fetching 6,907
    URLs to learn what the corpus already says would treat the audit as the only
    source of truth, when the pipeline now knows more than the audit does for
    anything assessed since. `unreachable` is still re-fetched: it is the one state
    that might have been a bad minute rather than a missing page.
    """
    out: dict[str, str] = {}
    for f in glob.glob(str(REPO_ROOT / "data/*/assessment-results/*.json")):
        for req in json.load(open(f))["requirements"]:
            for link in req.get("links", []):
                href = link.get("href", "")
                status = link.get("retrieval-status")
                if href.startswith("http") and status in {"live", "dead"}:
                    out[href] = status
    return out


def check(url: str, attempts: int = 4) -> dict:
    host = urlparse(url).netloc
    for attempt in range(attempts):
        req = Request(url, headers={"User-Agent": UA, "Accept": "text/html,*/*"})
        try:
            with urlopen(req, timeout=25) as r:
                return {"url": url, "host": host, "status": r.status, "final": r.geturl()}
        except HTTPError as e:
            if e.code == 429:
                wait = float(e.headers.get("Retry-After") or 0) or 5 * (attempt + 1)
                print(f"    429 on {host}, waiting {wait:.0f}s", flush=True)
                time.sleep(wait)
                continue
            return {"url": url, "host": host, "status": e.code, "final": url}
        except (URLError, TimeoutError, Exception) as e:  # noqa: BLE001 - recorded
            return {"url": url, "host": host, "status": None, "error": type(e).__name__}
    return {"url": url, "host": host, "status": 429, "final": url}


def sweep(workers: int) -> None:
    todo = urls()
    done = set()
    if CACHE.exists():
        for line in CACHE.read_text().splitlines():
            if line.strip():
                done.add(json.loads(line)["url"])
    recorded = recorded_statuses()
    todo = [u for u in todo if u not in done and u not in recorded]
    print(f"{len(done)} cached, {len(recorded)} already recorded by the assessments, "
          f"{len(todo)} to check", flush=True)
    CACHE.parent.mkdir(parents=True, exist_ok=True)
    with CACHE.open("a") as fh, ThreadPoolExecutor(max_workers=workers) as pool:
        for i, rec in enumerate(pool.map(check, todo), 1):
            fh.write(json.dumps(rec) + "\n")
            if i % 200 == 0:
                fh.flush()
                print(f"  {i}/{len(todo)}", flush=True)
            time.sleep(GAP.get(rec["host"], 0.3))
    print("sweep done", flush=True)


def report() -> dict:
    recs = {}
    # Recorded first: the cache is a measurement, so it overrides a recorded status
    # when both exist, and a URL only one of them knows still counts.
    for url, status in recorded_statuses().items():
        recs[url] = {"url": url, "host": urlparse(url).netloc,
                     "status": 200 if status == "live" else 404}
    for line in CACHE.read_text().splitlines():
        if line.strip():
            r = json.loads(line)
            recs[r["url"]] = r  # latest record wins
    per_host = collections.defaultdict(collections.Counter)
    for r in recs.values():
        per_host[r["host"]][r["status"]] += 1

    reqs = affected = only_dead = instances = dead_instances = 0
    by_provider = {}
    for prov in ("aws", "azure", "gcp", "kubernetes"):
        files = glob.glob(str(REPO_ROOT / f"data/{prov}/assessment-results/*.json"))
        if not files:
            continue
        t = a = o = li = di = 0
        for f in files:
            for r in json.load(open(f))["requirements"]:
                hs = [(l.get("href") or l.get("url") or "") for l in r.get("links", [])]
                hs = [h for h in hs if h.startswith("http")]
                if not hs:
                    continue
                t += 1
                li += len(hs)
                bad = [h for h in hs if recs.get(h, {}).get("status") not in LIVE]
                di += len(bad)
                if bad:
                    a += 1
                if len(bad) == len(hs):
                    o += 1
        by_provider[prov] = {
            "requirements_with_links": t,
            "citing_at_least_one_dead": a,
            "citing_only_dead": o,
            "link_instances": li,
            "dead_instances": di,
        }
        reqs += t
        affected += a
        only_dead += o
        instances += li
        dead_instances += di

    # Bare status strings: the file is committed, so a nested object per URL
    # tripled its size for information `unresolved` already carries.
    retrieval = {
        url: (
            "live" if r["status"] in LIVE
            else "dead" if r["status"] == 404
            else "unreachable"
        )
        for url, r in recs.items()
    }

    return {
        "distinct_urls": len(recs),
        "live": sum(1 for r in recs.values() if r["status"] in LIVE),
        "dead": sum(1 for r in recs.values() if r["status"] == 404),
        # Per-URL status, so a regenerator can stamp a citation's retrieval state
        # into the document instead of leaving it in prose (D9).
        "retrieval": retrieval,
        "unresolved": sorted(
            ({"url": r["url"], "status": r["status"]} for r in recs.values()
             if r["status"] not in LIVE and r["status"] != 404),
            key=lambda x: (str(x["status"]), x["url"]),
        ),
        "by_host": {
            h: {"urls": sum(c.values()), "live": c.get(200, 0), "dead": c.get(404, 0)}
            for h, c in sorted(per_host.items(), key=lambda x: -sum(x[1].values()))
        },
        "requirements": {
            "with_links": reqs,
            "citing_at_least_one_dead": affected,
            "citing_only_dead": only_dead,
            "link_instances": instances,
            "dead_instances": dead_instances,
        },
        "by_provider": by_provider,
        # The dead list is derivable, so it is not duplicated:
        #   [u for u, s in retrieval.items() if s == "dead"]
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--workers", type=int, default=2, help="concurrent requests (default 2)")
    ap.add_argument("--report", action="store_true", help="report from cache, no fetching")
    args = ap.parse_args()

    if not args.report:
        sweep(args.workers)
    if not CACHE.exists():
        sys.exit("no cache yet: run without --report first")

    data = report()
    OUT.write_text(json.dumps(data, indent=2) + "\n")
    r = data["requirements"]
    print(f"\n{data['distinct_urls']} distinct URLs: {data['live']} live, {data['dead']} dead, "
          f"{len(data['unresolved'])} unresolved")
    for h, c in data["by_host"].items():
        if c["urls"] < 20:
            continue
        print(f"  {h:28} {c['urls']:5} urls, {c['dead']:4} dead ({100*c['dead']/c['urls']:4.1f}%)")
    print(f"\nrequirements: {r['with_links']} with links, "
          f"{r['citing_at_least_one_dead']} cite at least one dead "
          f"({100*r['citing_at_least_one_dead']/r['with_links']:.1f}%), "
          f"{r['citing_only_dead']} cite only dead")
    print(f"wrote {OUT.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
