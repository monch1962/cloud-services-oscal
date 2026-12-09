#!/usr/bin/env python3
"""Sample citations and put them in front of a person.

The link audit answers "does this URL resolve?" and nothing else. A 200 says a page
exists; it does not say the page supports the sentence the model attached to it, and
no status code ever will. This script does the mechanical half of the only test that
matters — pick a reproducible sample, fetch the cited page, and put the claim and the
page's own title and opening text side by side — then leaves the verdict to a reader.

Verdicts live in data/review-log.json: `supports`, `partially`, `off-topic`,
`contradicts`. A run with no verdicts is a queue, not a review, and the file says so.

Usage:
    scripts/.venv/bin/python scripts/spot_check.py --per-provider 5
    scripts/.venv/bin/python scripts/spot_check.py --record aws:kms:ism-1508:supports
"""

import argparse
import glob
import html
import json
import random
import re
import sys
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

REPO_ROOT = Path(__file__).resolve().parent.parent
LOG = REPO_ROOT / "data" / "review-log.json"
UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0 Safari/537.36")
VERDICTS = {"supports", "partially", "off-topic", "contradicts"}


def live_href(result: dict) -> str | None:
    for req in result["requirements"]:
        for link in req.get("links", []):
            if link.get("retrieval-status") == "live" and link.get("href", "").startswith("http"):
                return link["href"]
    return None


def page_gist(url: str, chars: int = 700) -> tuple[str, str]:
    """Title and opening text, tags stripped. Enough to judge topic, not to judge detail."""
    try:
        req = Request(url, headers={"User-Agent": UA, "Accept": "text/html,*/*"})
        with urlopen(req, timeout=25) as response:
            raw = response.read(400_000).decode("utf-8", "replace")
    except (HTTPError, URLError, TimeoutError, Exception) as e:  # noqa: BLE001
        return (f"<fetch failed: {type(e).__name__}>", "")
    title = re.search(r"<title[^>]*>(.*?)</title>", raw, re.S | re.I)
    body = re.sub(r"(?is)<(script|style|nav|header|footer)[^>]*>.*?</\1>", " ", raw)
    text = html.unescape(re.sub(r"(?s)<[^>]+>", " ", body))
    text = " ".join(text.split())
    return (html.unescape(title.group(1)).strip() if title else "<no title>", text[:chars])


def sample(per_provider: int, seed: int) -> list[dict]:
    rng = random.Random(seed)
    out = []
    for provider in ("aws", "azure", "gcp"):
        picks = []
        for path in sorted(glob.glob(str(REPO_ROOT / "data" / provider / "assessment-results" / "*.json"))):
            result = json.loads(Path(path).read_text())
            slug = Path(path).stem
            for req in result["requirements"]:
                hrefs = [l["href"] for l in req.get("links", [])
                         if l.get("retrieval-status") == "live" and l.get("href", "").startswith("http")]
                if hrefs:
                    picks.append((slug, req["control-id"], req["status"], req["statement"], hrefs[0]))
        for slug, cid, status, statement, href in rng.sample(picks, min(per_provider, len(picks))):
            title, gist = page_gist(href)
            out.append({
                "provider": provider, "slug": slug, "control-id": cid,
                "implementation-status": status,
                "claim": " ".join(statement.split())[:400],
                "href": href, "page-title": title, "page-gist": gist,
                "verdict": None, "reviewer": None,
            })
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--per-provider", type=int, default=5)
    ap.add_argument("--seed", type=int, default=20261209)
    ap.add_argument("--record", help="provider:slug:control-id:verdict")
    args = ap.parse_args()

    log: dict = json.loads(LOG.read_text()) if LOG.exists() else {"entries": []}

    if args.record:
        provider, slug, cid, verdict = args.record.split(":")
        if verdict not in VERDICTS:
            sys.exit(f"verdict must be one of {sorted(VERDICTS)}")
        hit = [e for e in log["entries"]
               if (e["provider"], e["slug"], e["control-id"]) == (provider, slug, cid)]
        if not hit:
            sys.exit("no such sample; run without --record first")
        hit[0]["verdict"] = verdict
        hit[0]["reviewer"] = "hermes-agent"
        LOG.write_text(json.dumps(log, indent=2) + "\n")
        print(f"recorded {verdict} for {provider}:{slug}:{cid}")
        return 0

    entries = sample(args.per_provider, args.seed)
    seen = {(e["provider"], e["slug"], e["control-id"]) for e in log["entries"]}
    log["entries"] += [e for e in entries
                       if (e["provider"], e["slug"], e["control-id"]) not in seen]
    log["reviewed"] = sum(1 for e in log["entries"] if e["verdict"])
    log["total"] = len(log["entries"])
    LOG.write_text(json.dumps(log, indent=2) + "\n")

    for e in entries:
        print(f"\n[{e['provider']}:{e['slug']} {e['control-id']} {e['implementation-status']}]")
        print(f"  claim: {e['claim'][:220]}")
        print(f"  page : {e['page-title'][:110]}")
        print(f"  href : {e['href'][:110]}")
    print(f"\n{len(entries)} sampled; {log['reviewed']}/{log['total']} reviewed in {LOG.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
