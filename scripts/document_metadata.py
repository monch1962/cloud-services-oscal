#!/usr/bin/env python3
"""published / last-modified / version for the generated OSCAL documents.

OSCAL's `metadata.published` and `metadata.last-modified` exist to say when the
document was produced, and `version` which revision it is. All three were pinned to
a build date, which made them true on the day the scaffold was written and a lie
from the next data change onwards — a catalogue regenerated today still claimed
2026-12-03.

They cannot be read from the clock at build time either: `check_gate.py` proves
freshness by rebuilding and comparing bytes, so a clock-derived timestamp would make
every rebuild differ and the `fresh` check could never pass.

So the values live in a committed sidecar, `data/<provider>/document-metadata.json`:

- `build()` reads the sidecar, which keeps it pure — the same inputs reproduce the
  same bytes, on any machine, on any day.
- only the writing path (`stamp()`, called from each regenerator's `main()`) moves
  them: if the freshly built document differs from the committed one in anything
  other than these three fields, it bumps the patch version and stamps both dates,
  then rebuilds and writes.

Adding a requirement, refreshing a vendor source or re-assessing a service is a
content change and moves the version. Re-running a script with no change is not, so
it does not. The two dates mean what OSCAL says they mean: `published` is when this
revision was first produced, `last-modified` when it last changed.
"""

import json
from datetime import datetime, timezone
from pathlib import Path

# OSCAL dateTimeWithTimezone, at the precision a regeneration actually has.
FORMAT = "%Y-%m-%dT%H:%M:%S+00:00"


def now() -> str:
    return datetime.now(timezone.utc).strftime(FORMAT)


def load(path: Path, default_date: str, default_version: str) -> dict[str, str]:
    """The committed metadata, or a seed built from the scaffold's own defaults."""
    if path.exists():
        meta = json.loads(path.read_text())
    else:
        meta = {
            "published": f"{default_date}T00:00:00+00:00",
            "last-modified": f"{default_date}T00:00:00+00:00",
            "version": default_version,
        }
    return {k: meta[k] for k in ("published", "last-modified", "version")}


def save(path: Path, meta: dict[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "_comment": (
                    "Document metadata for the generated catalogue. build() reads "
                    "this, so regeneration stays byte-identical; the regenerator "
                    "bumps version and moves the dates when the content changes. "
                    "Do not hand-edit unless you mean to rewrite those claims."
                ),
                **meta,
            },
            indent=2,
        )
        + "\n"
    )


def bump(version: str) -> str:
    """0.2.0 -> 0.2.1. A content change is a patch; anything unparseable restarts."""
    parts = version.split(".")
    if len(parts) == 3 and all(p.isdigit() for p in parts):
        return f"{parts[0]}.{parts[1]}.{int(parts[2]) + 1}"
    return "0.0.1"


def _blank(doc: dict) -> dict:
    """A copy with the three metadata fields neutralised, for content comparison."""
    copy = json.loads(json.dumps(doc))
    md = copy["component-definition"]["metadata"]
    for key in ("published", "last-modified", "version"):
        md[key] = ""
    return copy


def content_differs(built: dict, committed: dict) -> bool:
    """True when the documents differ in anything but the three metadata fields."""
    return _blank(built) != _blank(committed)


def stamp(out_path: Path, meta_path: Path, rebuild, default_date: str,
          default_version: str) -> dict:
    """Build, stamp if the content changed, and write. Returns the document.

    `rebuild` is a zero-argument callable producing the document; it is called twice
    only when a stamp is needed, so the sidecar is read by the second build.
    """
    doc = rebuild()
    committed = json.loads(out_path.read_text()) if out_path.exists() else None
    if committed is None or content_differs(doc, committed):
        meta = load(meta_path, default_date, default_version)
        meta = {
            "published": now(),
            "last-modified": now(),
            "version": bump(meta["version"]),
        }
        save(meta_path, meta)
        doc = rebuild()
        print(f"stamped {meta['version']} ({meta['last-modified']})")
    out_path.write_text(json.dumps(doc, indent=2) + "\n")
    return doc
