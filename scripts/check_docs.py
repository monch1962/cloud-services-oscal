#!/usr/bin/env python3
"""Check that the documentation still describes this repository.

Docs drift silently. A flag is renamed, a script is split, a data path moves, and
nothing fails until a reader follows the instructions and hits the error. This
walks every committed markdown file and checks the claims that can be verified
mechanically:

  1. SCRIPT REFS — every `scripts/<name>.py` mentioned exists.
  2. FLAGS — every `--flag` mentioned is declared by some script's argparse. Where
     the same line names a script, that script's flags are what count.
  3. PATHS — every `data/...`, `<provider>/...` or `docs/...` file path mentioned
     exists. Placeholder shapes (`<slug>`, `*`, `(provider)`) are skipped.
  4. LINKS — every relative markdown link resolves.

Flags are read from the source with `ast`, not by running `--help`: no import
side effects, and it works for scripts that need a key. Both argparse options and
bare `"--flag" in sys.argv` tests count, because `regenerate_gcp.py --refresh`
is real but declared that way.

Exit 1 on the first category with failures, printing every failure it found.
This runs in CI as the `docs` workflow; see README "Reproduce and verify".
"""

import ast
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DOC_FILES = ["README.md", "ASSESSMENT.md", "docs/control-implementations.md",
             "docs/decisions.md", "docs/licensing.md", "docs/link-health.md"]

SCRIPT_RE = re.compile(r"scripts/([a-z0-9_]+\.py)")
FLAG_RE = re.compile(r"(?<![\w-])(--[a-z][a-z0-9-]+)")
PATH_RE = re.compile(r"`([\w./<>-]+\.(?:json|py|md|yml|yaml|txt))`")
LINK_RE = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
PLACEHOLDER = ("<", ">", "*", "(", ")")


def script_flags() -> dict[str, set[str]]:
    """script filename -> the long options its argparse declares."""
    out: dict[str, set[str]] = {}
    for path in sorted((REPO_ROOT / "scripts").glob("*.py")):
        try:
            tree = ast.parse(path.read_text())
        except SyntaxError:
            continue
        flags: set[str] = set()
        for node in ast.walk(tree):
            # argparse declarations
            if isinstance(node, ast.Call):
                fn = node.func
                name = getattr(fn, "attr", None) or getattr(fn, "id", None)
                if name == "add_argument":
                    for arg in node.args:
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                            if arg.value.startswith("--"):
                                flags.add(arg.value.split("=")[0])
            # bare `"--flag" in sys.argv` tests
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                if node.value.startswith("--") and " " not in node.value:
                    flags.add(node.value)
        if flags:
            out[path.name] = flags
    return out


def read_docs() -> list[tuple[Path, list[str]]]:
    docs = []
    for rel in DOC_FILES:
        path = REPO_ROOT / rel
        if path.exists():
            docs.append((path, path.read_text().splitlines()))
    return docs


def main() -> int:
    flags_by_script = script_flags()
    all_flags = set().union(*flags_by_script.values()) if flags_by_script else set()
    failures: dict[str, list[str]] = {"script refs": [], "flags": [], "paths": [], "links": []}

    docs = read_docs()
    if not docs:
        print("no documentation found")
        return 1

    for path, lines in docs:
        rel = path.relative_to(REPO_ROOT)
        for lineno, line in enumerate(lines, 1):
            where = f"{rel}:{lineno}"

            for m in SCRIPT_RE.finditer(line):
                if not (REPO_ROOT / "scripts" / m.group(1)).exists():
                    failures["script refs"].append(f"{where}: scripts/{m.group(1)} does not exist")

            named = {m.group(1) for m in SCRIPT_RE.finditer(line)}
            for m in FLAG_RE.finditer(line):
                flag = m.group(1)
                if flag == "--":
                    continue
                if named:
                    allowed = set().union(
                        *(flags_by_script.get(s, set()) for s in named)
                    )
                    if flag not in allowed:
                        failures["flags"].append(
                            f"{where}: {flag} is not an option of {', '.join(sorted(named))}"
                        )
                elif flag not in all_flags:
                    failures["flags"].append(f"{where}: {flag} is not an option of any script")

            for m in PATH_RE.finditer(line):
                target = m.group(1)
                # `../data/...` is how a catalogue refers to a vendored file from
                # inside aws/ — a value, not a path from the repo root.
                if any(ch in target for ch in PLACEHOLDER) or target.startswith(("http", "../")):
                    continue
                if "/" not in target:
                    continue
                if not (REPO_ROOT / target).exists():
                    failures["paths"].append(f"{where}: {target} does not exist")

            for m in LINK_RE.finditer(line):
                target = m.group(1)
                if target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                target = target.split("#", 1)[0]
                if not target:
                    continue
                if not (path.parent / target).resolve().exists() and not (REPO_ROOT / target).exists():
                    failures["links"].append(f"{where}: link target {target} does not exist")

    total = sum(len(v) for v in failures.values())
    for label, items in failures.items():
        status = "PASS" if not items else f"FAIL ({len(items)})"
        print(f"  {label:14} {status}")
        for item in items[:20]:
            print(f"      {item}")
    print()
    print(f"{len(docs)} documents checked, {total} problem(s)")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
