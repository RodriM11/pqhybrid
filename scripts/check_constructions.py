#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Checks the construction documents (docs/DESIGN.md, sections 19.1 and 19.4).

Usage:
  python3 scripts/check_constructions.py [--pqh-info <path to pqh_info>] [--fix]

Every construction folder (src/kem/<name>/ or src/sig/<name>/, with a construction.def) must
have docs/constructions/kem/<name>.md or docs/constructions/sig/<name>.md, matching its type,
containing every section of docs/constructions/TEMPLATE.md, in the template's order, and the
generated Algorithms markers. A document in kem/ or sig/ without a construction of that type is
reported too. With --pqh-info, the text between the
markers must be what `pqh_info --construction <name>` prints for a build with every algorithm
enabled; --fix rewrites it instead of failing.
"""

import argparse
import os
import re
import subprocess
import sys

KINDS = ("kem", "sig")
BEGIN = "<!-- BEGIN GENERATED ALGORITHMS -->"
END = "<!-- END GENERATED ALGORITHMS -->"


def sections(text):
    """Lists the level-2 headings of a Markdown document.

    Args:
        text: the document.

    Returns:
        The heading titles, in order.
    """
    return [m.group(1).strip() for m in re.finditer(r"^## (.+)$", text, re.M)]


def constructions(root):
    """Finds the construction folders.

    Args:
        root: repository root.

    Returns:
        (type, name) pairs, type "kem" or "sig", sorted.
    """
    out = []
    for kind in KINDS:
        base = os.path.join(root, "src", kind)
        if not os.path.isdir(base):
            continue
        for name in sorted(os.listdir(base)):
            if os.path.isfile(os.path.join(base, name, "construction.def")):
                out.append((kind, name))
    return sorted(out)


def generated(pqh_info, name):
    """Runs pqh_info for one construction.

    Args:
        pqh_info: path of the pqh_info tool.
        name: construction name.

    Returns:
        Its Algorithms section text, or a note if no enabled algorithm uses the construction.
    """
    r = subprocess.run([pqh_info, "--construction", name], capture_output=True, text=True)
    if r.returncode == 0:
        return r.stdout.rstrip("\n")
    return "No algorithm of this construction is enabled."


def check(root, pqh_info, fix):
    """Checks (or fixes) every construction document.

    Args:
        root: repository root.
        pqh_info: path of the pqh_info tool, or None to skip the generated sections.
        fix: whether to rewrite the generated sections.

    Returns:
        The list of problems found (empty if none).
    """
    problems = []
    with open(os.path.join(root, "docs", "constructions", "TEMPLATE.md"), encoding="utf-8") as f:
        template = sections(f.read())
    found_constructions = constructions(root)
    for kind in KINDS:
        folder = os.path.join(root, "docs", "constructions", kind)
        if not os.path.isdir(folder):
            continue
        for doc in sorted(os.listdir(folder)):
            if doc.endswith(".md") and (kind, doc[:-3]) not in found_constructions:
                problems.append(f"docs/constructions/{kind}/{doc}: no construction "
                                f"src/{kind}/{doc[:-3]}")
    for kind, name in found_constructions:
        path = os.path.join(root, "docs", "constructions", kind, f"{name}.md")
        rel = os.path.relpath(path, root)
        if not os.path.isfile(path):
            problems.append(f"{rel}: missing (construction src/{kind}/{name})")
            continue
        with open(path, encoding="utf-8") as f:
            text = f.read()
        found = sections(text)
        if found != template:
            problems.append(f"{rel}: sections {found} differ from the template's {template}")
        if text.count(BEGIN) != 1 or text.count(END) != 1 or text.index(BEGIN) > text.index(END):
            problems.append(f"{rel}: missing or misplaced generated Algorithms markers")
            continue
        if pqh_info is None:
            continue
        head, rest = text.split(BEGIN, 1)
        _, tail = rest.split(END, 1)
        new = f"{head}{BEGIN}\n{generated(pqh_info, name)}\n{END}{tail}"
        if new != text:
            if fix:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(new)
                print(f"updated: {rel}")
            else:
                problems.append(f"{rel}: generated Algorithms section out of date "
                                f"(run with --pqh-info <pqh_info> --fix)")
    return problems


def main(argv=None):
    """Command-line entry point.

    Args:
        argv: command-line arguments; None for sys.argv.

    Returns:
        0 if every document is in order, 1 otherwise.
    """
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--pqh-info", help="pqh_info built with every algorithm enabled")
    ap.add_argument("--fix", action="store_true", help="rewrite the generated sections")
    args = ap.parse_args(argv)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    problems = check(root, args.pqh_info, args.fix)
    for p in problems:
        print(p, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
