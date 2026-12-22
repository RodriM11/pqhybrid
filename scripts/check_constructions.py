#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Checks the construction documents (docs/DESIGN.md, sections 19.1 and 19.4).

Usage:
  python3 scripts/check_constructions.py [--pqh-info <path to pqh_info>] [--fix]

Every construction folder (src/kem/<name>/ or src/sig/<name>/, with a construction.def) must
have docs/constructions/kem/<name>.md or docs/constructions/sig/<name>.md, matching its type,
containing every section of docs/constructions/TEMPLATE.md, in the template's order. A document
in kem/ or sig/ without a construction of that type is reported too.

Each document has generated parts between markers:
  - the Algorithms section: what `pqh_info --construction <name>` prints;
  - for a KEM construction, the byte layouts in the Encodings section: one diagram per
    algorithm, drawn here from what `pqh_info --layouts <name>` prints.
With --pqh-info (a build with every algorithm enabled), they must be up to date; --fix rewrites
them instead of failing.
"""

import argparse
import os
import re
import subprocess
import sys

KINDS = ("kem", "sig")
ALGORITHMS = ("<!-- BEGIN GENERATED ALGORITHMS -->", "<!-- END GENERATED ALGORITHMS -->")
LAYOUTS = ("<!-- BEGIN GENERATED LAYOUTS -->", "<!-- END GENERATED LAYOUTS -->")
NO_ALGORITHM = "No algorithm of this construction is enabled."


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


def run_pqh_info(pqh_info, option, name):
    """Runs pqh_info for one construction.

    Args:
        pqh_info: path of the pqh_info tool.
        option: "--construction" or "--layouts".
        name: construction name.

    Returns:
        Its output, or None if no enabled algorithm uses the construction.
    """
    r = subprocess.run([pqh_info, option, name], capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else None


# --- byte-layout diagrams -------------------------------------------------------------------


def parse_layouts(output):
    """Reads the parts printed by `pqh_info --layouts`.

    Args:
        output: its output: per line, algorithm, value, pqhybrid-defined (0/1), component ("-"
            for the whole value), content and length, tab-separated.

    Returns:
        {algorithm: {value: (pqhybrid_defined, [(component, content, length), ...])}}, in the
        order printed.
    """
    algs = {}
    for line in output.splitlines():
        alg, value, defined, component, content, length = line.split("\t")
        parts = algs.setdefault(alg, {}).setdefault(value, (defined == "1", []))[1]
        parts.append((None if component == "-" else component, content, int(length)))
    return algs


def draw(name, values):
    """Draws one algorithm: one column per component, in wire order, one row per value. Each part
    shows its content, its length and its byte range; each row ends with the value's total. A
    value made of a single whole part spans all columns.

    Args:
        name: algorithm name.
        values: {value: (pqhybrid_defined, parts)}, as from parse_layouts().

    Returns:
        The diagram, as lines of text.
    """
    columns = [c for c, _, _ in values["public key"][1] if c is not None]
    rows = []  # (label, cells, total); cells is one string per column, or one spanning string
    for value, (defined, parts) in values.items():
        cells, offset = [], 0
        for _, content, length in parts:
            cells.append(f" {content}  {length} B  [{offset}–{offset + length - 1}]")
            offset += length
        rows.append((value + (" *" if defined else ""), cells, offset))

    widths = [len(c) + 3 for c in columns]
    for _, cells, _ in rows:
        if len(cells) == len(columns):
            widths = [max(w, len(cell) + 2) for w, cell in zip(widths, cells)]
    for _, cells, _ in rows:  # widen the last column if a spanning cell does not fit
        span = sum(widths) + len(widths) - 1
        if len(cells) == 1 < len(columns) and len(cells[0]) + 2 > span:
            widths[-1] += len(cells[0]) + 2 - span
    span = sum(widths) + len(widths) - 1
    label_width = max(len(label) for label, _, _ in rows) + 2

    lines = [name, " " * label_width + "┌" + "┬".join(
        ("─ " + c + " ").ljust(w, "─") for c, w in zip(columns, widths)) + "┐"]
    for label, cells, total in rows:
        if len(cells) == len(columns):
            body = "│".join(cell.ljust(w) for cell, w in zip(cells, widths))
        else:
            body = cells[0].ljust(span)
        lines.append(f"{label.ljust(label_width)}│{body}│ = {total} B")
    lines.append(" " * label_width + "└" + "┴".join("─" * w for w in widths) + "┘")
    return lines


def layouts_section(output):
    """Builds the generated layouts text of a construction document.

    Args:
        output: what `pqh_info --layouts` printed, or None if no algorithm is enabled.

    Returns:
        The Markdown text between the layout markers.
    """
    if output is None:
        return NO_ALGORITHM
    algs = parse_layouts(output)
    lines = []
    for name, values in algs.items():
        if lines:
            lines.append("")
        lines += draw(name, values)
    if any(defined for values in algs.values() for defined, _ in values.values()):
        lines.append("* pqhybrid-defined")
    return "```text\n" + "\n".join(lines) + "\n```"


# --- documents ------------------------------------------------------------------------------


def replace_between(text, markers, content):
    """Replaces the text between a pair of markers.

    Args:
        text: the document.
        markers: (begin, end) marker lines.
        content: the new text between them.

    Returns:
        The new document, or None if the markers are missing, repeated or out of order.
    """
    begin, end = markers
    if text.count(begin) != 1 or text.count(end) != 1 or text.index(begin) > text.index(end):
        return None
    head, rest = text.split(begin, 1)
    _, tail = rest.split(end, 1)
    return f"{head}{begin}\n{content}\n{end}{tail}"


def check(root, pqh_info, fix):
    """Checks (or fixes) every construction document.

    Args:
        root: repository root.
        pqh_info: path of the pqh_info tool, or None to skip the generated parts' content.
        fix: whether to rewrite the generated parts.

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
        if sections(text) != template:
            problems.append(f"{rel}: sections {sections(text)} differ from the template's "
                            f"{template}")
        generated = [("Algorithms section", ALGORITHMS, "--construction")]
        if kind == "kem":
            generated.append(("byte layouts", LAYOUTS, "--layouts"))
        new = text
        for what, markers, option in generated:
            if replace_between(new, markers, "") is None:
                problems.append(f"{rel}: missing or misplaced generated {what} markers")
                continue
            if pqh_info is None:
                continue
            output = run_pqh_info(pqh_info, option, name)
            if option == "--layouts":
                content = layouts_section(output)
            else:
                content = NO_ALGORITHM if output is None else output.rstrip("\n")
            replaced = replace_between(new, markers, content)
            if replaced != new and not fix:
                problems.append(f"{rel}: generated {what} out of date "
                                f"(run with --pqh-info <pqh_info> --fix)")
            new = replaced
        if fix and new != text:
            with open(path, "w", encoding="utf-8") as f:
                f.write(new)
            print(f"updated: {rel}")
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
    ap.add_argument("--fix", action="store_true", help="rewrite the generated parts")
    args = ap.parse_args(argv)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    problems = check(root, args.pqh_info, args.fix)
    for p in problems:
        print(p, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
