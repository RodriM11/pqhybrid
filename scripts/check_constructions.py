#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Checks the construction documents (docs/DESIGN.md, sections 19.1 and 19.4).

Usage:
  python3 scripts/check_constructions.py [--pqh-info <path to pqh_info> ...] [--fix]

Every construction folder (src/kem/<name>/ or src/sig/<name>/, with a construction.def) must
have docs/constructions/kem/<name>.md or docs/constructions/sig/<name>.md, matching its type,
containing every section of docs/constructions/TEMPLATE.md, in the template's order. A document
in kem/ or sig/ without a construction of that type is reported too, except the key combiners'
document: while src/kem/key_combiners/ exists, docs/constructions/kem/key_combiners.md must
exist, with the template's sections that apply to a combiner (COMBINER_SECTIONS), in the
template's order, and no generated parts.

Each document has generated parts between markers:
  - the Algorithms section: what `pqh_info --construction <kind>/<name>` prints;
  - the byte layouts in the Encodings section: one diagram per algorithm, drawn here from what
    `pqh_info --layouts <kind>/<name>` prints.
docs/ALGORITHMS.md is generated entirely: what `pqh_info --markdown` prints.

No single build enables every algorithm (each PQ backend lacks some, docs/DESIGN.md, section 9.1),
so --pqh-info is given once per build, and what the builds print is merged algorithm by
algorithm: each algorithm comes from the first build that has it, and a build printing it
differently from an earlier one is reported. With --pqh-info, the generated parts must be up to
date; --fix rewrites them instead of failing. scripts/update_docs.py builds one pqh_info per PQ
backend and runs this script with them.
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
COMBINERS = ("kem", "key_combiners")
COMBINER_SECTIONS = ("Specification", "Overview", "Combiner", "Per-algorithm parameters",
                     "Input validation", "Security notes", "Deviations and limitations", "Testing")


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


def run_pqh_info(pqh_info, *args):
    """Runs pqh_info.

    Args:
        pqh_info: path of the pqh_info tool.
        *args: its arguments, e.g. "--construction" and a construction name.

    Returns:
        Its output, or None if it fails (no enabled algorithm uses the construction).
    """
    r = subprocess.run([pqh_info, *args], capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else None


class MergeError(Exception):
    """Two builds print the same algorithm differently."""


def table_row_name(line):
    """Name of the algorithm of a Markdown table row.

    Args:
        line: a line of pqh_info's output.

    Returns:
        The first cell of an algorithm row; None for other lines (text, a header or separator).
    """
    if not line.startswith("| ") or line.startswith("| Algorithm |"):
        return None
    return line.split("|")[1].strip()


def merge_lines(outputs, name_of):
    """Merges what several builds printed into one list of lines, algorithm by algorithm.

    Lines that name no algorithm come from the first output; an algorithm's lines come from the
    first output that has it, after the earlier outputs' lines.

    Args:
        outputs: list of lists of lines, one per build, without the builds that printed nothing.
        name_of: function giving the algorithm of a line, or None for other lines.

    Returns:
        The merged lines.

    Raises:
        MergeError: an algorithm's lines differ between two builds.
    """
    merged, seen = [], {}
    for lines in outputs:
        mine = {}
        for line in lines:
            name = name_of(line)
            if name is not None:
                mine.setdefault(name, []).append(line)
        for name, own in mine.items():
            if name in seen and seen[name] != own:
                raise MergeError(f"{name}: builds print it differently")
        new = [line for line in lines if name_of(line) is not None and name_of(line) not in seen]
        if not merged:
            merged = list(lines)
        else:
            # after the last algorithm line of its table
            at = max((i for i, line in enumerate(merged) if name_of(line) is not None),
                     default=len(merged) - 1) + 1
            merged[at:at] = new
        for name, own in mine.items():
            seen.setdefault(name, own)
    return merged


def merged_output(pqh_infos, option, name):
    """Runs every build's pqh_info for one construction and merges what they print.

    Args:
        pqh_infos: paths of the pqh_info tools, one per build.
        option: "--construction" or "--layouts".
        name: construction name, as "kem/<name>" or "sig/<name>" (a KEM and a signature
            construction may share a name).

    Returns:
        The merged output, or None if no build enables an algorithm of the construction.

    Raises:
        MergeError: an algorithm is printed differently by two builds.
    """
    outputs = [o for o in (run_pqh_info(p, option, name) for p in pqh_infos) if o is not None]
    if not outputs:
        return None
    name_of = table_row_name if option == "--construction" else lambda line: line.split("\t")[0]
    return "\n".join(merge_lines([o.rstrip("\n").split("\n") for o in outputs], name_of)) + "\n"


def split_last_cell(line):
    """Splits the last cell off a Markdown table line.

    Args:
        line: a table line ("| a | b | c |").

    Returns:
        (the line without its last cell, ending with "|"; the last cell's text, stripped).
    """
    head, _, _ = line.rstrip().rstrip("|").rpartition("|")
    return head + "|", line.rstrip().rstrip("|").rpartition("|")[2].strip()


def merge_catalogue_tables(tables):
    """Merges one catalogue section's tables, whose last column is the build's PQ backend.

    Rows are merged without that column, as merge_lines() does; the merged row's column lists
    the backend of every build that has the algorithm, in the builds' order.

    Args:
        tables: list of lists of lines, one per build with a table for the section.

    Returns:
        The merged lines.

    Raises:
        MergeError: an algorithm's other cells differ between two builds.
    """
    backends, stripped = {}, []
    for lines in tables:
        own = []
        for line in lines:
            if not line.startswith("|"):
                own.append(line)
                continue
            rest, last = split_last_cell(line)
            name = table_row_name(line)
            if name is not None and last not in backends.setdefault(name, []):
                backends[name].append(last)
            own.append(rest)
        stripped.append(own)
    out = []
    for line in merge_lines(stripped, table_row_name):
        name = table_row_name(line)
        if name is not None:
            line += f" {', '.join(backends[name])} |"
        elif line.startswith("| Algorithm |"):
            line += " PQ backend |"
        elif line.startswith("|---"):
            line += "---|"
        out.append(line)
    return out


def merged_catalogue(pqh_infos):
    """Merges what every build's `pqh_info --markdown` prints into docs/ALGORITHMS.md.

    Each section (KEMs, signatures) is merged on its own: the first build with a table for it
    gives the table, and the others add their algorithms to it. The last column, the build's PQ
    backend, lists every build that has the algorithm.

    Args:
        pqh_infos: paths of the pqh_info tools, one per build.

    Returns:
        The text of docs/ALGORITHMS.md.

    Raises:
        MergeError: a build fails, or an algorithm is printed differently by two builds.
    """
    builds = []
    for p in pqh_infos:
        out = run_pqh_info(p, "--markdown")
        if out is None:
            raise MergeError(f"{p} --markdown failed")
        # split into the text before the first section, and the sections
        parts = re.split(r"(?m)^(?=## )", out)
        builds.append((parts[0], parts[1:]))
    head, base = builds[0]
    sections_out = []
    for i, section in enumerate(base):
        candidates = [b[1][i] for b in builds if i < len(b[1])]
        tables = [c.rstrip("\n").split("\n") for c in candidates
                  if any(table_row_name(line) for line in c.split("\n"))]
        if not tables:
            sections_out.append(section)
            continue
        sections_out.append("\n".join(merge_catalogue_tables(tables)) + "\n" +
                            ("\n" if section.endswith("\n\n") else ""))
    return head + "".join(sections_out)


# --- byte-layout diagrams -------------------------------------------------------------------


def parse_layouts(output):
    """Reads the parts printed by `pqh_info --layouts`.

    Args:
        output: its output: per line, algorithm, value, pqhybrid-defined (0/1), component ("-"
            for the whole value), content and length ("min-max" for a variable-length part),
            tab-separated.

    Returns:
        {algorithm: {value: (pqhybrid_defined, [(component, content, (min, max)), ...])}}, in
        the order printed.
    """
    algs = {}
    for line in output.splitlines():
        alg, value, defined, component, content, length = line.split("\t")
        low, _, high = length.partition("-")
        parts = algs.setdefault(alg, {}).setdefault(value, (defined == "1", []))[1]
        parts.append((None if component == "-" else component, content,
                      (int(low), int(high or low))))
    return algs


def span_text(low, high):
    """Writes a length or a range of lengths.

    Args:
        low: shortest value.
        high: longest value.

    Returns:
        "low" if both are equal, else "low–high".
    """
    return f"{low}" if low == high else f"{low}–{high}"


def draw(name, values):
    """Draws one algorithm: one column per component, in wire order, one row per value. Each part
    shows its content, its length and its byte range; each row ends with the value's total. A
    value made of a single whole part spans all columns; a whole part in front of per-component
    parts (a length field) has a first column of its own, empty in the values without it. A variable-length part shows its range of
    lengths; a part after it starts at a variable offset, and its byte range is not shown.

    Args:
        name: algorithm name.
        values: {value: (pqhybrid_defined, parts)}, as from parse_layouts().

    Returns:
        The diagram, as lines of text.
    """
    columns = [c for c, _, _ in values["public key"][1] if c is not None]
    # a whole-value part in front of per-component parts (a length field) gets a column of its
    # own, first, left empty in the values that have none
    prefixed = any(len(parts) > 1 and parts[0][0] is None and all(c is not None for c, _, _ in
                                                                    parts[1:])
                   for _, parts in values.values())
    if prefixed:
        columns = [""] + columns
    rows = []  # (label, cells, total); cells is one string per column, or one spanning string
    for value, (defined, parts) in values.items():
        cells, low, high = [], 0, 0
        if prefixed and parts[0][0] is not None:
            cells.append("")
        for _, content, (part_low, part_high) in parts:
            if low != high:  # after a variable-length part
                where = "[…]"
            elif part_low != part_high:  # a variable-length part at a fixed offset
                where = f"[{low}–…]"
            else:
                where = f"[{low}–{low + part_high - 1}]"
            cells.append(f" {content}  {span_text(part_low, part_high)} B  {where}")
            low, high = low + part_low, high + part_high
        rows.append((value + (" *" if defined else ""), cells, span_text(low, high)))

    widths = [len(c) + 3 if c else 1 for c in columns]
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
        (("─ " + c + " ") if c else "").ljust(w, "─") for c, w in zip(columns, widths)) + "┐"]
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


def check_combiners_document(root, template):
    """Checks the key combiners' document (docs/DESIGN.md, section 19.1).

    Args:
        root: repository root.
        template: the sections of docs/constructions/TEMPLATE.md, in order.

    Returns:
        The list of problems found (empty if none).
    """
    path = os.path.join(root, "docs", "constructions", COMBINERS[0], COMBINERS[1] + ".md")
    rel = os.path.relpath(path, root)
    if not os.path.isfile(path):
        return [f"{rel}: missing (src/{COMBINERS[0]}/{COMBINERS[1]})"]
    with open(path, encoding="utf-8") as f:
        text = f.read()
    want = [t for t in template if t in COMBINER_SECTIONS]
    problems = []
    if sections(text) != want:
        problems.append(f"{rel}: sections {sections(text)} differ from the combiner sections of "
                        f"the template, {want}")
    for markers in (ALGORITHMS, LAYOUTS):
        if markers[0] in text or markers[1] in text:
            problems.append(f"{rel}: has generated-content markers, which it does not use")
    return problems


def check(root, pqh_infos, fix):
    """Checks (or fixes) every construction document, and docs/ALGORITHMS.md.

    Args:
        root: repository root.
        pqh_infos: paths of the pqh_info tools, one per build (a single path is accepted); None
            or empty to skip the generated parts' content.
        fix: whether to rewrite the generated parts.

    Returns:
        The list of problems found (empty if none).
    """
    problems = []
    if isinstance(pqh_infos, str):
        pqh_infos = [pqh_infos]
    with open(os.path.join(root, "docs", "constructions", "TEMPLATE.md"), encoding="utf-8") as f:
        template = sections(f.read())
    found_constructions = constructions(root)
    has_combiners = os.path.isdir(os.path.join(root, "src", *COMBINERS))
    if has_combiners:
        problems += check_combiners_document(root, template)
    for kind in KINDS:
        folder = os.path.join(root, "docs", "constructions", kind)
        if not os.path.isdir(folder):
            continue
        for doc in sorted(os.listdir(folder)):
            if has_combiners and (kind, doc) == (COMBINERS[0], COMBINERS[1] + ".md"):
                continue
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
        generated.append(("byte layouts", LAYOUTS, "--layouts"))
        new = text
        for what, markers, option in generated:
            if replace_between(new, markers, "") is None:
                problems.append(f"{rel}: missing or misplaced generated {what} markers")
                continue
            if not pqh_infos:
                continue
            try:
                output = merged_output(pqh_infos, option, f"{kind}/{name}")
            except MergeError as e:
                problems.append(f"{rel}: {e}")
                continue
            if option == "--layouts":
                content = layouts_section(output)
            else:
                content = NO_ALGORITHM if output is None else output.rstrip("\n")
            replaced = replace_between(new, markers, content)
            if replaced != new and not fix:
                problems.append(f"{rel}: generated {what} out of date "
                                f"(run python3 scripts/update_docs.py)")
            new = replaced
        if fix and new != text:
            with open(path, "w", encoding="utf-8") as f:
                f.write(new)
            print(f"updated: {rel}")
    if pqh_infos:
        problems += check_catalogue(root, pqh_infos, fix)
    return problems


def check_catalogue(root, pqh_infos, fix):
    """Checks (or rewrites) docs/ALGORITHMS.md against the builds' `pqh_info --markdown`.

    Args:
        root: repository root.
        pqh_infos: paths of the pqh_info tools, one per build.
        fix: whether to rewrite the file.

    Returns:
        The list of problems found (empty if none).
    """
    path = os.path.join(root, "docs", "ALGORITHMS.md")
    try:
        want = merged_catalogue(pqh_infos)
    except MergeError as e:
        return [f"docs/ALGORITHMS.md: {e}"]
    have = None
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as f:
            have = f.read()
    if have == want:
        return []
    if fix:
        with open(path, "w", encoding="utf-8") as f:
            f.write(want)
        print("updated: docs/ALGORITHMS.md")
        return []
    return ["docs/ALGORITHMS.md: out of date (run python3 scripts/update_docs.py)"]


def main(argv=None):
    """Command-line entry point.

    Args:
        argv: command-line arguments; None for sys.argv.

    Returns:
        0 if every document is in order, 1 otherwise.
    """
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--pqh-info", action="append", default=[],
                    help="pqh_info of one build; once per build (one per PQ backend)")
    ap.add_argument("--fix", action="store_true", help="rewrite the generated parts")
    args = ap.parse_args(argv)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    problems = check(root, args.pqh_info, args.fix)
    for p in problems:
        print(p, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
