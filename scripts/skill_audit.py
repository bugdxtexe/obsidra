#!/usr/bin/env python3
"""Canonical skill audit for Obsidra's skills/ library.

Modeled on Decepticon's docs/skill-schema.md discipline (required
frontmatter, unique names, CI-failing audit), adapted to Obsidra's actual
frontmatter format, as used by e.g. skills/finding-report-writing/SKILL.md:

    ---
    name: finding-report-writing
    category: methodology
    description: Per-finding report contract ...
    depends_on: [triage-validity, evidence-templates]
    ---

Python 3 standard library only (no PyYAML): the leading ``---`` block is
parsed by hand, supporting ``key: value`` scalars (plain or quoted),
inline lists (``[a, b]``), block lists (``- item`` lines), block scalars
(``>`` / ``|`` and variants), and one level of indented nested keys
(e.g. a ``metadata:`` mapping, whose keys are NOT top-level keys).

Checks
------
Errors (exit 1 iff at least one error is found):

  missing_skill_md        a skills/<slug>/ directory without SKILL.md
  missing_frontmatter     SKILL.md does not start with a --- block
  unparseable_frontmatter --- block is unclosed, has a malformed top-level
                          line, a duplicate top-level key, or is not UTF-8
  missing_name            `name` absent or empty
  duplicate_name          `name` used by more than one skill
  name_slug_mismatch      `name` != the directory slug
  missing_description     `description` absent or empty
  broken_depends_on       a `depends_on` entry (list or scalar) that does
                          not reference an existing skill name
  self_dependency         a skill that depends on itself

Warnings (never affect the exit code):

  missing_category        `category` absent or empty
  rare_category           category value used by <= 2 skills in the corpus
                          (observed categories are tallied; a rare value
                          within edit distance 2 of a frequent category is
                          called out as a possible typo)
  short_description       `description` shorter than 40 characters

Usage:
    python3 scripts/skill_audit.py [--json] [skills_dir]

Exit code is 1 iff errors > 0, otherwise 0.
"""

import argparse
import json
import os
import re
import sys
from collections import Counter, defaultdict

SHORT_DESCRIPTION_MIN = 40
RARE_CATEGORY_MAX = 2
TYPO_EDIT_DISTANCE = 2

KEY_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*):(?:[ \t]+(.*))?$")
BLOCK_SCALAR_STYLES = {">", ">-", ">+", "|", "|-", "|+"}


# --------------------------------------------------------------------------
# Minimal YAML-subset frontmatter parser
# --------------------------------------------------------------------------

def unquote(value):
    """Strip one layer of surrounding single/double quotes, if present."""
    value = value.strip()
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        # Double-quoted YAML scalars process backslash escapes; JSON string
        # syntax covers the escapes that occur in practice. Fall back to a
        # plain strip when the content is not valid JSON.
        try:
            return json.loads(value)
        except Exception:
            return value[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    if len(value) >= 2 and value[0] == "'" and value[-1] == "'":
        return value[1:-1].replace("''", "'")
    return value


def split_inline_list(inner):
    """Split the inside of ``[a, b, "c, d"]`` on commas outside quotes."""
    items = []
    current = []
    quote = None
    i = 0
    while i < len(inner):
        ch = inner[i]
        if quote == '"':
            current.append(ch)
            if ch == "\\" and i + 1 < len(inner):
                current.append(inner[i + 1])
                i += 2
                continue
            if ch == '"':
                quote = None
        elif quote == "'":
            current.append(ch)
            if ch == "'":
                quote = None
        elif ch in "\"'":
            quote = ch
            current.append(ch)
        elif ch == ",":
            items.append("".join(current).strip())
            current = []
        else:
            current.append(ch)
        i += 1
    tail = "".join(current).strip()
    if tail:
        items.append(tail)
    return [unquote(item) for item in items]


def parse_scalar_or_list(raw):
    """Parse an inline value: ``[a, b]`` -> list, quoted -> unquoted str."""
    raw = raw.strip()
    if raw.startswith("["):
        if not raw.endswith("]"):
            raise ValueError("inline list is not closed: %r" % raw)
        inner = raw[1:-1].strip()
        if not inner:
            return []
        return split_inline_list(inner)
    if raw in ("", "~", "null", "Null", "NULL"):
        return ""
    return unquote(raw)


def parse_frontmatter(text):
    """Parse the leading --- block of ``text``.

    Returns ``(data, error, details)`` where ``data`` maps top-level keys
    to str or list-of-str values (``{}`` when there is no usable block),
    ``error`` is None, ``"missing_frontmatter"``, or
    ``"unparseable_frontmatter"``, and ``details`` lists human-readable
    reasons for an unparseable block.
    """
    # Strip a UTF-8 BOM if present; tolerate CRLF via splitlines().
    if text.startswith("\ufeff"):
        text = text[1:]
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, "missing_frontmatter", []
    closing = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() in ("---", "..."):
            closing = idx
            break
    if closing is None:
        return {}, "unparseable_frontmatter", ["frontmatter block is not closed"]

    data = {}
    problems = []
    current_key = None
    block_style = None  # ">" / "|" while collecting a block scalar
    block_lines = []

    def flush_block():
        nonlocal block_style, block_lines, current_key
        if block_style is not None and current_key is not None:
            if block_style.startswith(">"):
                joined = " ".join(
                    part for part in (ln.strip() for ln in block_lines) if part
                )
            else:
                joined = "\n".join(block_lines).strip("\n")
            data[current_key] = joined.strip()
        block_style = None
        block_lines = []

    for raw_line in lines[1:closing]:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indented = raw_line[0] in " \t"

        if block_style is not None:
            if indented or not KEY_RE.match(raw_line):
                block_lines.append(raw_line)
                continue
            flush_block()
            # fall through: this line starts a new top-level key

        if indented:
            # Nested content under the current key: a "- item" list entry
            # appends to that key; anything else (e.g. metadata sub-keys)
            # is nested and deliberately not a top-level key.
            if stripped == "-" or stripped.startswith("- "):
                item = unquote(stripped[1:].strip())
                existing = data.get(current_key)
                if isinstance(existing, list):
                    existing.append(item)
                elif existing in (None, ""):
                    data[current_key] = [item]
                elif isinstance(existing, str):
                    data[current_key] = [existing, item]
                else:
                    problems.append("%s: list item under scalar key %r"
                                    % (raw_line, current_key))
            continue

        if stripped == "-" or stripped.startswith("- "):
            # Block list item at column 0 under the current key.
            item = unquote(stripped[1:].strip())
            existing = data.get(current_key)
            if isinstance(existing, list):
                existing.append(item)
            elif existing in (None, ""):
                data[current_key] = [item]
            elif isinstance(existing, str):
                data[current_key] = [existing, item]
            continue

        match = KEY_RE.match(raw_line)
        if not match:
            # Plain-scalar continuation line (YAML folds these).
            if current_key is not None and isinstance(data.get(current_key), str):
                data[current_key] = (data[current_key] + " " + stripped).strip()
                continue
            problems.append("malformed frontmatter line: %r" % raw_line)
            continue

        key = match.group(1)
        raw_value = (match.group(2) or "").strip()
        if key in data:
            problems.append("duplicate top-level key %r" % key)
            current_key = key
            continue
        current_key = key
        if raw_value in BLOCK_SCALAR_STYLES:
            block_style = raw_value
            block_lines = []
            data[key] = ""  # replaced by flush_block()
        else:
            try:
                data[key] = parse_scalar_or_list(raw_value)
            except ValueError as exc:
                problems.append(str(exc))
                data[key] = raw_value

    flush_block()
    if problems:
        return data, "unparseable_frontmatter", problems
    return data, None, []


# --------------------------------------------------------------------------
# Normalisation helpers
# --------------------------------------------------------------------------

def as_scalar(value):
    """Coerce a parsed value to a scalar string for name/description/etc."""
    if value is None:
        return ""
    if isinstance(value, list):
        return ", ".join(str(v) for v in value)
    return str(value).strip()


def as_list(value):
    """Coerce a parsed value to a list of entries (for depends_on)."""
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v).strip() for v in value]
    text = str(value).strip()
    if not text:
        return []
    # A block scalar used for depends_on folds to a space/comma joined
    # string; split it back into entries.
    if any(ch.isspace() for ch in text) or "," in text:
        parts = re.split(r"[\s,]+", text)
        return [unquote(p) for p in parts if p.strip()]
    return [text]


def edit_distance(a, b):
    """Levenshtein distance (small strings only)."""
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                           prev[j - 1] + (0 if ca == cb else 1)))
        prev = cur
    return prev[-1]


# --------------------------------------------------------------------------
# Audit
# --------------------------------------------------------------------------

def audit(skills_dir):
    """Audit ``skills_dir``; return (errors, warnings) as (rule, path, msg)."""
    errors = []
    warnings = []

    def rel(slug):
        return os.path.join("skills", slug, "SKILL.md")

    if not os.path.isdir(skills_dir):
        return [("missing_skills_dir", skills_dir,
                 "skills directory does not exist or is not a directory")], []

    slugs = sorted(
        name for name in os.listdir(skills_dir)
        if os.path.isdir(os.path.join(skills_dir, name))
    )

    # First pass: read/parse every skill and collect names.
    parsed = {}  # slug -> frontmatter dict ({} if unusable)
    names = {}   # name -> [slugs]
    for slug in slugs:
        path = os.path.join(skills_dir, slug, "SKILL.md")
        display = rel(slug)
        if not os.path.isfile(path):
            errors.append(("missing_skill_md", display,
                           "directory skills/%s has no SKILL.md" % slug))
            parsed[slug] = None
            continue
        try:
            with open(path, "r", encoding="utf-8-sig") as fh:
                text = fh.read()
        except (UnicodeDecodeError, OSError) as exc:
            errors.append(("unparseable_frontmatter", display,
                           "cannot read as UTF-8: %s" % exc))
            parsed[slug] = None
            continue
        data, problem, details = parse_frontmatter(text)
        if problem == "missing_frontmatter":
            errors.append(("missing_frontmatter", display,
                           "no leading --- frontmatter block"))
            parsed[slug] = None
            continue
        if problem == "unparseable_frontmatter":
            for detail in details:
                errors.append(("unparseable_frontmatter", display, detail))
            parsed[slug] = None
            continue
        parsed[slug] = data
        name = as_scalar(data.get("name"))
        if name:
            names.setdefault(name, []).append(slug)

    # Category tally over parseable skills (for rare/typo warnings).
    category_counts = Counter()
    for slug in slugs:
        data = parsed.get(slug)
        if data is None:
            continue
        category = as_scalar(data.get("category"))
        if category:
            category_counts[category] += 1
    frequent = {c for c, n in category_counts.items() if n > RARE_CATEGORY_MAX}

    # Second pass: per-skill checks.
    for slug in slugs:
        display = rel(slug)
        data = parsed.get(slug)
        if data is None:
            continue  # structural error already recorded

        name = as_scalar(data.get("name"))
        if not name:
            errors.append(("missing_name", display,
                           "`name` is absent or empty"))
        else:
            if len(names.get(name, [])) > 1:
                others = ", ".join(sorted(
                    s for s in names[name] if s != slug))
                errors.append(("duplicate_name", display,
                               "name %r is also used by: %s" % (name, others)))
            if name != slug:
                errors.append(("name_slug_mismatch", display,
                               "name %r != directory slug %r" % (name, slug)))

        description = as_scalar(data.get("description"))
        if not description:
            errors.append(("missing_description", display,
                           "`description` is absent or empty"))
        elif len(description) < SHORT_DESCRIPTION_MIN:
            warnings.append(("short_description", display,
                             "description is %d chars (< %d): %r"
                             % (len(description), SHORT_DESCRIPTION_MIN,
                                description)))

        for dep in as_list(data.get("depends_on")):
            if not dep:
                errors.append(("broken_depends_on", display,
                               "empty `depends_on` entry"))
            elif dep == name:
                errors.append(("self_dependency", display,
                               "skill depends on itself (%r)" % dep))
            elif dep not in names:
                errors.append(("broken_depends_on", display,
                               "depends_on %r is not an existing skill name"
                               % dep))

        category = as_scalar(data.get("category"))
        if not category:
            warnings.append(("missing_category", display,
                             "`category` is absent or empty"))
        elif category_counts[category] <= RARE_CATEGORY_MAX:
            near = sorted(c for c in frequent
                          if edit_distance(category, c) <= TYPO_EDIT_DISTANCE)
            msg = ("rare category %r (used by %d skill(s) in the corpus)"
                   % (category, category_counts[category]))
            if near:
                msg += "; possible typo of %s" % ", ".join(repr(c) for c in near)
            warnings.append(("rare_category", display, msg))

    return errors, warnings


def format_groups(items):
    """Group (rule, path, message) triples by rule, preserving order."""
    grouped = defaultdict(list)
    order = []
    for rule, path, message in items:
        if rule not in grouped:
            order.append(rule)
        grouped[rule].append((path, message))
    lines = []
    for rule in order:
        entries = grouped[rule]
        lines.append("%s (%d):" % (rule, len(entries)))
        for path, message in entries:
            lines.append("  %s: %s" % (path, message))
    return lines


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Canonical audit of Obsidra skills/<slug>/SKILL.md frontmatter.")
    parser.add_argument("--json", action="store_true",
                        help="print {\"errors\": [...], \"warnings\": [...]} as JSON")
    parser.add_argument("skills_dir", nargs="?", default=None,
                        help="skills directory (default: <repo>/skills)")
    args = parser.parse_args(argv)

    if args.skills_dir:
        skills_dir = args.skills_dir
    else:
        repo_root = os.path.dirname(
            os.path.dirname(os.path.abspath(__file__)))
        skills_dir = os.path.join(repo_root, "skills")

    errors, warnings = audit(skills_dir)

    if args.json:
        payload = {
            "errors": ["%s: [%s] %s" % (path, rule, msg)
                       for rule, path, msg in errors],
            "warnings": ["%s: [%s] %s" % (path, rule, msg)
                         for rule, path, msg in warnings],
        }
        print(json.dumps(payload, indent=2))
    else:
        out = []
        out.append("skill audit: %s" % skills_dir)
        out.append("")
        out.append("ERRORS (%d)" % len(errors))
        out.extend(format_groups(errors) or ["  (none)"])
        out.append("")
        out.append("WARNINGS (%d)" % len(warnings))
        out.extend(format_groups(warnings) or ["  (none)"])
        out.append("")
        out.append("summary: %d error(s), %d warning(s)"
                   % (len(errors), len(warnings)))
        print("\n".join(out))

    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
