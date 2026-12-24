#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Checks that the API's page (docs/api.md) shows every operation of the REST API (CI's job `rust-checks`).

The page lists the operations of `docs/_data/openapi.json` by their first tag, in the order of
`docs/_data/api_tags.yml`. An operation without a tag, or with one that file does not name, would be missing from the
page without a word; a tag named there that no operation has would leave an empty table. Each tag needs a title and a
text, and is named once.

    python3 scripts/api-tags.py
"""

import json
import pathlib
import re
import sys

DATA = pathlib.Path(__file__).resolve().parent.parent / "docs" / "_data"
METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}


def listed():
    """The entries of api_tags.yml – flat, so that this needs no YAML parser."""
    entries = []
    for line in (DATA / "api_tags.yml").read_text(encoding="utf-8").splitlines():
        if m := re.fullmatch(r"(- |  )(tag|title|text): (.+)", line):
            if m[1] == "- ":
                entries.append({})
            entries[-1][m[2]] = m[3]
        elif line and not line.startswith("#"):
            sys.exit(f"docs/_data/api_tags.yml: cannot read “{line}”")
    return entries


def main():
    problems, used, count = [], {}, 0
    for path, item in json.loads((DATA / "openapi.json").read_text(encoding="utf-8"))["paths"].items():
        for method, operation in item.items():
            if method not in METHODS:
                continue
            count += 1
            if tags := operation.get("tags"):
                used.setdefault(tags[0], []).append(f"{method.upper()} {path}")
            else:
                problems.append(f"{method.upper()} {path} has no tag")
    entries = listed()
    names = [entry.get("tag") for entry in entries]
    for entry in entries:
        if missing := {"tag", "title", "text"} - entry.keys():
            problems.append(f"docs/_data/api_tags.yml: {entry} has no {', '.join(sorted(missing))}")
    for name in dict.fromkeys(names):
        if names.count(name) > 1:
            problems.append(f"docs/_data/api_tags.yml names the tag “{name}” twice")
        if name not in used:
            problems.append(f"docs/_data/api_tags.yml names the tag “{name}”, which no operation has")
    for name, operations in used.items():
        if name not in names:
            problems.append(f"docs/_data/api_tags.yml lacks the tag “{name}” ({len(operations)}: {operations[0]} …)")
    if problems:
        print("\n".join(problems))
        sys.exit(f"{len(problems)} problem(s): docs/api.md would not show the whole API")
    print(f"{count} operations with {len(used)} tags, all on the API's page")


if __name__ == "__main__":
    main()
