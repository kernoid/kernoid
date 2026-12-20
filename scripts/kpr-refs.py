#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Checks that every reference to a section of a KPR names a section the KPR has (CI's job `rust`).

A reference is written "KPR 0002, 12.1" – also "[KPR 0002](…/kpr/0002-mail-data-model.md), 12.1", lists
("KPR 0005, 11–13", "KPR 0016, 8, 9, 11 and 12"), a following KPR of the same list ("KPR 0008, 5; 0009, 6"), or an
unnumbered part by its name ("KPR 0019, Security considerations"). A number must be a numbered heading of the KPR
("## 12. Sharing and administration", "### 12.1 Shared mailboxes") – the items of a numbered list are not sections –,
a name one of its unnumbered headings; the KPR itself must exist, and so must a file a link names. "KPR 0002 12.1"
without the comma and "KPR 0002, section 12.1" are refused too, so that every reference reads alike.

Not checked: the KPRs themselves, this script (its examples), released sections of CHANGELOG.md (they cite the
numbering of their time) and the migrations (released, never edited).

    python3 scripts/kpr-refs.py
"""

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KPR_DIR = ROOT / "kpr"

NUMBERED = re.compile(r"^#{2,4} (\d+(?:\.\d+)*)\.? ")
NAMED = re.compile(r"^## ([A-Z][^\d#].*?)\s*$")


def sections():
    """Per KPR number: its numbered sections and the names of its unnumbered parts."""
    out = {}
    for path in sorted(KPR_DIR.glob("[0-9][0-9][0-9][0-9]-*.md")):
        numbers, names = set(), set()
        in_code = False
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith("```"):
                in_code = not in_code
            if in_code:
                continue
            if m := NUMBERED.match(line):
                numbers.add(m.group(1))
            elif m := NAMED.match(line):
                names.add(m.group(1))
        out[path.name[:4]] = (path.name, numbers, names)
    return out


KPRS = sections()
NAMES = sorted({n for _, _, names in KPRS.values() for n in names}, key=len, reverse=True)

# Between the parts of a reference: spaces, or a line break with the comment marker of the next line.
SEP = r"(?:[ \t]*\n[ \t]*(?:///|//!|//|#|\*|--)?[ \t]*|[ \t]+)"
NUM = r"\d{1,2}(?:\.\d{1,2})*(?!\d)(?!\.\d)"
ITEM = r"(?:" + NUM + r"|" + "|".join(re.escape(n) for n in NAMES) + r")"
JOIN = r"(?:[ \t]*[–-][ \t]*|," + SEP + r"|" + SEP + r"(?:and|or)" + SEP + r")"
LIST = ITEM + r"(?:" + JOIN + ITEM + r")*"
REF = re.compile(
    r"KPR[ -]?(?P<kpr>\d{4})(?:\]\((?P<link>[^)\s]*)\))?"
    r"(?:(?P<comma>," + SEP + r"(?P<word>section" + SEP + r")?)(?P<secs>" + LIST + r"))?"
    r"(?P<bare>[ \t]+" + NUM + r"(?![\w-]))?"
)
MORE = re.compile(r"\A;" + SEP + r"(?P<kpr>\d{4})," + SEP + r"(?P<secs>" + LIST + r")")
TOKEN = re.compile(r"(?P<num>" + NUM + r")|(?P<name>" + "|".join(re.escape(n) for n in NAMES) + r")")


def files():
    listed = subprocess.run(
        ["git", "ls-files", "-co", "--exclude-standard"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout.splitlines()
    for name in listed:
        if name == "scripts/kpr-refs.py" or name.startswith(("kpr/", "crates/kernoid-store/migrations/", "_to_delete/")):
            continue
        path = ROOT / name
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        if name == "CHANGELOG.md":
            start = text.find("## [Unreleased]")
            end = text.find("\n## [", start + 1)
            text = text[: end if end >= 0 else len(text)]
            text = "\n" * text[:start].count("\n") + text[start:] if start >= 0 else ""
        yield name, text


def check(kpr, secs):
    """The problems of the sections `secs` of KPR `kpr`."""
    if kpr not in KPRS:
        return [f"there is no KPR {kpr}"]
    _, numbers, names = KPRS[kpr]
    problems = []
    for token in TOKEN.finditer(secs or ""):
        if token.group("num") and token.group("num") not in numbers:
            problems.append(f"KPR {kpr} has no section {token.group('num')}")
        if token.group("name") and token.group("name") not in names:
            problems.append(f"KPR {kpr} has no part “{token.group('name')}”")
    return problems


def main():
    failures = 0
    count = 0
    for name, text in files():
        for m in REF.finditer(text):
            count += 1
            line = text.count("\n", 0, m.start()) + 1
            problems = check(m.group("kpr"), m.group("secs"))
            if m.group("link"):
                target = re.search(r"kpr/(\d{4}-[\w-]+\.md)", m.group("link"))
                if target and (
                    not (KPR_DIR / target.group(1)).exists() or not target.group(1).startswith(m.group("kpr"))
                ):
                    problems.append(f"the link {m.group('link')} is not KPR {m.group('kpr')}")
            if m.group("word"):
                problems.append("write “KPR nnnn, x.y”, without “section”")
            if m.group("bare") and not m.group("secs"):
                problems.append("write “KPR nnnn, x.y”, with a comma")
            rest = text[m.end() :]
            while more := MORE.match(rest):
                problems += check(more.group("kpr"), more.group("secs"))
                rest = rest[more.end() :]
            for problem in problems:
                failures += 1
                print(f"{name}:{line}: {' '.join(m.group(0).split())}: {problem}")
    if failures:
        print(f"{failures} reference(s) to sections of KPRs that do not exist", file=sys.stderr)
        sys.exit(1)
    print(f"{count} references to KPRs, all to sections that exist")


if __name__ == "__main__":
    main()
