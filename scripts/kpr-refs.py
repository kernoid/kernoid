#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Checks that every reference to a section of a KPR names a section the KPR has (CI's job `rust`).

A reference is written "KPR 0002, 12.1" – also "[KPR 0002](…/kpr/0002-mail-data-model.md), 12.1", lists
("KPR 0005, 11–13", "KPR 0016, 8, 9, 11 and 12"), a following KPR of the same list ("KPR 0008, 5; 0001, 6"), or an
unnumbered part by its name ("KPR 0019, Security considerations"). A number must be a numbered heading of the KPR
("## 12. Sharing and administration", "### 12.1 Shared mailboxes") – the items of a numbered list are not sections –,
a name one of its unnumbered headings; the KPR itself must exist, and so must a file a link names. "KPR 0002 12.1"
without the comma and "KPR 0002, section 12.1" are refused too, so that every reference reads alike.

A reference to a retired KPR or to a section that moved is refused with its new place (`scripts/kpr_moves.py` has the
table; `scripts/kpr-move.py` rewrites them all).

The KPRs are checked like everything else, and also what they say of themselves: "section 4", "sections 4 to 6",
"(4.2)". Such a number counts as another document's where the text names one just before it (an RFC, a draft, a
standard) or says "of RFC …" after it.

Not checked: these scripts (their examples), the tables of retired KPRs, released sections of CHANGELOG.md (they cite
the numbering of their time) and the migrations (released, never edited).

    python3 scripts/kpr-refs.py
"""

import re
import sys

from kpr_moves import CHAIN, KPR_DIR, KPRS, LINKED, MORE, MOVED, NUM, REF, RETIRED, TOKEN, files

OWN = re.compile(r"\b[Ss]ections?\s+(?P<secs>" + NUM + r"(?:(?:\s*[–-]\s*|,\s+|\s+(?:and|or|to)\s+)" + NUM + r")*)(?P<after>\s+of\s+(?:RFC|the draft))?")
BRACKETS = re.compile(r"\((?P<secs>\d{1,2}\.\d{1,2}(?:(?:, |–| and | to )\d{1,2}\.\d{1,2})*)\)")
# Another document named shortly before a number, within the same sentence.
OTHER = re.compile(r"(?:RFC \d+|\bdraft\b|draft-[\w-]+|-\d\d\b|\bTS \d|ISO/IEC|OpenID|APPNOTE|WebAuthn|standard's|SAML)[^.;]*$")


def place(kpr, section):
    """What to say about a section that moved, or None."""
    if to := MOVED.get(kpr, {}).get(section):
        return f"section {section} of KPR {kpr} is now KPR {to[0]}, {to[1]}"
    return None


def check(kpr, secs):
    """The problems of the sections `secs` of KPR `kpr`."""
    if kpr not in KPRS:
        return [f"there is no KPR {kpr}"]
    _, numbers, names = KPRS[kpr]
    problems = []
    for token in TOKEN.finditer(secs or ""):
        number, name = token.group("num"), token.group("name")
        if number and (moved := place(kpr, number)):
            problems.append(moved)
        elif kpr in RETIRED:
            problems.append(f"KPR {kpr} is retired, its text is in KPR {RETIRED[kpr]}")
        elif number and number not in numbers:
            problems.append(f"KPR {kpr} has no section {number}")
        elif name and name not in names:
            problems.append(f"KPR {kpr} has no part “{name}”")
    if not secs and kpr in RETIRED:
        problems.append(f"KPR {kpr} is retired, its text is in KPR {RETIRED[kpr]}")
    return problems


def references(text):
    """Every reference to a KPR in `text`: (where, as written, its problems)."""
    for m in REF.finditer(text):
        problems = check(m.group("kpr"), m.group("secs"))
        if m.group("link") and (target := LINKED.search(m.group("link"))):
            file = target.group(0).removeprefix("kpr/")
            if not (KPR_DIR / file).exists() or target.group(1) != m.group("kpr"):
                problems.append(f"the link {m.group('link')} is not KPR {m.group('kpr')}")
        if m.group("word"):
            problems.append("write “KPR nnnn, x.y”, without “section”")
        if m.group("bare") and not m.group("secs"):
            problems.append("write “KPR nnnn, x.y”, with a comma")
        end = m.end()
        while more := MORE.match(text, end):
            problems += check(more.group("kpr"), more.group("secs"))
            end = more.end()
        if not m.group("secs") and not m.group("bare"):
            while more := CHAIN.match(text, end):
                problems += check(more.group("kpr"), None)
                end = more.end()
        yield m.start(), " ".join(m.group(0).split()), problems


def own(kpr, text):
    """What a KPR says of its own sections."""
    _, numbers, _ = KPRS[kpr]
    code = [(m.start(), m.end()) for m in re.finditer(r"^```.*?^```", text, re.M | re.S)]
    for pattern in (OWN, BRACKETS):
        for m in pattern.finditer(text):
            if any(a <= m.start() < b for a, b in code) or OTHER.search(text[max(0, m.start() - 160) : m.start()]):
                continue
            if m.groupdict().get("after"):
                continue
            problems = []
            for number in re.findall(NUM, m.group("secs")):
                if moved := place(kpr, number):
                    problems.append(moved)
                elif number not in numbers:
                    problems.append(f"this KPR has no section {number}")
            yield m.start(), " ".join(m.group(0).split()), problems


def main():
    failures = count = 0

    def report(name, text, found):
        nonlocal failures, count
        for at, written, problems in found:
            count += 1
            for problem in dict.fromkeys(problems):
                failures += 1
                print(f"{name}:{text.count(chr(10), 0, at) + 1}: {written}: {problem}")

    for name, text, start, end in files():
        part = "\n" * text.count("\n", 0, start) + text[start:end]
        report(name, part, references(part))
    for path in sorted(KPR_DIR.glob("*.md")):
        text = path.read_text(encoding="utf-8")
        kpr = path.name[:4]
        if kpr in RETIRED:
            continue
        report(f"kpr/{path.name}", text, references(text))
        if kpr in KPRS:
            report(f"kpr/{path.name}", text, own(kpr, text))
    if failures:
        print(f"{failures} reference(s) to sections of KPRs that do not exist or moved", file=sys.stderr)
        sys.exit(1)
    print(f"{count} references to KPRs, all to sections that exist")


if __name__ == "__main__":
    main()
