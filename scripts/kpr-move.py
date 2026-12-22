#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Rewrites every reference to a section of a KPR that moved, and to a retired KPR, to its new place – in code, docs,
web, kit, operator and nix. The table is `scripts/kpr_moves.py`; what a reference looks like is what `kpr-refs.py`
checks. Only numbers and links change, so comments keep their line breaks:

    KPR 0010, 4 and 5                     → KPR 0012, 14 and 15
    [KPR 0009](…/kpr/0009-….md), 5        → [KPR 0008](…/kpr/0008-….md), 11
    KPR 0001, 7.1 and 7.2                 → KPR 0003, 11 and KPR 0023, 1

What it cannot decide is left as it is and listed: a range whose ends moved to different KPRs, an unnumbered part of a
retired KPR ("KPR 0010, Open questions"), a list across a line break that has to be split. References that are right but
worth a look are listed too: the same KPR twice in a row, a retired KPR cited as a whole whose text went to more than
one KPR, a line that became longer than 120 characters.

Running it again changes nothing. Not touched: the KPRs, released sections of CHANGELOG.md, released migrations, and
docs/_data/crate_map.json (run scripts/crate-map.py).

    python3 scripts/kpr-move.py            rewrite
    python3 scripts/kpr-move.py --check    change nothing; fail if there is something to rewrite or to decide
"""

import re
import sys

from kpr_moves import CHAIN, KPRS, LINKED, MORE, MOVED, REF, RETIRED, ROOT, TOKEN, files

GENERATED = ("docs/_data/crate_map.json",)
LONGEST = 120
# Retired KPRs whose text went to more than one.
SPLIT = {kpr for kpr in RETIRED if len({to for to, _ in MOVED[kpr].values()}) > 1}


class Undecided(Exception):
    pass


def retarget(kpr, secs):
    """The new place of `secs` of `kpr`: a list of (KPR, sections as written) – one, unless the list has to be split."""
    tokens = list(TOKEN.finditer(secs))
    places = []
    for token in tokens:
        number = token.group("num")
        if number and (to := MOVED.get(kpr, {}).get(number)):
            places.append(to)
        elif kpr in RETIRED:
            raise Undecided(f"KPR {kpr} is retired and “{token.group(0)}” has no new place")
        else:
            places.append((kpr, token.group(0)))
    joins = [secs[a.end() : b.start()] for a, b in zip(tokens, tokens[1:])]
    if all(to == kpr for to, _ in places):
        return [(kpr, secs)]
    for join, a, b in zip(joins, places, places[1:]):
        if join.strip() in ("–", "-") and (a[0] != b[0] or numbers(a[1]) >= numbers(b[1])):
            raise Undecided("the ends of the range moved apart")
    out = [[places[0][0], places[0][1]]]
    for join, (to, section) in zip(joins, places[1:]):
        if to == out[-1][0]:
            # Two old sections may have become one.
            if section != out[-1][1].split()[-1].split("–")[-1]:
                out[-1][1] += join + section
        elif "\n" in secs:
            raise Undecided("the list has to be split across a line break")
        else:
            out.append([to, section])
    return [tuple(part) for part in out]


def numbers(section):
    return tuple(int(n) for n in section.split(".")) if section[0].isdigit() else ()


def relink(link, kpr):
    return LINKED.sub(f"kpr/{KPRS[kpr][0]}", link)


def rewrite(text, start, end):
    """The text with its references between `start` and `end` rewritten; how many; what is undecided; what to look at."""
    out, at, moved, undecided, look = [], start, 0, [], []
    pos = start
    while (m := REF.search(text, pos, end)) is not None:
        pos = m.end()
        kpr, secs = m.group("kpr"), m.group("secs")
        try:
            if secs:
                parts = retarget(kpr, secs)
                if len(parts) > 1 and m.group("link"):
                    raise Undecided("a link to one KPR whose sections are now in several")
            else:
                parts = [(RETIRED.get(kpr, kpr), None)]
                if m.group("bare") and kpr in RETIRED:
                    raise Undecided("no comma before the section")
        except Undecided as why:
            undecided.append((m.start(), " ".join(m.group(0).split()), str(why)))
            continue
        first, sections = parts[0]
        new = text[m.start() : m.start("kpr")] + first
        if m.group("link") is not None:
            new += text[m.end("kpr") : m.start("link")] + relink(m.group("link"), first) + ")"
        if secs:
            new += text[m.start("comma") : m.start("secs")] + sections
            new += "".join(f" and KPR {to}, {more}" for to, more in parts[1:])
        new += text[m.end("secs") if secs else (m.start("bare") if m.group("bare") else m.end()) : m.end()]
        # What follows: "; 0009, 6" after sections, ", 0010 and 0012" after a KPR alone.
        try:
            while more := (MORE if secs else CHAIN).match(text, pos, end):
                if secs:
                    parts = retarget(more.group("kpr"), more.group("secs"))
                    new += text[more.start() : more.start("kpr")]
                    new += "; ".join(f"{to}, {sections}" for to, sections in parts)
                else:
                    to = RETIRED.get(more.group("kpr"), more.group("kpr"))
                    if more.group("join").strip() in ("–", "-") and (to != more.group("kpr") or kpr in RETIRED):
                        raise Undecided("a range of KPRs")
                    new += text[more.start() : more.start("kpr")] + to
                pos = more.end()
        except Undecided as why:
            undecided.append((m.start(), " ".join(text[m.start() : more.end()].split()), str(why)))
            pos = more.end()
            continue
        old = text[m.start() : pos]
        if new != old:
            moved += 1
            out += [text[at : m.start()], new]
            at = pos
            shown = f"{' '.join(old.split())} → {' '.join(new.split())}"
            if kpr in SPLIT and not secs:
                look.append((m.start(), shown, "its text went to several KPRs"))
            around = text[max(0, m.start() - 40) : m.start()].split("(")[-1] + new + text[pos : pos + 60].split(")")[0]
            named = re.findall(r"KPR(?:-|\s[\s/!#*>-]*)?(\d{4})(?!, [\dA-Z])", around)
            if len(set(named)) < len(named):
                look.append((m.start(), shown, "names one KPR twice"))
    out.append(text[at:end])
    return text[:start] + "".join(out) + text[end:], moved, undecided, look


def main():
    if sys.argv[1:] not in ([], ["--check"]):
        sys.exit(__doc__)
    check = bool(sys.argv[1:])
    total = changed = open_ = 0
    for name, text, start, end in files():
        if name in GENERATED:
            continue
        new, moved, undecided, look = rewrite(text, start, end)
        line = lambda at: text.count("\n", 0, at) + 1
        for at, written, why in undecided:
            open_ += 1
            print(f"{name}:{line(at)}: {written}: left as it is: {why}")
        for at, written, why in look:
            print(f"{name}:{line(at)}: {written}: look: {why}")
        # Paths and links without a number before them.
        for m in LINKED.finditer(new, start, end + len(new) - len(text)):
            if m.group(1) in RETIRED:
                open_ += 1
                print(f"{name}:{new.count(chr(10), 0, m.start()) + 1}: {m.group(0)}: left as it is: a path alone")
        if moved:
            total += moved
            changed += 1
            old_lines, new_lines = text.split("\n"), new.split("\n")
            for n, (a, b) in enumerate(zip(old_lines, new_lines), 1):
                if len(b) > LONGEST >= len(a) and not b.startswith("|"):
                    print(f"{name}:{n}: look: now {len(b)} characters")
            if not check:
                (ROOT / name).write_bytes(new.encode("utf-8"))
    print(f"{total} references in {changed} files {'to rewrite' if check else 'rewritten'}, {open_} left to decide")
    if check and (total or open_):
        sys.exit(1)


if __name__ == "__main__":
    main()
