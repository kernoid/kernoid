# SPDX-License-Identifier: AGPL-3.0-or-later
"""Where sections of the KPRs went when a KPR was restructured – the one table that `kpr-refs.py` (refuses references
to the old places and names the new ones) and `kpr-move.py` (rewrites them) read, and that the retired KPRs show.

Numbers are never given out again: neither that of a retired KPR nor that of a section that moved. A new place is
never itself an old one, so that rewriting twice changes nothing."""

import re
import subprocess
from pathlib import Path

# KPR → its section → (KPR, section) it is now. Every section that moved is named, subsections too. (KPR 0001 still has a
# section 7, for groups and projects: cite 7.4 or 7.5.)
MOVED = {
    "0001": {
        "3.2": ("0024", "2"),
        "7": ("0003", "10"),
        "7.1": ("0003", "11"),
        "7.2": ("0023", "1"),
        "7.3": ("0003", "12"),
        "7.6": ("0003", "13"),
        "7.7": ("0023", "2"),
        "7.8": ("0023", "3"),
        "8": ("0024", "3"),
        "9": ("0024", "1"),
        "10": ("0003", "14"),
    },
    "0003": {"8": ("0023", "4"), "9": ("0023", "5")},
    "0007": {
        "1": ("0019", "8"),
        "2": ("0019", "9"),
        "3": ("0019", "10"),
        "3.1": ("0019", "10.1"),
        "3.2": ("0019", "10.2"),
        "3.3": ("0019", "10.3"),
        "4": ("0019", "11"),
        "5": ("0019", "12"),
    },
    "0009": {
        "1": ("0008", "7"),
        "2": ("0008", "8"),
        "3": ("0008", "9"),
        "4": ("0008", "10"),
        "5": ("0008", "11"),
        "6": ("0008", "12"),
    },
    "0010": {
        "1": ("0012", "12"),
        "2": ("0012", "12"),
        "3": ("0012", "13"),
        "4": ("0012", "14"),
        "5": ("0012", "15"),
        "6": ("0006", "10"),
    },
    "0011": {
        "1": ("0008", "18"),
        "2": ("0008", "19"),
        "3": ("0008", "20"),
        "4": ("0008", "21"),
        "5": ("0008", "22"),
        "6": ("0008", "23"),
    },
    "0014": {
        "1": ("0008", "13"),
        "2": ("0008", "14"),
        "3": ("0008", "15"),
        "4": ("0008", "16"),
        "5": ("0008", "17"),
    },
}

# Retired KPRs: only a table is left of them. A reference to the document as a whole goes to its successor.
RETIRED = {"0007": "0019", "0009": "0008", "0010": "0012", "0011": "0008", "0014": "0008"}


def new_place(kpr, section):
    """(KPR, section) of what was `section` of `kpr`, or None if it did not move."""
    return MOVED.get(kpr, {}).get(section)

# ---------------------------------------------------------------------------------------------------------------------
# What a reference looks like, and where to look for them.

ROOT = Path(__file__).resolve().parent.parent
KPR_DIR = ROOT / "kpr"

NUMBERED = re.compile(r"^#{2,4} (\d+(?:\.\d+)*)\.? ")
NAMED = re.compile(r"^## ([A-Z][^\d#].*?)\s*$")


def sections():
    """Per KPR number: its file, its numbered sections and the names of its unnumbered parts."""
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
# The parts every KPR may have are named even where none of them has one today.
NAMES = sorted(
    {n for _, _, names in KPRS.values() for n in names} | {"Open questions", "Security considerations", "References"},
    key=len,
    reverse=True,
)

# Between the parts of a reference: spaces, or a line break with the comment marker of the next line.
SEP = r"(?:[ \t]*\n[ \t]*(?:///|//!|//|#|\*|--|>)?[ \t]*|[ \t]+)"
NUM = r"\d{1,2}(?:\.\d{1,2})*(?!\d)(?!\.\d)"
ITEM = r"(?:" + NUM + r"|" + "|".join(re.escape(n) for n in NAMES) + r")"
JOIN = r"(?:[ \t]*[–-][ \t]*|," + SEP + r"|" + SEP + r"(?:and|or)" + SEP + r")"
LIST = ITEM + r"(?:" + JOIN + ITEM + r")*"
REF = re.compile(
    r"KPR(?:-|" + SEP + r")?(?P<kpr>\d{4})(?!\d)(?:\]\((?P<link>[^)\s]*)\))?"
    r"(?:(?P<comma>," + SEP + r"(?P<word>section" + SEP + r")?)(?P<secs>" + LIST + r"))?"
    r"(?P<bare>[ \t]+" + NUM + r"(?![\w-]))?"
)
MORE = re.compile(r";" + SEP + r"(?P<kpr>\d{4})," + SEP + r"(?P<secs>" + LIST + r")")
# "KPR 0008, 0009 and 0010", "KPR 0014–0021": further KPRs named by their number alone.
CHAIN = re.compile(r"(?P<join>[ \t]*[–-][ \t]*|,(?:" + SEP + r"and)?" + SEP + r"|" + SEP + r"(?:and|or)" + SEP + r")(?P<kpr>\d{4})(?![\d-])")
TOKEN = re.compile(r"(?P<num>" + NUM + r")|(?P<name>" + "|".join(re.escape(n) for n in NAMES) + r")")
LINKED = re.compile(r"kpr/(\d{4})-[\w-]+\.md")

SKIPPED = ("scripts/kpr-refs.py", "scripts/kpr-move.py", "scripts/kpr_moves.py")


def files():
    """Every text file that may cite a KPR, apart from the KPRs themselves: (name, text,
    start and end of the part to look at)."""
    listed = subprocess.run(
        ["git", "ls-files", "-co", "--exclude-standard"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout.splitlines()
    for name in listed:
        if name in SKIPPED or name.startswith(("kpr/", "crates/kernoid-store/migrations/", "_to_delete/")):
            continue
        path = ROOT / name
        if not path.is_file():
            continue
        try:
            text = path.read_bytes().decode("utf-8")
        except UnicodeDecodeError:
            continue
        start, end = 0, len(text)
        if name == "CHANGELOG.md":
            # Released sections cite the numbering of their time.
            start = max(text.find("## [Unreleased]"), 0)
            next_release = text.find("\n## [", start + 1)
            end = next_release if next_release >= 0 else end
        yield name, text, start, end
