# SPDX-License-Identifier: AGPL-3.0-or-later
"""Where sections of the KPRs went when a KPR was restructured – the one table that `kpr-refs.py` (refuses references
to the old places and names the new ones) and `kpr-move.py` (rewrites them) read, and that the retired KPRs show.

Numbers are never given out again: neither that of a retired KPR nor that of a section that moved. A new place is
never itself an old one, so that rewriting twice changes nothing."""

# KPR → its section → (KPR, section) it is now. A whole section takes its subsections with it unless they are named.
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
