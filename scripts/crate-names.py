#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Refuses names of crates that are gone (CI's job `rust`): text that names one sends its reader looking for it.

A name may stay where its history is told: in CHANGELOG.md, CREDITS.md and the migrations, and on a line that says
until when the crate was there ("until 0.8.6 the crate `kernoid-e2e`"). What replaced a crate is in `GONE`; a crate that
goes or is renamed is added there.

    python3 scripts/crate-names.py
"""

import re
import subprocess
import sys

GONE = {
    "kernoid-identity": "kernoid-accounts",
    "kernoid-oidc": "kernoid-passport",
    "kernoid-ldap": "kernoid-passport, feature ldap",
    "kernoid-events": "kernoid_store::events",
    "kernoid-log": "kernoid-base, feature log",
    "kernoid-module": "kernoid-modules",
    "kernoid-clamav": "kernoid-modules, feature clamav",
    "kernoid-jitsi": "kernoid-modules, feature jitsi",
    "kernoid-grants": "kernoid_platform::access",
    "kernoid-queue": "kernoid_platform::jobs",
    "kernoid-notify": "kernoid_platform::notify",
    "kernoid-retention": "kernoid-privacy",
    "kernoid-replica": "kernoid-spaces",
    "kernoid-space-store": "kernoid-spaces",
    "kernoid-vault": "kernoid-spaces, feature vault",
    "kernoid-sync": "kernoid-client, feature sync",
    "kernoid-e2e": "kernoid-crypt, feature openpgp",
}
NAME = re.compile(r"(?<![\w/-])(" + "|".join(GONE) + r")(?![\w-])")
HISTORY = re.compile(r"\buntil \d+\.\d+", re.IGNORECASE)
SKIP = re.compile(r"(^|/)(CHANGELOG\.md|CREDITS\.md|migrations/.*|[^/]*lock[^/]*)$|^scripts/crate-names\.py$")

wrong = 0
for path in subprocess.run(["git", "ls-files", "-z"], capture_output=True, text=True, check=True).stdout.split("\0"):
    if not path or SKIP.search(path):
        continue
    try:
        lines = open(path, encoding="utf-8").read().splitlines()
    except (UnicodeDecodeError, FileNotFoundError, IsADirectoryError):
        continue
    for number, line in enumerate(lines, 1):
        for match in NAME.finditer(line):
            if not HISTORY.search(line):
                wrong += 1
                print(f"{path}:{number}: {match[1]} is gone: {GONE[match[1]]}")
if wrong:
    sys.exit(f"{wrong} names of crates that are gone")
print("no names of crates that are gone")
