#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# The kit (kit/, KPR 0008, 1) stays MIT and apart from the server: every crate says `license = "MIT"`, no crate depends
# on a package outside kit/ by path, and every source file with an SPDX header says MIT. The same for the npm packages in
# kit/ts and kit/pdf/web, the SDK and what draws PDFs having no dependencies at all. cargo-deny (kit/deny.toml) checks the licences of what comes from
# crates.io.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root/kit"
cargo metadata --format-version 1 --locked | python3 -c '
import json, os, sys
kit = os.path.realpath(".")
meta = json.load(sys.stdin)
members = set(meta["workspace_members"])
bad = []
for package in meta["packages"]:
    path = os.path.realpath(os.path.dirname(package["manifest_path"]))
    local = package["source"] is None
    if package["id"] in members and package["license"] != "MIT":
        name, licence = package["name"], package["license"]
        bad.append(name + ": licence " + str(licence) + ", not MIT")
    if local and not (path == kit or path.startswith(kit + os.sep)):
        bad.append(package["name"] + ": a path outside kit/ (" + path + ")")
for line in bad:
    print(line)
sys.exit(1 if bad else 0)
'
python3 -c '
import glob, json, sys
bad = []
for path in ["ts/package.json", "pdf/web/package.json", *glob.glob("ts/examples/*/package.json")]:
    package = json.load(open(path))
    if package.get("license") != "MIT":
        bad.append(path + ": licence " + str(package.get("license")) + ", not MIT")
    needs = {**package.get("dependencies", {}), **package.get("peerDependencies", {}), **package.get("optionalDependencies", {})}
    allowed = set() if path in ("ts/package.json", "pdf/web/package.json") else {"@kernoid/sdk"}
    for name in sorted(set(needs) - allowed):
        bad.append(path + ": depends on " + name)
for line in bad:
    print(line)
sys.exit(1 if bad else 0)
'
# One file of the hayro in the kit (REUSE.toml) has a header of its own: Apache-2.0 OR MIT. And the licences collected for
# the apps and for @kernoid/pdf (scripts/licenses.py) quote such lines.
# REUSE-IgnoreStart – the patterns below are what this script looks for, not this file's licence.
other=$(grep -rIl --exclude-dir=target --exclude-dir=build --exclude-dir=.dart_tool \
  --exclude-dir=node_modules --exclude-dir=dist "SPDX-License-Identifier:" . \
  | grep -v "^\./hayro/hayro-syntax/src/transform\.rs$" \
  | grep -v "^\./flutter/kernoid_bridge/licenses/rust\.txt$" \
  | grep -v "^\./pdf/web/licenses\.txt$" \
  | xargs grep -L "SPDX-License-Identifier: MIT" || true)
if [ -n "$other" ]; then
  echo "files in kit/ with a licence other than MIT:"; echo "$other"; exit 1
fi
# REUSE-IgnoreEnd
echo "the kit is MIT and apart from the server"
