#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Writes docs/_data/crate_map.json, the data of the documentation's map of crates and KPRs (docs/map.md): every crate
of the five Cargo workspaces with its licence, description, features (and the comment above each in Cargo.toml) and
the kernoid crates and the outside crates it depends on; every KPR with its title, status and abstract. Where a crate sits
on the map – its layer and its area – and which KPRs it builds are written here, in PLACES and IMPLEMENTS: a crate missing there fails the script, so that the
map cannot fall behind. `--check` compares instead of writing (CI's job `docs`).

    python3 scripts/crate-map.py [--check]
"""

import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

from kpr_moves import RETIRED

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "_data" / "crate_map.json"
WORKSPACES = [".", "kit", "tui", "operator", "kit/flutter/kernoid_bridge/rust"]

# The columns of the map, left to right, and what each is about.
AREAS = [
    ("foundation", "Foundation", "storage, events, cryptography, encodings"),
    ("identity", "Identity", "accounts, logins, federation, credentials"),
    ("mail", "Mail", "the mail store and its protocols"),
    ("groupware", "Calendars, contacts, tasks", "the store, CalDAV and CardDAV"),
    ("files", "Files", "file stores, versions, sharing"),
    ("spaces", "Spaces", "encrypted spaces and their relay"),
    ("blocks", "Building blocks", "for programs' servers and apps"),
    ("server", "Server & operation", "HTTP, JMAP, web builds, modules"),
    ("apps", "Apps", "the SDK, the bridge, the terminal app"),
]

# The rows: programs on top, then the server (AGPL), then the kit (MIT) every app may use.
LAYERS = [
    ("program", "Programs", "binaries"),
    ("server", "Server · AGPL", "crates/"),
    ("kit", "Kit · MIT", "kit/"),
]

# crate → (layer, area)
PLACES = {
    "kernoid": ("program", "server"),
    "kernoid-tui": ("program", "apps"),
    "kernoid-operator": ("program", "server"),
    "kernoid-runner": ("program", "blocks"),
    "kernoid-config": ("server", "foundation"),
    "kernoid-store": ("server", "foundation"),
    "kernoid-accounts": ("server", "identity"),
    "kernoid-passport": ("server", "identity"),
    "kernoid-auth": ("server", "identity"),
    "kernoid-mail": ("server", "mail"),
    "kernoid-smtp": ("server", "mail"),
    "kernoid-imap": ("server", "mail"),
    "kernoid-sieve": ("server", "mail"),
    "kernoid-groupware": ("server", "groupware"),
    "kernoid-dav": ("server", "groupware"),
    "kernoid-files": ("server", "files"),
    "kernoid-relay": ("server", "spaces"),
    "kernoid-platform": ("server", "blocks"),
    "kernoid-modules": ("server", "server"),
    "kernoid-jmap": ("server", "server"),
    "kernoid-server": ("server", "server"),
    "kernoid-web": ("server", "server"),
    "kernoid-mime": ("kit", "mail"),
    "kernoid-pim": ("kit", "groupware"),
    "kernoid-core": ("kit", "foundation"),
    "kernoid-runtime": ("kit", "blocks"),
    "kernoid-embed": ("kit", "blocks"),
    "kernoid-dbus": ("kit", "foundation"),
    "kernoid-desktop": ("kit", "apps"),
    "kernoid-pdf": ("kit", "apps"),
    "kernoid-codec": ("kit", "foundation"),
    "kernoid-http": ("kit", "foundation"),
    "kernoid-markup": ("kit", "foundation"),
    "kernoid-blob": ("kit", "foundation"),
    "kernoid-crypt": ("kit", "foundation"),
    "kernoid-db": ("kit", "foundation"),
    "kernoid-spaces": ("kit", "spaces"),
    "kernoid-proof": ("kit", "blocks"),
    "kernoid-credentials": ("kit", "identity"),
    "kernoid-access": ("kit", "blocks"),
    "kernoid-search": ("kit", "blocks"),
    "kernoid-jobs": ("kit", "blocks"),
    "kernoid-privacy": ("kit", "blocks"),
    "kernoid-client": ("kit", "apps"),
    "kernoid_bridge": ("kit", "apps"),
}

# KPR → the crates that build it. The KPRs describe parts, not crates; this is where the two meet. Retired KPRs
# are not on the map.
IMPLEMENTS = {
    "0001": ["kernoid-store", "kernoid-accounts", "kernoid-server"],
    "0002": [
        "kernoid-mail",
        "kernoid-smtp",
        "kernoid-imap",
        "kernoid-sieve",
        "kernoid-mime",
        "kernoid-markup",
        "kernoid-jmap",
    ],
    "0003": ["kernoid-accounts", "kernoid-server", "kernoid-web"],
    "0004": ["kernoid-groupware", "kernoid-dav", "kernoid-pim", "kernoid-jmap"],
    "0005": ["kernoid-files", "kernoid-jmap", "kernoid-server", "kernoid-client"],
    "0006": [
        "kernoid-crypt",
        "kernoid-mail",
        "kernoid-files",
        "kernoid-groupware",
        "kernoid-accounts",
        "kernoid-spaces",
        "kernoid-client",
    ],
    "0008": [
        "kernoid",
        "kernoid-config",
        "kernoid-runtime",
        "kernoid-embed",
        "kernoid-server",
        "kernoid-auth",
        "kernoid-platform",
        "kernoid_bridge",
        "kernoid-web",
        "kernoid-tui",
        "kernoid-operator",
    ],
    "0012": ["kernoid-core", "kernoid-blob", "kernoid-crypt", "kernoid-spaces", "kernoid-relay"],
    "0013": ["kernoid-crypt", "kernoid-core", "kernoid-spaces"],
    "0015": ["kernoid-proof", "kernoid-crypt"],
    "0016": ["kernoid-access", "kernoid-platform"],
    "0017": ["kernoid-search"],
    "0018": ["kernoid-jobs", "kernoid-platform", "kernoid-runner"],
    "0019": ["kernoid-platform", "kernoid-jmap", "kernoid-server"],
    "0020": ["kernoid-privacy", "kernoid-platform", "kernoid-store", "kernoid-accounts"],
    "0021": [],
    "0022": ["kernoid-credentials", "kernoid-crypt", "kernoid-passport"],
    "0023": ["kernoid-passport", "kernoid-accounts", "kernoid-auth", "kernoid-server"],
    "0024": ["kernoid-config", "kernoid-server", "kernoid-modules", "kernoid", "kernoid-operator"],
    "0025": [
        "kernoid-db",
        "kernoid-platform",
        "kernoid-relay",
        "kernoid-auth",
        "kernoid-spaces",
        "kernoid-jobs",
        "kernoid-access",
    ],
    "0026": [],
    "0027": ["kernoid-core", "kernoid-store", "kernoid-accounts", "kernoid-files", "kernoid-mail", "kernoid-server"],
}


def metadata(workspace: str) -> list[dict]:
    out = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1", "--offline"],
        cwd=ROOT / workspace,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return json.loads(out)["packages"]


def feature_comments(manifest: Path) -> dict[str, str]:
    """The comment lines right above each feature in `[features]`."""
    notes, comment, inside = {}, [], False
    for line in manifest.read_text().splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            inside = stripped == "[features]"
            comment = []
            continue
        if not inside:
            continue
        if stripped.startswith("#"):
            comment.append(stripped.lstrip("#").strip())
        elif m := re.match(r"([A-Za-z0-9_-]+)\s*=", stripped):
            if comment:
                notes[m.group(1)] = " ".join(comment)
            comment = []
        elif not stripped:
            comment = []
    return notes


def crates() -> list[dict]:
    found = []
    for workspace in WORKSPACES:
        for package in metadata(workspace):
            name = package["name"]
            if name not in PLACES:
                sys.exit(f"crate-map: {name} has no place on the map – add it to PLACES in scripts/crate-map.py")
            manifest = Path(package["manifest_path"])
            directory = manifest.parent
            layer, area = PLACES[name]
            notes = feature_comments(manifest)
            features = package["features"]
            depends, optional, external = [], [], {}
            for dep in package["dependencies"]:
                if dep["kind"] == "dev":
                    continue
                if not (dep["name"].startswith("kernoid") or dep["name"] == "kernoid_bridge"):
                    # Outside dependencies: required wins over optional, wherever a target or kind names it twice.
                    external[dep["name"]] = external.get(dep["name"], True) and dep["optional"]
                    continue
                if dep["name"] == name:
                    continue
                (optional if dep["optional"] else depends).append(dep["name"])
            found.append(
                {
                    "name": name,
                    "layer": layer,
                    "area": area,
                    "licence": package["license"],
                    "description": package.get("description") or "",
                    "path": str(directory.relative_to(ROOT)),
                    "default": features.get("default", []),
                    "features": [
                        {"name": f, "enables": [x for x in features[f] if not x.startswith("dep:")], "note": notes.get(f, "")}
                        for f in sorted(features)
                        if f != "default"
                    ],
                    "depends": sorted(set(depends)),
                    "optional": sorted(set(optional) - set(depends)),
                    "external": [{"name": n, "optional": o} for n, o in sorted(external.items())],
                    "kprs": sorted(k for k, names in IMPLEMENTS.items() if name in names),
                }
            )
    missing = set(PLACES) - {c["name"] for c in found}
    if missing:
        sys.exit(f"crate-map: in PLACES but no crate: {', '.join(sorted(missing))}")
    return sorted(found, key=lambda c: c["name"])


def kprs() -> list[dict]:
    found = []
    for path in sorted((ROOT / "kpr").glob("[0-9][0-9][0-9][0-9]-*.md")):
        number = path.name[:4]
        if number in RETIRED:
            continue
        if number not in IMPLEMENTS:
            sys.exit(f"crate-map: KPR {number} has no crates – add it to IMPLEMENTS in scripts/crate-map.py")
        text = path.read_text()
        title = re.search(r"^# KPR \d{4} – (.+)$", text, re.M)
        status = re.search(r"^- \*\*Status:\*\* (.+)$", text, re.M)
        abstract = re.search(r"^## Abstract\n\n(.+?)\n\n", text, re.M | re.S)
        found.append(
            {
                "number": number,
                "title": title.group(1) if title else path.stem,
                "status": status.group(1) if status else "",
                "abstract": " ".join(abstract.group(1).split()) if abstract else "",
                "file": f"kpr/{path.name}",
                "crates": IMPLEMENTS[number],
            }
        )
    return found


def main() -> None:
    unknown = {n for names in IMPLEMENTS.values() for n in names} - set(PLACES)
    if unknown:
        sys.exit(f"crate-map: IMPLEMENTS names crates without a place: {', '.join(sorted(unknown))}")
    data = {
        "areas": [{"id": i, "title": t, "about": a} for i, t, a in AREAS],
        "layers": [{"id": i, "title": t, "about": a} for i, t, a in LAYERS],
        "crates": crates(),
        "kprs": kprs(),
    }
    text = json.dumps(data, indent=1, ensure_ascii=False) + "\n"
    if "--check" in sys.argv[1:]:
        if not OUT.exists() or OUT.read_text() != text:
            sys.exit("crate-map: docs/_data/crate_map.json is not current – run scripts/crate-map.py")
        print("the crate map is current")
        return
    OUT.write_text(text)
    print(f"wrote {OUT.relative_to(ROOT)}: {len(data['crates'])} crates, {len(data['kprs'])} KPRs")


if __name__ == "__main__":
    main()
