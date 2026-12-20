#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""kernoid's icon font: only the Lucide icons the kit and kernoid's app use (`tool/icons.txt`), cut from Lucide's own
font – `font/lucide.ttf` and `font/info.json` of the package lucide-static (ISC; icons from Feather MIT) of the version
named below. Writes `assets/icons/Lucide.ttf` (the glyphs keep their code points) and `lib/icons.dart` (`KIcons`).

    python3 tool/icons.py <lucide-static>/font      # needs fontTools (pyftsubset), e.g. `nix shell nixpkgs#python3Packages.fonttools`

To use another icon: add its name (as on lucide.dev) to `tool/icons.txt` and run this again.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

LUCIDE = "1.58.0"
here = Path(__file__).resolve().parent.parent


def dart_name(name: str) -> str:
    first, *rest = name.split("-")
    return first + "".join(part[:1].upper() + part[1:] for part in rest)


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    font = Path(sys.argv[1])
    info = json.loads((font / "info.json").read_text())
    names = [line.strip() for line in (here / "tool/icons.txt").read_text().splitlines() if line.strip()]
    missing = [name for name in names if name not in info]
    if missing:
        sys.exit(f"not in Lucide {LUCIDE}: {', '.join(missing)}")
    code = {name: int(re.sub(r"\D", "", info[name]["unicode"])) for name in names}
    out = here / "assets/icons/Lucide.ttf"
    out.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            "pyftsubset",
            str(font / "lucide.ttf"),
            "--unicodes=" + ",".join(f"U+{code[name]:04X}" for name in names),
            "--no-hinting",
            "--desubroutinize",
            "--layout-features=",
            "--name-IDs=*",
            "--notdef-outline",
            f"--output-file={out}",
        ],
        check=True,
    )
    lines = [
        "// SPDX-" "License-Identifier: MIT",  # split, so that REUSE does not read it as this file's
        f"// Written by tool/icons.py from Lucide {LUCIDE} (ISC; icons from Feather MIT) – do not edit by hand.",
        "import 'package:flutter/widgets.dart';",
        "",
        "/// The icons of kernoid's apps: Lucide's (https://lucide.dev), only those the kit and kernoid's app use, from",
        "/// the font `assets/icons/Lucide.ttf`. Another one is added to `tool/icons.txt` and written by `tool/icons.py`.",
        "abstract final class KIcons {",
    ]
    for name in names:
        lines += [
            f"  /// `{name}`",
            f"  static const IconData {dart_name(name)} = IconData(0x{code[name]:x}, fontFamily: 'Lucide', fontPackage: 'kernoid_ui');",
        ]
    lines.append("}")
    (here / "lib/icons.dart").write_text("\n".join(lines) + "\n")
    print(f"{len(names)} icons: {out.relative_to(here)}, lib/icons.dart")


if __name__ == "__main__":
    main()
