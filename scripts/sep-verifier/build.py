#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Build and stage the arm64e root-only org.unixnu.sep-verifier LaunchDaemon.

Skeleton for the sheng fork. Mirrors scripts/power-bridge/build.py:
  - clang -target arm64e-apple-macos27.0, Foundation/CoreFoundation/IOKit
  - ad-hoc codesign, strict verify, CDHash into the report (auto-collected
    by addon_hashes into the owner trust bundle)
  - stages bin/sep-verifier and daemons/org.unixnu.sep-verifier.plist
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess

ROOT = Path(__file__).resolve().parent

LABEL = "org.unixnu.sep-verifier"
BINARY = "sep-verifier"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("target", choices=("macos27", "host"))
    parser.add_argument("--pagesize", type=int, choices=(4096, 16384),
                        default=int(os.environ.get("UNIXNU_PAGE_SIZE", "16384")))
    args = parser.parse_args()

    out = args.output.resolve()
    (out / "bin").mkdir(parents=True, exist_ok=True)
    (out / "daemons").mkdir(parents=True, exist_ok=True)

    sdk = subprocess.check_output(["xcrun", "--sdk", "macosx", "--show-sdk-path"],
                                  text=True).strip()
    binary = out / "bin" / BINARY

    cmd = [
        "xcrun", "--sdk", "macosx", "clang++",
        "-std=c++17",
        "-isysroot", sdk,
        "-fobjc-arc", "-fstack-protector-strong",
        "-Wall", "-Wextra", "-Werror", "-Wl,-fatal_warnings",
    ]
    if args.target == "macos27":
        cmd.extend(["-target", "arm64e-apple-macos27.0", "-Wl,-no_inits"])
    cmd.append("-O2")

    cmd.extend([
        "-framework", "Foundation",
        "-framework", "CoreFoundation",
        "-framework", "IOKit",
        str(ROOT / "sep-verifier.mm"),
        "-o", str(binary),
    ])
    subprocess.run(cmd, check=True)

    archs = subprocess.check_output(["lipo", "-archs", str(binary)], text=True).strip()
    if args.target == "macos27" and archs != "arm64e":
        raise SystemExit(f"expected arm64e binary, got: {archs}")

    otool = subprocess.check_output(["otool", "-l", str(binary)], text=True)
    if "__mod_init_func" in otool:
        raise SystemExit("sep-verifier unexpectedly contains __mod_init_func")

    subprocess.run([
        "codesign", "--force", "--sign", "-",
        "--pagesize", str(args.pagesize),
        "--identifier", LABEL, str(binary),
    ], check=True)
    subprocess.run(["codesign", "--verify", "--strict", str(binary)], check=True)

    detail = subprocess.run(
        ["codesign", "--display", "--verbose=4", str(binary)],
        check=True, capture_output=True, text=True,
    ).stderr
    match = re.search(r"^CDHash=([0-9a-f]{40})$", detail, re.M)
    if not match:
        raise SystemExit("signed sep-verifier has no CDHash")

    plist_src = ROOT / "org.unixnu.sep-verifier.plist"
    plist_dst = out / "daemons" / "org.unixnu.sep-verifier.plist"
    plist_data = plistlib.loads(plist_src.read_bytes())
    if plist_data.get("Label") != LABEL:
        raise SystemExit(f"unexpected LaunchDaemon label: {plist_data.get('Label')!r}")
    shutil.copy2(plist_src, plist_dst)
    plist_dst.chmod(0o644)

    report = {
        "built": True,
        "target": args.target,
        "arch": archs,
        "page_size": args.pagesize,
        "cdhash": match[1],
        "files": {
            f"bin/{BINARY}": hashlib.sha256(binary.read_bytes()).hexdigest(),
            "daemons/org.unixnu.sep-verifier.plist": hashlib.sha256(plist_dst.read_bytes()).hexdigest(),
        },
    }
    (out / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
