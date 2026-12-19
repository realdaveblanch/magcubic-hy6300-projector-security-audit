#!/usr/bin/env python3
"""Read-only evidence extraction helper for Android devices over ADB.

This script does not modify device state. It captures package/log/network state and
pulls APK files for packages explicitly listed below. Run only on devices you own
or are authorized to audit.
"""

from __future__ import annotations

import argparse
import re
import subprocess
from pathlib import Path

DEFAULT_PACKAGES = [
    "com.hy.storeos",
    "com.htc.screensaver",
    "com.android.vending",
    "com.htc.btremote.receiver",
    "com.hy.hyotaupdate",
    "com.softwinner.update",
    "com.htc.closedialog",
    "com.softwinner.tv.factorymenu",
]

STATE_COMMANDS = {
    "packages.txt": ["shell", "pm", "list", "packages", "-f", "-u"],
    "disabled-packages.txt": ["shell", "pm", "list", "packages", "-d"],
    "processes.txt": ["shell", "ps", "-A"],
    "netstat.txt": ["shell", "netstat", "-an"],
    "settings-secure.txt": ["shell", "settings", "list", "secure"],
    "logcat.txt": ["shell", "logcat", "-d"],
}


def adb(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["adb", *args], check=False, capture_output=True)


def shell_text(*args: str) -> str:
    cp = adb(*args)
    return cp.stdout.decode("utf-8", "replace") + cp.stderr.decode("utf-8", "replace")


def pm_paths(package: str) -> list[str]:
    out = shell_text("shell", "pm", "path", package)
    paths = []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("package:"):
            paths.append(line[len("package:"):])
    return paths


def safe_name(remote: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", remote.strip("/")) or "unknown.apk"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("outdir", type=Path)
    parser.add_argument("--package", action="append", default=[], help="additional package to capture")
    args = parser.parse_args()

    outdir: Path = args.outdir
    outdir.mkdir(parents=True, exist_ok=True)
    state = outdir / "device-state"
    apks = outdir / "apks"
    state.mkdir(exist_ok=True)
    apks.mkdir(exist_ok=True)

    packages = sorted(set(DEFAULT_PACKAGES + args.package))

    for filename, cmd in STATE_COMMANDS.items():
        (state / filename).write_text(shell_text(*cmd), encoding="utf-8", errors="replace")

    manifest_lines = []
    for package in packages:
        dump = shell_text("shell", "dumpsys", "package", package)
        (state / f"package-{package}.txt").write_text(dump, encoding="utf-8", errors="replace")
        paths = pm_paths(package)
        manifest_lines.append(f"{package}\t" + ",".join(paths))
        for index, remote in enumerate(paths):
            if not remote.endswith(".apk"):
                continue
            local = apks / f"{package}-{index}-{safe_name(remote)}"
            cp = adb("pull", remote, str(local))
            if cp.returncode != 0:
                (apks / f"{package}-{index}.pull-error.txt").write_bytes(cp.stderr)

    (outdir / "pm-paths.tsv").write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")
    print(f"wrote evidence under {outdir}")
    print("review device-state files for secrets before sharing")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
