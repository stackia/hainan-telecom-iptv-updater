"""Validate public logo paths and recover missing reviewed files from Git."""

import re
import subprocess
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
MIRROR = "https://gitee.com/stackia/hainan-telecom-iptv-updater/raw/main/logo/"


def logo_names(source):
    names = set()
    for line in source.splitlines():
        if not line.startswith("#EXTINF:"):
            continue
        attrs, name = line.rsplit(",", 1)
        match = re.search(r'tvg-logo="([^"]+)"', attrs)
        if not match:
            continue
        filename = name + ".png"
        if not name or "/" in name or "\\" in name:
            raise ValueError(name)
        if match[1] != MIRROR + quote(filename, safe=""):
            raise ValueError(f"台标链接与频道名不一致 {name}")
        names.add(filename)
    return names


def restore_missing(root, names):
    folder = root / "logo"
    folder.mkdir(exist_ok=True)
    for name in sorted(names):
        target = folder / name
        if target.exists():
            continue
        data = subprocess.check_output(["git", "show", f"HEAD:logo/{name}"], cwd=root)
        with target.open("xb") as output:
            output.write(data)


if __name__ == "__main__":
    source = (ROOT / "海南电信 IPTV.m3u8").read_text(encoding="utf-8")
    names = logo_names(source)
    restore_missing(ROOT, names)
    print(f"{len(names)} logos")
