"""Fetch missing 112114 logos from the checked-in playlist without editing it."""

import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import quote, unquote

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

ROOT = Path(__file__).resolve().parents[1]
PREFIX = "https://upload.112114.xyz/logo/"
MIRROR = "https://gitee.com/stackia/hainan-telecom-iptv-updater/raw/main/logo/"


def upstream_urls(source):
    """Use the original filename for both the legacy and mirrored references."""
    urls = set()
    for link in re.findall(r'tvg-logo="([^"]+)"', source):
        for prefix in (PREFIX, MIRROR):
            if not link.startswith(prefix):
                continue
            name = unquote(link[len(prefix) :])
            if Path(name).name != name or not name.endswith(".png"):
                raise ValueError(name)
            urls.add(PREFIX + quote(name, safe="+"))
    return sorted(urls)


def download(url):
    name = unquote(url.removeprefix(PREFIX))
    if Path(name).name != name or not name.endswith(".png"):
        raise ValueError(name)
    target = ROOT / "logo" / name
    if target.exists():
        return
    with requests.Session() as session:
        session.mount(
            "https://",
            HTTPAdapter(
                max_retries=Retry(
                    total=3,
                    backoff_factor=1,
                    status_forcelist=(429, 500, 502, 503, 504),
                )
            ),
        )
        response = session.get(url, timeout=20)
        response.raise_for_status()
        data = response.content
    if not data.startswith(b"\x89PNG\r\n\x1a\n") or not data.endswith(
        b"IEND\xaeB`\x82"
    ):
        raise ValueError(f"{name} is not PNG")
    target.write_bytes(data)


if __name__ == "__main__":
    source = (ROOT / "海南电信 IPTV.m3u8").read_text(encoding="utf-8")
    urls = upstream_urls(source)
    (ROOT / "logo").mkdir(exist_ok=True)
    with ThreadPoolExecutor(max_workers=4) as pool:
        tasks = {url: pool.submit(download, url) for url in urls}
        errors = 0
        for url, future in tasks.items():
            if future.exception():
                errors += 1
                print(url, future.exception(), flush=True)
    print(f"{len(urls) - errors}/{len(urls)} logos")
    raise SystemExit(int(bool(errors)))
