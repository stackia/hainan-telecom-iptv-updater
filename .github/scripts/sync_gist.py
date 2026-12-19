"""Copy the playlist in this repository to the legacy public Gist.

Only the content of one existing Gist file is replaced. The Gist ID, file
name, description and any other files stay untouched, so every existing
subscription URL keeps working.
"""

import json
import os
import sys
import urllib.request

GIST_ID = os.environ["GIST_ID"]
GIST_OWNER = os.environ["GIST_OWNER"]
GIST_FILE = os.environ["GIST_FILE"]
SOURCE = os.environ["SOURCE_FILE"]
TOKEN = os.environ.get("GIST_TOKEN")
DRY_RUN = os.environ.get("DRY_RUN") == "1"


def api(method, path, body=None):
    req = urllib.request.Request(
        "https://api.github.com" + path,
        method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {TOKEN}",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    with urllib.request.urlopen(req, timeout=30) as res:
        return json.load(res)


def gist_file_bytes(gist):
    files = gist.get("files", {})
    if GIST_FILE not in files:
        sys.exit(f"Gist has no file named {GIST_FILE!r}: {sorted(files)}")
    f = files[GIST_FILE]
    if f.get("truncated"):
        with urllib.request.urlopen(f["raw_url"], timeout=30) as res:
            return res.read()
    return f["content"].encode()


def main():
    if not TOKEN:
        sys.exit("GIST_TOKEN is not set")
    with open(SOURCE, "rb") as fp:
        source = fp.read()
    text = source.decode("utf-8")  # the Gist API only accepts UTF-8 text
    # An empty "content" would delete the Gist file, so refuse anything odd.
    if not text.startswith("#EXTM3U") or "#EXTINF" not in text:
        sys.exit(f"{SOURCE} does not look like an M3U playlist")

    gist = api("GET", f"/gists/{GIST_ID}")
    owner = (gist.get("owner") or {}).get("login")
    if owner != GIST_OWNER:
        sys.exit(f"Gist owner is {owner!r}, expected {GIST_OWNER!r}")

    if gist_file_bytes(gist) == source:
        print("Gist already matches the repository, nothing to do")
        return
    if DRY_RUN:
        print("Gist differs from the repository (dry run, not writing)")
        return

    api("PATCH", f"/gists/{GIST_ID}", {"files": {GIST_FILE: {"content": text}}})
    updated = api("GET", f"/gists/{GIST_ID}")
    if gist_file_bytes(updated) != source:
        sys.exit("Gist content differs from the repository after updating")
    print(f"Updated Gist to revision {updated['history'][0]['version']}")


main()
