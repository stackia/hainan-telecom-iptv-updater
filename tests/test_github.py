import base64
import hashlib
import tempfile
import unittest
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import Mock, patch

import requests

from iptv.config import SOURCE, Problem, Settings
from iptv.github import playlist, publish, record_usage

DATA = b"generated untracked EPG bytes"
CFG = Settings(sync=True, publish=True, pat="github_pat_" + "x" * 32)


def response(status=200, **body):
    ret = Mock(status_code=status)
    ret.json.return_value = body
    return ret


class GitHub(unittest.TestCase):
    def test_disabled_never_touches_github(self):
        with patch("requests.request") as req, self.assertRaises(Problem):
            publish(Settings(), DATA)
        req.assert_not_called()

    @patch("requests.request")
    def test_first_publish_isolated_branch(self, req):
        req.side_effect = [
            response(404),
            response(404),
            response(201, sha="guide"),
            response(201, sha="tree"),
            response(201, sha="head"),
            response(201),
        ]
        self.assertEqual(publish(CFG, DATA), "head")
        calls = req.call_args_list
        self.assertEqual([x.args[0] for x in calls], ["GET"] * 2 + ["POST"] * 4)
        self.assertEqual(
            [c.args[1].split(CFG.repo + "/")[1] for c in calls],
            [
                "contents/epg.xml.gz",
                "git/ref/heads/epg",
                "git/blobs",
                "git/trees",
                "git/commits",
                "git/refs",
            ],
        )
        self.assertEqual(calls[2].kwargs["json"]["encoding"], "base64")
        self.assertEqual(base64.b64decode(calls[2].kwargs["json"]["content"]), DATA)
        self.assertEqual(
            calls[3].kwargs["json"],
            {
                "tree": [
                    {
                        "path": "epg.xml.gz",
                        "type": "blob",
                        "mode": "100644",
                        "sha": "guide",
                    }
                ]
            },
        )
        self.assertEqual(calls[4].kwargs["json"]["tree"], "tree")
        self.assertEqual(calls[4].kwargs["json"]["parents"], [])
        self.assertEqual(
            calls[5].kwargs["json"], {"ref": "refs/heads/epg", "sha": "head"}
        )
        self.assertTrue(all(not c.kwargs["allow_redirects"] for c in calls))
        self.assertTrue(
            all(
                c.kwargs["headers"]["Authorization"] == "Bearer " + CFG.pat
                for c in calls
            )
        )

    @patch("requests.request")
    def test_update_only_writes_the_guide_on_epg(self, req):
        req.side_effect = [response(sha="old"), response(commit={"sha": "new"})]
        self.assertEqual(publish(CFG, DATA), "new")
        req_get, req_put = req.call_args_list
        self.assertEqual(req_get.kwargs["params"], {"ref": "epg"})
        self.assertEqual(req_put.args[0], "PUT")
        self.assertTrue(req_put.args[1].endswith("/contents/epg.xml.gz"))
        self.assertEqual(req_put.kwargs["json"]["branch"], "epg")
        self.assertEqual(req_put.kwargs["json"]["sha"], "old")
        self.assertEqual(base64.b64decode(req_put.kwargs["json"]["content"]), DATA)

    @patch("requests.request")
    def test_github_update_preserves_conflict(self, req):
        req.side_effect = [response(200, sha="old"), response(409)]
        with self.assertRaisesRegex(Problem, "409"):
            publish(CFG, DATA)
        self.assertEqual(req.call_args.kwargs["json"]["sha"], "old")
        self.assertEqual(req.call_count, 2)

    @patch("requests.request")
    def test_unchanged_payload_skips_commit(self, req):
        sha = hashlib.sha1(
            f"blob {len(DATA)}\0".encode() + DATA, usedforsecurity=False
        ).hexdigest()
        req.return_value = response(sha=sha)
        self.assertEqual(publish(CFG, DATA), "unchanged")
        self.assertEqual(req.call_count, 1)

    @patch("requests.get")
    def test_rate_limit_retries_raw_main_without_pat(self, req):
        blocked = Mock()
        blocked.raise_for_status.side_effect = requests.HTTPError(
            response=Mock(status_code=403)
        )
        req.side_effect = [blocked, Mock(content=SOURCE.read_bytes())]
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(
                playlist(CFG, Path(folder), self.fail), (SOURCE.read_text(), "github")
            )
        self.assertEqual(
            req.call_args.args[0],
            f"https://raw.githubusercontent.com/{CFG.repo}/main/{SOURCE.name}",
        )
        self.assertEqual(
            req.call_args_list[0].kwargs["headers"]["Authorization"],
            "Bearer " + CFG.pat,
        )
        self.assertFalse(req.call_args_list[0].kwargs["allow_redirects"])
        self.assertNotIn(CFG.pat, str(req.call_args))

    @patch("requests.get")
    def test_optional_authenticated_reads_and_redirect_isolation(self, req):
        cfg = replace(CFG, pat="", publish=False)
        req.side_effect = [
            Mock(is_redirect=True, status_code=302),
            Mock(content=SOURCE.read_bytes()),
        ]
        info = {}
        with tempfile.TemporaryDirectory() as folder:
            playlist(cfg, Path(folder), self.fail, info.update)
        self.assertNotIn("Authorization", str(req.call_args_list))
        self.assertTrue(info["via_raw"])
        self.assertTrue(
            req.call_args.args[0].startswith("https://raw.githubusercontent.com/")
        )

    @patch("iptv.github.now", return_value=datetime(2026, 12, 1, tzinfo=UTC))
    def test_quota_and_expiry_warning(self, _now):
        info = {}
        warn = Mock()
        headers = {
            "X-RateLimit-Remaining": "4980",
            "X-RateLimit-Limit": "5000",
            "GitHub-Authentication-Token-Expiration": "2026-12-18 16:00:00 UTC",
            "Authorization": CFG.pat,
        }
        record_usage(headers, info.update, warn)
        self.assertEqual(
            info,
            {
                "api_limit": 5000,
                "api_remaining": 4980,
                "pat_expires": "2026-12-19T00:00+08:00",
            },
        )
        warn.assert_called_once()

    def test_source_of_truth_and_fallback(self):
        with tempfile.TemporaryDirectory() as folder, patch("requests.get") as req:
            data = Path(folder)
            req.return_value = Mock(content=SOURCE.read_bytes(), is_redirect=False)
            text, origin = playlist(CFG, data, self.fail)
            self.assertEqual(origin, "github")
            self.assertEqual(text, SOURCE.read_text())
            self.assertEqual(req.call_args.kwargs["params"]["ref"], "main")
            self.assertEqual(
                req.call_args.kwargs["headers"]["Authorization"], "Bearer " + CFG.pat
            )
            req.side_effect = requests.ConnectionError()
            warn = Mock()
            self.assertEqual(playlist(CFG, data, warn), (text, "cache"))
            warn.assert_called_once()
