import base64
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import requests

from iptv.config import SOURCE, Problem, Settings
from iptv.github import playlist, publish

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
            response(object={"sha": "base"}),
            response(201),
            response(201, commit={"sha": "head"}),
        ]
        self.assertEqual(publish(CFG, DATA), "head")
        calls = req.call_args_list
        self.assertEqual(
            calls[3].kwargs["json"], {"ref": "refs/heads/epg", "sha": "base"}
        )
        self.assertEqual(
            [x.args[0] for x in calls], ["GET", "GET", "GET", "POST", "PUT"]
        )
        self.assertTrue(calls[-1].args[1].endswith("/contents/epg.xml.gz"))
        self.assertEqual(calls[-1].kwargs["json"]["branch"], "epg")
        self.assertEqual(base64.b64decode(calls[-1].kwargs["json"]["content"]), DATA)
        self.assertTrue(all(not c.kwargs["allow_redirects"] for c in calls))
        self.assertTrue(
            all(
                c.kwargs["headers"]["Authorization"] == "Bearer " + CFG.pat
                for c in calls
            )
        )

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
        self.assertNotIn(CFG.pat, str(req.call_args_list))

    def test_source_of_truth_and_fallback(self):
        with tempfile.TemporaryDirectory() as folder, patch("requests.get") as req:
            data = Path(folder)
            req.return_value = Mock(content=SOURCE.read_bytes())
            text, origin = playlist(CFG, data, self.fail)
            self.assertEqual(origin, "github")
            self.assertEqual(text, SOURCE.read_text())
            self.assertEqual(req.call_args.kwargs["params"]["ref"], "main")
            self.assertNotIn(CFG.pat, str(req.call_args))
            req.side_effect = requests.ConnectionError()
            warn = Mock()
            self.assertEqual(playlist(CFG, data, warn), (text, "cache"))
            warn.assert_called_once()
