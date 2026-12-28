import gzip
import json
import os
import tempfile
import unittest
from collections import defaultdict
from datetime import date, timedelta
from pathlib import Path
from unittest.mock import Mock, patch
from xml.etree import ElementTree as ET

import requests

from iptv import epg, hnntv, pipeline
from iptv.config import EPG, M3U, Problem, Settings, now, save

D = date(2026, 12, 20)
AUTH = "ab" * 80
PAT = "github_pat_" + "x" * 36
SAMPLE = '#EXTM3U\n#EXTINF:-1 tvg-id="CCTV1",CCTV-1\nrtp://239.0.0.1:1234/\n'
CHANNEL = {
    "ChannelName": "CCTV1高清",
    "ChannelID": "ch1",
    "ChannelURL": "igmp://239.0.0.1:1234",
    "UserChannelID": "1",
    "ChannelSDP": "igmp://239.0.0.1:1234|rtsp://stream?userid=private",
}


def schedule(shift=0):
    return [
        epg.Slot(i * 3600 + shift, min(epg.DAY, (i + 1) * 3600 + shift), f"节目 {i}")
        for i in range(24)
    ]


class Guide(unittest.TestCase):
    def test_replay_regression_guard_respects_manual_removals(self):
        old = "".join(
            SAMPLE.replace("239.0.0.1:", f"239.0.0.{i}:") for i in range(1, 21)
        )
        replay = old.replace("tvg-id=", 'catchup-source="rtsp://example" tvg-id=')
        with self.assertRaises(Problem):
            pipeline.check_replay_drop(replay, old)
        pipeline.check_replay_drop(replay, replay)
        pipeline.check_replay_drop(replay, replay[: replay.index("rtp://239.0.0.14:")])

    def test_official_only_schedule_fields(self):
        item = {
            "chanel_id": 13,
            "menu_name": "步步为营",
            "start_mmdd": "12-20",
            "start_hhmiss": "00:37:00",
            "end_hhmiss": "01:00:00",
            "m3u8_url": "http://example.org/?tk=secret",
        }
        data = {
            "date": "2026-12-20",
            "list": [item, dict(item, chanel_id=5), dict(item, start_mmdd="12-19")],
        }
        self.assertEqual(
            hnntv.parse_menu(data, 13, D), [epg.Slot(2220, 3600, "步步为营")]
        )
        self.assertEqual(hnntv.parse_menu(data, 13, D + timedelta(days=1)), [])

    def test_conflicting_public_cannot_displace_verified_airtimes(self):
        for source in ["official:13", "private:abc"]:
            slots, report = epg.choose({source: schedule(), "backup:x": schedule(1200)})
            self.assertEqual(slots, schedule())
            self.assertTrue(report["scores"]["backup:x"]["conflict"])
        # First-party schedule takes precedence over an aggregator with a better raw score.
        first = schedule(60)
        self.assertEqual(
            epg.choose({"public:x": schedule(), "official:13": first})[0], first
        )

    def test_fresh_wins_and_exact_cached_gap_is_restored(self):
        older = schedule()
        fresh = [*older[:2], epg.Slot(7200, 10800, "new"), *older[4:]]
        slots = epg.restore_gaps(fresh, older)
        self.assertEqual(len(slots), 24)
        self.assertNotIn(older[2], slots)
        self.assertIn(older[3], slots)
        self.assertEqual(
            epg.restore_gaps(fresh, [epg.Slot(10800, 14401, "conflict")]), fresh
        )


class Pipeline(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.output = self.root / "web"
        self.cfg = Settings(
            history=0,
            future=0,
            authenticator=AUTH,
            pat=PAT,
            publish=True,
            official=False,
            public_url="",
            backup_url="",
            extra_url="",
        )
        self.cfg.validate()
        self.iptv = Mock()
        self.iptv.channels.return_value = [CHANNEL]
        self.iptv.programmes.return_value = [
            {
                "channelID": "ch1",
                "currDate": now().strftime("%Y.%m.%d"),
                "prevueName": f"节目{i}",
                "startTime": f"{i:02}:00:00",
                "endTime": f"{(i + 1) % 24:02}:00:00",
            }
            for i in range(24)
        ]
        self.info = {}
        self.warning = Mock()

    def execute(self, source="github"):
        with (
            patch("iptv.pipeline.Provider", return_value=self.iptv),
            patch("iptv.github.playlist", return_value=(SAMPLE, source)),
            patch("iptv.pipeline.time.sleep"),
        ):
            pipeline.run(
                self.cfg, self.root, self.output, Mock(), self.warning, self.info.update
            )

    @patch("iptv.github.publish", return_value="abcdef")
    def test_private_and_public_outputs_never_mixed(self, publish):
        self.execute()
        private = (self.output / M3U).read_text()
        self.assertIn("userid=private", private)
        self.assertIn("/epg/epg.xml.gz", private)
        blob = (self.output / EPG).read_bytes()
        publish.assert_called_once_with(self.cfg, blob)
        xml = gzip.decompress(blob).decode()
        self.assertEqual(len(ET.fromstring(xml).findall("programme")), 24)
        for word in [AUTH, PAT, "rtsp://", "private", "userid="]:
            self.assertNotIn(word, xml)
        self.assertNotIn(AUTH, json.dumps(self.info))
        self.assertEqual(self.info["publication"], "abcdef")

    @patch("iptv.github.publish")
    def test_only_playlist_can_inherit_nas_permissions(self, publish):
        # chmod(0600) on fnOS discards a directory's inherited ACL.
        with (
            patch.dict(os.environ, {"IPTV_INHERIT_PLAYLIST_ACL": "1"}),
            patch("iptv.pipeline.write", wraps=pipeline.write) as writer,
        ):
            self.execute()
        playlist, guide = writer.call_args_list
        self.assertEqual(playlist.args[0], self.output / M3U)
        self.assertEqual(playlist.kwargs, {"inherit_acl": True})
        self.assertEqual(guide.args[0], self.output / EPG)
        self.assertFalse(guide.kwargs.get("inherit_acl"))

    @patch("iptv.github.publish")
    def test_playlist_keeps_permissions_private_by_default(self, publish):
        with (
            patch.dict(os.environ, {"IPTV_INHERIT_PLAYLIST_ACL": ""}),
            patch("iptv.pipeline.write", wraps=pipeline.write) as writer,
        ):
            self.execute()
        self.assertFalse(writer.call_args_list[0].kwargs["inherit_acl"])
        self.assertEqual((self.output / M3U).stat().st_mode & 0o777, 0o600)

    @patch("iptv.github.publish")
    def test_empty_guide_cannot_replace_existing_output(self, publish):
        self.execute()
        original = (self.output / EPG).read_bytes()
        self.iptv.programmes.return_value = []
        with self.assertRaises(Problem):
            self.execute()
        self.assertEqual((self.output / EPG).read_bytes(), original)
        self.assertEqual(publish.call_count, 1)

    @patch("iptv.github.publish")
    def test_no_publish_on_stale_source(self, publish):
        self.execute("cache")
        self.assertTrue((self.output / M3U).exists())
        publish.assert_not_called()

    @patch("iptv.github.publish")
    def test_no_publish_on_secret_in_title(self, publish):
        self.iptv.programmes.return_value[1]["prevueName"] = PAT
        with self.assertRaises(Problem):
            self.execute()
        self.assertFalse((self.output / EPG).exists())
        publish.assert_not_called()

    def test_private_cache_and_circuit_breaker(self):
        cached = {"ch1": {"final": True, "slots": schedule()}}
        save(self.root / f"{D}.json", cached)
        options = defaultdict(dict)
        self.iptv.programmes.side_effect = requests.Timeout
        with patch("iptv.pipeline.time.sleep"):
            result = pipeline.collect_private(
                self.iptv,
                self.cfg,
                self.root,
                [D, D + timedelta(days=1)],
                D + timedelta(days=1),
                {"tv": {"ch1": "tv", **{str(i): "tv" for i in range(10)}}},
                options,
                Mock(),
                self.warning,
            )
        self.assertEqual(result["cache_hits"], 1)
        self.assertEqual(self.iptv.programmes.call_count, 5)
        self.assertEqual(options["tv", D]["private:ch1"], schedule())
        self.warning.assert_called()

    def test_private_failure_details_are_bounded_and_redacted(self):
        response = requests.Response()
        response.status_code = 429
        self.iptv.programmes.side_effect = [
            requests.HTTPError(AUTH, response=response),
            [],
        ] * 51
        with (
            patch("iptv.pipeline.time.sleep"),
            self.assertLogs("iptv.pipeline") as logs,
        ):
            result = pipeline.collect_private(
                self.iptv,
                self.cfg,
                self.root,
                [D],
                D,
                {"tv": {str(i): "tv" for i in range(102)}},
                defaultdict(dict),
                Mock(),
                self.warning,
            )
        self.assertEqual(result["failure_counts"], {"HTTPError · HTTP 429": 51})
        self.assertEqual(len(result["private_failures"]), 50)
        first = result["private_failures"][0]
        self.assertEqual(
            (first["channel"], first["code"], first["day"]), ("tv", "0", str(D))
        )
        self.assertEqual(first["http"], 429)
        self.assertNotIn(AUTH, json.dumps(result) + str(logs.output))

    def test_channel_failure_preserves_http_status(self):
        self.iptv.channels.side_effect = Problem("解析失败")
        self.iptv.last_status = 200
        with self.assertRaises(Problem), self.assertLogs("iptv.pipeline"):
            self.execute()
        self.assertEqual(self.info["private_failures"][0]["http"], 200)

    def test_invalid_public_guide_is_nonfatal(self):
        with patch(
            "iptv.epg.download",
            side_effect=[b"<invalid", requests.Timeout(), b"<tv />"],
        ):
            pipeline.collect_public(Settings(), ["tv"], [D], {}, Mock(), self.warning)
        self.assertEqual(self.warning.call_count, 3)
        self.assertIn("Timeout", self.warning.call_args_list[1].args[0])

    def test_three_public_feeds_score_separately_even_with_same_id(self):
        options = defaultdict(dict)
        xml = b'<tv><programme channel="tv" start="20261220000000 +0800" stop="20261220010000 +0800"><title>One</title></programme></tv>'
        with patch("iptv.epg.download", return_value=xml):
            pipeline.collect_public(Settings(), ["tv"], [D], options, Mock(), self.fail)
        self.assertEqual(set(options["tv", D]), {"public:tv", "backup:tv", "extra:tv"})
        _, report = epg.choose({"private:1": schedule(), "extra:tv": schedule(1200)})
        self.assertTrue(report["scores"]["extra:tv"]["conflict"])
