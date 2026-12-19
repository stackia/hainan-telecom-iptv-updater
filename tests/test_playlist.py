import unittest
from urllib.parse import unquote

from iptv.config import SOURCE, Problem
from iptv.github import validate_source
from iptv.playlist import compare_channel_names, parse_m3u_entries, prepare
from iptv.provider import parse_channels
from tools.download_logos import MIRROR, PREFIX, upstream_urls

SOURCE_TEXT = """#EXTM3U x-tvg-url="https://example.org/guide"
#EXTINF:-1 tvg-id="CCTV5+" tvg-logo="station.png",CCTV-5+
# a comment
rtp://239.0.0.1:1234/?fcc=example
#EXTINF:-1 tvg-id="文昌",文昌
rtp://239.0.0.2:1234/
"""


def channel(name, code, address="239.0.0.1:1234"):
    return {
        "ChannelID": code,
        "ChannelName": name,
        "UserChannelID": "5",
        "ChannelURL": "igmp://" + address,
        "ChannelSDP": f"igmp://{address}|rtsp://example/{code}?token=test",
        "TimeShiftLength": "3600",
    }


class Playlist(unittest.TestCase):
    def test_logo_downloads_from_mirror_and_legacy_names(self):
        source = f'''tvg-logo="{MIRROR}CCTV5%2B.png"
            tvg-logo="{PREFIX}CCTV5+.png"
            tvg-logo="{MIRROR}%E6%B5%B7%E5%8D%97.png"
            tvg-logo="" tvg-logo="https://example.org/logo.png"'''
        self.assertEqual(
            {unquote(s) for s in upstream_urls(source)},
            {PREFIX + "CCTV5+.png", PREFIX + "海南.png"},
        )
        with self.assertRaises(ValueError):
            upstream_urls(f'tvg-logo="{MIRROR}..%2Funsafe.png"')

    def test_alias_collision_and_new_channel(self):
        ch = [
            channel("CCTV5高清", "real"),
            channel("直播室", "wrong"),
            channel("other", "new", "239.0.0.9:1234"),
        ]
        report = compare_channel_names(ch, SOURCE_TEXT)
        self.assertEqual(
            report["summary"],
            {
                "exact": 0,
                "equivalent": 1,
                "mismatch": 0,
                "channel_list_only": 1,
                "m3u_only": 1,
            },
        )
        out, t, n = prepare(ch, SOURCE_TEXT, "https://nas/epg.xml.gz")
        self.assertEqual(n, 1)
        self.assertEqual(t, {"CCTV5+": {"real": "CCTV5高清"}, "文昌": {}})
        self.assertIn('x-tvg-url="https://nas/epg.xml.gz"', out)
        self.assertIn('tvg-logo="station.png"', out)
        self.assertIn(
            "&playseek={utc:YmdHMS}-{utcend:YmdHMS}&r2h-seek-mode=range(1800)", out
        )
        self.assertIn("real?token=test", out)
        self.assertNotIn("wrong", out)
        self.assertTrue(out.endswith("rtp://239.0.0.2:1234/\n"))
        self.assertNotIn("token", str(report))

    def test_mismatch_no_wrong_guide(self):
        c = channel("错台", "a")
        c["TimeShiftLength"] = "0"
        out, t, n = prepare([c], SOURCE_TEXT)
        self.assertEqual(n, 1)
        self.assertEqual(t["CCTV5+"], {})
        self.assertNotIn("r2h-seek-mode", out)
        self.assertEqual(
            compare_channel_names([c], SOURCE_TEXT)["summary"]["mismatch"], 1
        )

    def test_parse_stb(self):
        src = """jsSetConfig('Channel', 'ChannelID="id",ChannelURL="igmp://foo",UserChannelID="1",ChannelName="海南新闻"')"""
        self.assertEqual(parse_channels(src)[0]["ChannelName"], "海南新闻")
        with self.assertRaises(Problem):
            parse_channels("login required")

    def test_public_private_separation(self):
        public = validate_source(SOURCE.read_bytes())
        self.assertTrue(parse_m3u_entries(public))
        with self.assertRaises(Problem):
            validate_source(
                prepare([channel("CCTV5高清", "id")], SOURCE_TEXT)[0].encode()
            )
        with self.assertRaises(Problem):
            validate_source(b"#EXTM3U\n#EXTINF:-1,Broken\n")

    def test_private_id_only(self):
        src = SOURCE_TEXT.replace('tvg-id="CCTV5+"', 'tvg-id=""').replace(
            ",CCTV-5+", ",CCTV-4 欧洲"
        )
        text, targets, _ = prepare([], src)
        self.assertIn('tvg-id="CCTV4欧洲"', text)
        self.assertIn("CCTV4欧洲", targets)
        self.assertNotIn("CCTV4欧洲", src)
