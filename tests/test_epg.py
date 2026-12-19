import gzip
import itertools
import unittest
from datetime import date, timedelta
from xml.etree import ElementTree as ET

from defusedxml.common import EntitiesForbidden

from iptv.config import Problem
from iptv.epg import DAY, Slot, assess, build, choose, private_slots, public_slots

D = date(2026, 12, 20)


def schedule(title="新闻"):
    return [Slot(i * 3600, (i + 1) * 3600, title + str(i)) for i in range(24)]


class Quality(unittest.TestCase):
    def test_day_selection_does_not_count_raw_programmes(self):
        private = schedule()
        public = [Slot(i * 60, i * 60 + 60, "剧场") for i in range(200)]
        rows, summary = choose({"public:1": public, "private:1": private})
        self.assertEqual(rows, private)
        self.assertEqual(summary["source"], "private:1")
        self.assertEqual(summary["seconds"], DAY)

    def test_hainan_satellite_and_news(self):
        # Dec 20 sample: 07:33–18:22:30 missing on Hainan TV; public spans the gap.
        sparse = [Slot(0, 27180, "海南新闻联播"), Slot(66150, DAY, "天气预报")]
        complete = schedule()
        _, m = choose({"private:1": sparse, "public:2": complete})
        self.assertEqual(m["source"], "public:2")
        self.assertEqual(m["scores"]["private:1"]["gap"], 38970)
        _, m = choose({"public:2": complete, "private:1": complete})
        self.assertEqual(m["source"], "private:1")

    def test_titles_and_prime_time(self):
        generic = [Slot(a, b, "剧场") for a, b, _ in schedule()]
        self.assertLess(assess(generic)[1]["score"], assess(schedule())[1]["score"])
        self.assertLess(
            assess(schedule()[:18] + schedule()[19:])[1]["score"],
            assess(schedule()[1:])[1]["score"],
        )

    def test_fill_only_entire_programmes_in_gaps(self):
        private = schedule()
        del private[3]
        public = [
            Slot(10600, 10900, "不应截断"),
            Slot(10900, 12400, "纪录中国"),
            Slot(12400, 14430, "也不能截断"),
        ]
        rows, m = choose({"private": private, "public": public})
        self.assertIn(public[1], rows)
        self.assertNotIn(public[0], rows)
        self.assertNotIn(public[2], rows)
        self.assertEqual(m["added"], 1)
        self.assertTrue(all(x.stop <= y.start for x, y in itertools.pairwise(rows)))

    def test_overlap_never_inflates_coverage(self):
        a = Slot(0, 4000, "节目1")
        rows, m = assess(
            [
                a,
                a,
                Slot(2000, 8000, "冲突"),
                Slot(1000, 1000, "零"),
                Slot(0, DAY + 60, "越界"),
            ]
        )
        self.assertEqual(rows, [a])
        self.assertEqual(m["seconds"], 4000)

    def test_private_date_id_midnight_and_placeholder(self):
        v = {
            "channelID": "a",
            "currDate": "2026.12.20",
            "startTime": "23:00:00",
            "endTime": "00:00:00",
            "prevueName": "深度调查",
        }
        invalid = [
            dict(v, channelID="b"),
            dict(v, currDate="2026.12.19"),
            dict(v, prevueName="暂无节目"),
            dict(v, prevueName="rtsp://invalid"),
            dict(v, startTime="bad"),
            dict(v, endTime="21:00:00"),
            {},
        ]
        self.assertEqual(
            private_slots(invalid + [v], "a", D), [Slot(82800, DAY, "深度调查")]
        )

    def test_public_id_variants_timezone_and_boundaries(self):
        xml = """<tv>
        <programme channel="5" start="20261219160000 +0000" stop="20261219170000 +0000"><title>A</title></programme>
        <channel id="5"><display-name>CCTV-5</display-name></channel>
        <programme channel="CCTV-5高清" start="20261220000000 +0800" stop="20261220010000 +0800"><title>B</title></programme>
        <programme channel="CCTV-5＋高清" start="20261220233000 +0800" stop="20261221013000 +0800"><title>C</title></programme>
        <programme channel="东方卫视" start="20261220010000" stop="20261220020000"><title>不能给东方</title></programme>
        <programme channel="5" start="oops" stop="bad"><title>bad</title></programme>
        <programme channel="CCTV-4K" start="20261220010000" stop="20261220020000"><title>4K</title></programme>
        </tv>"""
        d2 = D + timedelta(days=1)
        rows = public_slots(
            xml.encode(), ["CCTV5", "CCTV5+", "东方", "CCTV4", "CCTV4K"], [D, d2]
        )
        self.assertEqual(len(rows), 5)
        self.assertEqual(rows["CCTV5", D, "5"], [Slot(0, 3600, "A")])
        self.assertEqual(rows["CCTV5+", d2, "CCTV-5＋高清"], [Slot(0, 5400, "C")])
        self.assertIn(("CCTV4K", D, "CCTV-4K"), rows)

    def test_unsafe_xml(self):
        xml = b'<!DOCTYPE tv [<!ENTITY x "hi">]><tv><channel id="e">&x;</channel></tv>'
        with self.assertRaises(EntitiesForbidden):
            public_slots(xml, [], [D])

    def test_stable_xmltv(self):
        args = (
            ["海南卫视", "无人台"],
            [D],
            {("海南卫视", D): {"private": schedule("新闻 & 观察")}},
        )
        data, report, total = build(*args)
        self.assertEqual(data, build(*args)[0])
        root = ET.fromstring(gzip.decompress(data))
        self.assertEqual(total, 24)
        self.assertEqual(
            root.findall("programme")[-1].get("stop"), "20261221000000 +0800"
        )
        self.assertEqual(root.find("programme/title").text, "新闻 & 观察0")
        self.assertEqual(report[str(D)]["无人台"]["source"], "missing")
        with self.assertRaises(Problem):
            build(["a"], [D], {})
