"""Day-level selection, with separate candidates for every upstream feed and ID."""

import gzip
import io
import re
import unicodedata
from collections import defaultdict
from datetime import datetime, time, timedelta
from typing import NamedTuple
from xml.etree import ElementTree as ET

import requests
from defusedxml import ElementTree as SafeET

from .config import CST, Problem

DAY = 86400
EMPTY = re.compile(
    r"^(?:暂无(?:节目|数据|预告|节目信息|节目预告)?|无节目|测试信号|精彩节目|精彩呈现|敬请期待|节目预告|以实际播出为准|no information|no program(?:me)?|[-—.]+)$",
    re.IGNORECASE,
)
GENERIC = re.compile(
    r"^(?:(?:午夜|白天|凌晨|上午|下午|黄金|晚间|剧场|白金|早间|午间|经典)?剧场|动画片|电视剧|电影|专题|纪录片|午夜特别编排|宣传片|频道宣传|广告|导视|节目单)$"
)
# No fuzzy substring matching: 东方 must not be confused with 东方卫视.
ALIASES = {
    "CGTN英语": "CGTN",
    "CGTN西班牙语": "CGTN西语",
    "CGTN阿拉伯语": "CGTN阿语",
    "CHC影迷电影": "CHC高清电影",
    "山东教育": "山东教育卫视",
    "中国教育一套": "中国教育1台",
    "CETV1": "中国教育1台",
    "CETV2": "中国教育2台",
    "CETV4": "中国教育4台",
    "海口1台": "海口1",
    "海口2台": "海口2",
    "海口3台": "海口3",
    "三亚1台": "三亚1",
    "儋州台": "儋州",
}


class Slot(NamedTuple):
    start: int
    stop: int
    title: str


def clean(title):
    title = " ".join((title or "").split())
    if (
        not title
        or len(title) > 512
        or EMPTY.fullmatch(title)
        or re.search(
            r"[\x00-\x1f\ufffe\uffff]|://|(?:token|userid|sessionid|authenticator)=",
            title,
            re.IGNORECASE,
        )
    ):
        return ""
    return title


def private_slots(rows, code, day):
    result = []
    expected = day.strftime("%Y.%m.%d")
    for row in rows:
        try:
            if row["channelID"] != code or row["currDate"] != expected:
                continue
            start = time.fromisoformat(row["startTime"])
            end = time.fromisoformat(
                "00:00:00" if row["endTime"] == "24:00:00" else row["endTime"]
            )
            a = start.hour * 3600 + start.minute * 60 + start.second
            b = end.hour * 3600 + end.minute * 60 + end.second
            if b in (0, DAY - 1) and a > 0:
                b = DAY
            title = clean(row["prevueName"])
            if title and a < b:
                result.append(Slot(a, b, title))
        except (KeyError, TypeError, ValueError, AttributeError):
            continue
    return result


def restore_gaps(fresh, older):
    """The STB can temporarily omit a just-ended show. Respect any new timing."""
    if not fresh:
        return []
    boundaries = {s.stop for s in fresh} | {0}
    starts = {s.start for s in fresh} | {DAY}
    return [
        *fresh,
        *(
            s
            for s in older
            if s.start in boundaries
            and s.stop in starts
            and all(s.stop <= r.start or s.start >= r.stop for r in fresh)
        ),
    ]


def normalize(name):
    name = unicodedata.normalize("NFKC", name).upper()
    name = re.sub(r"[\s\-]", "", name)
    name = re.sub(r"(?:超高清|高清|标清)$", "", name)
    if re.fullmatch(r"(?:.+卫视|CCTV16)4K", name):
        name = name[:-2]
    return ALIASES.get(name, name)


def download(url):
    limit = 64 * 1024 * 1024
    data = io.BytesIO()
    with requests.get(url, stream=True, timeout=(6, 25)) as response:
        response.raise_for_status()
        for chunk in response.iter_content(65536):
            data.write(chunk)
            if data.tell() > limit:
                raise ValueError("oversize")
    data.seek(0)
    if data.getvalue()[:2] == b"\x1f\x8b":
        with gzip.GzipFile(fileobj=data) as gz:
            raw = gz.read(limit + 1)
        if len(raw) > limit:
            raise ValueError("oversize")
        return raw
    return data.getvalue()


def timestamp(value):
    parts = value.split()
    if not re.fullmatch(r"\d{14}", parts[0]):
        raise ValueError
    zone = parts[1] if len(parts) > 1 else "+0800"
    if zone == "+0800":
        d = parts[0]
        return datetime.fromisoformat(d[:8] + "T" + d[8:])
    return (
        datetime.strptime(parts[0] + zone, "%Y%m%d%H%M%S%z")
        .astimezone(CST)
        .replace(tzinfo=None)
    )


def public_slots(xml, targets, days):
    """Read numeric or named XMLTV IDs. Files may interleave channels and programmes."""
    names = {normalize(key): key for key in targets}
    aliases = {}
    output = defaultdict(list)
    # Channel declarations may occur after their programmes. Keep only the
    # requested dates and resolve provider IDs after parsing.
    first, last = min(days), max(days)
    depth = 0
    for event, node in SafeET.iterparse(io.BytesIO(xml), events=("start", "end")):
        if event == "start":
            depth += 1
            if depth == 1:
                root = node
                if node.tag != "tv":
                    raise ValueError("not XMLTV")
            continue
        depth -= 1
        if depth != 1:
            continue
        if node.tag == "channel":
            code = node.get("id", "")
            found = {
                names[k]
                for n in node.findall("display-name")
                if (k := normalize(n.text or "")) in names
            }
            if len(found) == 1:
                aliases[code] = found.pop()
        elif node.tag == "programme":
            code = node.get("channel", "")
            try:
                a, b = timestamp(node.get("start", "")), timestamp(node.get("stop", ""))
                if (
                    a.date() <= last
                    and b.date() >= first
                    and a < b <= a + timedelta(days=1)
                ):
                    title = clean(node.findtext("title"))
                    if title and code:
                        start = a.hour * 3600 + a.minute * 60 + a.second
                        stop = start + int((b - a).total_seconds())
                        if a.date() in days:
                            output[code, a.date()].append(
                                Slot(start, min(DAY, stop), title)
                            )
                        if stop > DAY and b.date() in days:
                            output[code, b.date()].append(Slot(0, stop - DAY, title))
            except (IndexError, ValueError, OverflowError):
                pass
        root.remove(node)
    result = {}
    for (code, day), slots in output.items():
        target = names.get(normalize(code)) or aliases.get(code)
        if target:
            result[target, day, code] = slots
    return result


def assess(rows):
    """Score useful airtime, evening coverage, continuity and specificity."""
    slots = []
    end = covered = prime = generic = largest = overlap = 0
    for item in sorted(set(rows)):
        a, b, title = item
        if not 0 <= a < b <= DAY or not title:
            continue
        if a < end:
            overlap += min(end, b) - a
            continue
        largest = max(largest, a - end)
        slots.append(item)
        end = b
        duration = b - a
        covered += duration
        prime += max(0, min(b, 23 * 3600) - max(a, 18 * 3600))
        if GENERIC.fullmatch(title):
            generic += duration
    largest = max(largest, DAY - end)
    if not slots:
        return [], {"score": 0, "seconds": 0, "gap": DAY, "count": 0}
    unique = len({x.title for x in slots})
    score = (
        70 * covered / DAY
        + 15 * prime / (5 * 3600)
        + 10 * (1 - largest / DAY)
        + 5 * min(1, unique / 8)
    )
    score -= 20 * generic / DAY + min(20, overlap / 360) + max(0, 4 - unique) * 8
    return slots, {
        "score": round(max(0, score), 2),
        "seconds": covered,
        "gap": largest,
        "count": len(slots),
    }


def choose(candidates):
    """Never overlay competing schedules or cut a title to fit a gap."""
    ranked = []
    for source, rows in candidates.items():
        slots, metric = assess(rows)
        if slots:
            # Keep provider timing if the difference is within 1.5 points.
            priority = metric["score"] + (1.5 if source.startswith("private") else 0)
            ranked.append((priority, source, slots, metric))
    if not ranked:
        return [], {"source": "missing", "added": 0, **assess([])[1], "scores": {}}
    ranked.sort(key=lambda c: c[0], reverse=True)
    # A complete first-party HNNTV listing outranks third-party guides.
    official = next(
        (
            c
            for c in ranked
            if c[1].startswith("official")
            and c[3]["seconds"] >= 23 * 3600
            and c[3]["score"] >= 80
            and len(c[2]) >= 8
        ),
        None,
    )
    reference = official or next(
        (
            c
            for c in ranked
            if c[1].startswith("private")
            and c[3]["seconds"] >= 6 * 3600
            and len(c[2]) >= 8
        ),
        None,
    )
    if reference:
        starts = [s.start for s in reference[2]]
        for _, key, rows, metric in ranked:
            if len(rows) >= 8 and key.startswith(
                ("public", "backup", "extra", "cache")
            ):
                agree = sum(
                    any(abs(row.start - t) <= 90 for row in rows) for t in starts
                ) / len(starts)
                metric["agreement"] = round(100 * agree)
                metric["conflict"] = agree < 0.35
    _, source, primary, _ = official or next(
        c for c in ranked if not c[3].get("conflict")
    )
    picked = primary.copy()
    scores = {}
    for _, key, rows, metric in ranked:
        scores[key] = metric
        if key == source or metric.get("conflict"):
            continue
        for item in rows:
            if item.stop - item.start < 60 or GENERIC.fullmatch(item.title):
                continue
            if all(item.stop <= p.start or item.start >= p.stop for p in picked):
                picked.append(item)
    slots, metric = assess(picked)
    return slots, {
        "source": source,
        "added": len(slots) - len(primary),
        **metric,
        "scores": scores,
    }


def build(targets, days, candidates):
    tv = ET.Element("tv")
    reports = {}
    total = 0
    for tvg in targets:
        c = ET.SubElement(tv, "channel", id=tvg)
        ET.SubElement(c, "display-name", lang="zh").text = tvg
    for day in sorted(days):
        report = reports[day.isoformat()] = {}
        midnight = datetime.combine(day, time.min)

        def stamp(seconds, midnight=midnight):
            return (midnight + timedelta(seconds=seconds)).strftime(
                "%Y%m%d%H%M%S +0800"
            )

        for tvg in targets:
            slots, metrics = choose(candidates.get((tvg, day), {}))
            report[tvg] = metrics
            for a, b, title in slots:
                p = ET.SubElement(
                    tv, "programme", channel=tvg, start=stamp(a), stop=stamp(b)
                )
                ET.SubElement(p, "title", lang="zh").text = title
            total += len(slots)
    if total == 0:
        raise Problem("没有可发布的节目，保留上一版 EPG")
    raw = ET.tostring(tv, encoding="utf-8", xml_declaration=True)
    ET.fromstring(raw)
    return gzip.compress(raw, compresslevel=6, mtime=0), reports, total
