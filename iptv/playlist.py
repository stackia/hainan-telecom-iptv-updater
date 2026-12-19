"""Keep public M3U and private replay URLs separate."""

import re
import unicodedata
from collections import defaultdict


def simplify_channel_name(name):
    name = unicodedata.normalize("NFKC", name).strip()
    name = re.sub(r"(超高清|高清测试|高清|标清)$", "", name)
    name = name.replace(" ", "").replace("-", "")
    name = "".join(
        ch
        for ch in unicodedata.normalize("NFKD", name)
        if not unicodedata.combining(ch)
    )
    name = name.upper()

    if name.startswith("IPTV") and len(name) > 4 and name[4] not in "+0123456789":
        name = name[4:]

    return name


RAW_CHANNEL_NAME_EQUIVALENTS = {
    "CGTN英语": "CGTN",
    "CGTN英文纪录": "CGTN 纪录",
    "CGTN西班牙语": "CGTN Español",
    "CGTN法语": "CGTN Français",
    "CGTN阿拉伯语": "CGTN العربية",
    "CGTN俄语": "CGTN РУССКИЙ",
    "海口1台": "海口-1",
    "海口2台": "海口-2",
    "海口3台": "海口-3",
    "三亚1台": "三亚-1",
    "儋州台": "儋州",
    "教育1": "CETV-1",
    "中国教育1台": "CETV-1",
}

CHANNEL_NAME_EQUIVALENTS = {
    simplify_channel_name(alias): simplify_channel_name(canonical)
    for alias, canonical in RAW_CHANNEL_NAME_EQUIVALENTS.items()
}


def canonicalize_channel_name(name):
    simplified = simplify_channel_name(name)
    return CHANNEL_NAME_EQUIVALENTS.get(simplified, simplified)


def extract_multicast_addr(url):
    match = re.match(r"^(?:igmp|rtp)://([^/?]+)", url)
    if match:
        return match.group(1)
    return None


def same_name(left, right):
    # Both CCTV-5 and CCTV-5+ are reported as CCTV5高清 by the STB.
    return canonicalize_channel_name(left) == canonicalize_channel_name(right) or (
        left == "CCTV5高清" and simplify_channel_name(right) == "CCTV5+"
    )


def parse_m3u_entries(m3u_content):
    entries = []
    current_extinf = None

    for index, line in enumerate(m3u_content.splitlines()):
        if line.startswith("#EXTINF"):
            current_extinf = line
            ext_index = index
            continue

        if line.startswith("rtp://") and current_extinf:
            multicast_addr = extract_multicast_addr(line)
            channel_name = (
                current_extinf.rsplit(",", 1)[1].strip()
                if "," in current_extinf
                else ""
            )
            match = re.search(r'\btvg-id="([^"]*)"', current_extinf)
            tvg_id = match[1] if match else ""
            entries.append(
                {
                    "extinf": current_extinf,
                    "line": ext_index,
                    "tvg_id": tvg_id,
                    "url": line,
                    "multicast_addr": multicast_addr,
                    "channel_name": channel_name,
                }
            )
            current_extinf = None
            continue

        if current_extinf and line and not line.startswith("#"):
            current_extinf = None

    return entries


def compare_channel_names(channels, m3u_content):
    m3u_entries = parse_m3u_entries(m3u_content)
    m3u_by_addr = {
        entry["multicast_addr"]: entry
        for entry in m3u_entries
        if entry["multicast_addr"]
    }

    results = []
    channel_list_only = []
    channel_addrs = set()
    summary = {
        "exact": 0,
        "equivalent": 0,
        "mismatch": 0,
        "channel_list_only": 0,
        "m3u_only": 0,
    }

    for channel in channels:
        multicast_addr = extract_multicast_addr(channel["ChannelURL"])
        if not multicast_addr:
            continue

        channel_addrs.add(multicast_addr)
        result = {
            "user_channel_id": channel["UserChannelID"],
            "multicast_addr": multicast_addr,
            "channel_list_name": channel["ChannelName"],
            "m3u_name": None,
            "status": "channel_list_only",
        }

        m3u_entry = m3u_by_addr.get(multicast_addr)
        if m3u_entry:
            result["m3u_name"] = m3u_entry["channel_name"]
            if channel["ChannelName"] == m3u_entry["channel_name"]:
                result["status"] = "exact"
            elif same_name(channel["ChannelName"], m3u_entry["channel_name"]):
                result["status"] = "equivalent"
            else:
                result["status"] = "mismatch"
        else:
            channel_list_only.append(
                {
                    "user_channel_id": channel["UserChannelID"],
                    "multicast_addr": multicast_addr,
                    "channel_list_name": channel["ChannelName"],
                }
            )

        results.append(result)

    # 同一组播地址可能有多个运营商名称，任一名称匹配就忽略其他别名的差异。
    matched_addrs = {
        result["multicast_addr"]
        for result in results
        if result["status"] in ("exact", "equivalent")
    }
    results = [
        result
        for result in results
        if result["status"] != "mismatch"
        or result["multicast_addr"] not in matched_addrs
    ]
    for result in results:
        summary[result["status"]] += 1

    m3u_only = [
        {
            "multicast_addr": entry["multicast_addr"],
            "m3u_name": entry["channel_name"],
        }
        for entry in m3u_entries
        if entry["multicast_addr"] and entry["multicast_addr"] not in channel_addrs
    ]
    summary["m3u_only"] = len(m3u_only)

    return {
        "summary": summary,
        "results": results,
        "channel_list_only": channel_list_only,
        "m3u_only": m3u_only,
    }


# Only add missing IDs to the private copy where the identity is known.
EXTRA_IDS = {
    "CCTV-4 欧洲": "CCTV4欧洲",
    "CCTV-4 美洲": "CCTV4美洲",
    "CGTN": "CGTN",
    "发现之旅测试": "发现之旅",
    "中学生测试": "中学生",
    "老故事测试": "老故事",
}


def prepare(channels, source, epg_url=""):
    """Return private M3U, EPG candidates by ID, and catch-up count."""
    by_addr = defaultdict(list)
    for channel in channels:
        addr = extract_multicast_addr(channel["ChannelURL"])
        if addr:
            by_addr[addr].append(channel)
    lines = source.splitlines()
    if epg_url:
        lines[0] = re.sub(r'\s+(?:x-tvg-url|url-tvg)="[^"]*"', "", lines[0])
        lines[0] += f' x-tvg-url="{epg_url}"'
    targets = {}
    count = 0
    for row in parse_m3u_entries(source):
        pos = row["line"]
        name = row["channel_name"]
        tvg = row["tvg_id"] or EXTRA_IDS.get(name)
        matches = by_addr[row["multicast_addr"]]
        named = [c for c in matches if same_name(c["ChannelName"], name)]
        if tvg:
            if not row["tvg_id"]:
                if 'tvg-id=""' in lines[pos]:
                    lines[pos] = lines[pos].replace('tvg-id=""', f'tvg-id="{tvg}"', 1)
                else:
                    lines[pos] = lines[pos].replace(" ", f' tvg-id="{tvg}" ', 1)
            ids = targets.setdefault(tvg, {})
            for c in named:
                ids[c["ChannelID"]] = c["ChannelName"]
        for c in named or matches:
            igmp, _, rtsp = c.get("ChannelSDP", "").partition("|")
            if extract_multicast_addr(igmp) != row[
                "multicast_addr"
            ] or not re.fullmatch(r'rtsp://[^"|\s]+', rtsp):
                continue
            length = int(c.get("TimeShiftLength") or 3600) // 2
            seek = "&" if "?" in rtsp else "?"
            replay = rtsp + seek + "playseek={utc:YmdHMS}-{utcend:YmdHMS}"
            if length > 0:
                replay += f"&r2h-seek-mode=range({length})"
            prefix, title = lines[pos].rsplit(",", 1)
            lines[pos] = f'{prefix} catchup="default" catchup-source="{replay}",{title}'
            count += 1
            break
    return "\n".join(lines) + "\n", targets, count
