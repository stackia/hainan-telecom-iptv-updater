"""Broadcaster's public programme guide at https://newapp.hnntv.cn/programme.html."""

import time

import requests

from .config import read, save
from .epg import Slot, private_slots

BASE = "https://newapp.hnntv.cn/mi4-web/tv/"
CHANNELS = {
    "海南卫视",
    "三沙卫视",
    "海南自贸",
    "海南新闻",
    "海南社会与法",
    "海南文旅",
    "海南少儿",
}


def parse_menu(data, code, day):
    if data.get("date") != day.isoformat():
        return []
    # Only retain the schedule fields. The response also has signed media URLs.
    rows = [
        {
            "currDate": day.strftime("%Y.%m.%d"),
            "channelID": str(r["chanel_id"]),
            "startTime": r["start_hhmiss"],
            "endTime": r["end_hhmiss"],
            "prevueName": r["menu_name"],
        }
        for r in data.get("list") or []
        if r.get("start_mmdd") == day.strftime("%m-%d")
    ]
    return private_slots(rows, str(code), day)


def fetch(session, endpoint, **params):
    response = session.get(
        BASE + endpoint, params={**params, "wbId": 1}, timeout=(5, 8)
    )
    response.raise_for_status()
    obj = response.json()
    if obj.get("code") != 0:
        raise ValueError
    return obj


def collect(cache, targets, days, today, candidates, progress, warn):
    wanted = CHANNELS.intersection(targets)
    if not wanted:
        return
    errors = (
        requests.RequestException,
        KeyError,
        TypeError,
        ValueError,
        AttributeError,
    )
    with requests.Session() as session:
        progress("public", "读取海南广播电视总台频道")
        try:
            stations = fetch(session, "get_chanel_list", type=2, chanel_type=0)["list"]
            channels = {
                c["chanel_name"]: c["chanel_id"]
                for c in stations
                if c["chanel_name"] in wanted
            }
            if not channels:
                raise ValueError
        except errors:
            warn("海南台官方节目单不可用，改用其他来源")
            return
        failed = consecutive = 0
        for day in days:
            progress("public", f"海南台官方节目单 · {day}")
            path = cache / f"{day}.json"
            archive = read(path, {})
            for name, code in channels.items():
                rows = archive.get(name)
                if not rows and consecutive < 3:
                    try:
                        data = fetch(
                            session,
                            "get_menu_list_by_date",
                            chanel_id=code,
                            date=str(day),
                            days=1,
                        )
                        rows = parse_menu(data.get("data") or {}, code, day)
                        consecutive = 0
                    except errors:
                        consecutive += 1
                        failed += 1
                    time.sleep(0.2)
                if rows:
                    candidates[name, day]["official:" + str(code)] = [
                        Slot(*x) for x in rows
                    ]
                    if day < today:
                        archive[name] = rows
            if archive:
                save(path, archive)
        for path in cache.glob("????-??-??.json"):
            if path.stem < min(days).isoformat():
                path.unlink()
        if failed:
            warn(f"海南台官方节目请求失败 {failed} 次，缺失部分使用其他来源")
