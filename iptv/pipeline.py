"""One pipeline run. Cache only programme data, never STB sessions or responses."""

import gzip
import logging
import os
import re
import time
import zlib
from collections import Counter, defaultdict
from datetime import timedelta
from xml.etree.ElementTree import ParseError

import requests

from . import epg, github, hnntv
from .config import EPG, M3U, Problem, now, read, save, write
from .playlist import compare_channel_names, parse_m3u_entries, prepare
from .provider import Provider

logger = logging.getLogger(__name__)


def private_failure(provider, exc, started, channel="", code="", day=None):
    # Never include exception text, response bodies, URLs or session data.
    response = getattr(exc, "response", None)
    status = response.status_code if response is not None else provider.last_status
    event = {
        "time": now().isoformat(timespec="seconds"),
        "channel": channel,
        "code": code,
        "day": str(day) if day else "",
        "ms": round((time.monotonic() - started) * 1000),
        "error": type(exc).__name__,
        "http": status if isinstance(status, int) else None,
    }
    logger.warning("专网请求失败 %r", event)
    return event


def collect_private(
    provider, cfg, cache, days, today, targets, candidates, progress, warn
):
    channels = {code: key for key, ids in targets.items() for code in ids}
    total = len(days) * len(channels)
    count = errors = hits = consecutive = restored = 0
    stopped = False
    failures = []
    counts = Counter()
    # Today first. Cache finished days only after a post-midnight refresh.
    for day in days:
        path = cache / f"{day}.json"
        saved = read(path, {})
        for code, key in channels.items():
            count += 1
            record = saved.get(code, {})
            cached = not record.get("final")
            if record.get("final") or stopped:
                hits += bool(record)
            else:
                started = time.monotonic()
                try:
                    rows = provider.programmes(code, day)
                    slots = epg.private_slots(rows, code, day)
                    if slots or not record:
                        cached = False
                        if day <= today and record:
                            fresh = len(slots)
                            slots = epg.restore_gaps(
                                slots, [epg.Slot(*s) for s in record["slots"]]
                            )
                            restored += len(slots) - fresh
                        record = saved[code] = {"final": day < today, "slots": slots}
                    consecutive = 0
                except (
                    requests.RequestException,
                    ValueError,
                    KeyError,
                    TypeError,
                    Problem,
                ) as exc:
                    consecutive += 1
                    errors += 1
                    event = private_failure(provider, exc, started, key, code, day)
                    label = event["error"]
                    if event["http"]:
                        label += f" · HTTP {event['http']}"
                    counts[label] += 1
                    if len(failures) < 50:
                        failures.append(event)
                    if isinstance(exc, Problem) or consecutive >= 5:
                        stopped = True
                        warn("专网节目接口持续失败，剩余频道改用缓存和公网源")
                time.sleep(cfg.delay_ms / 1000)
            if record.get("slots"):
                candidates[key, day][("cache:" if cached else "private:") + code] = [
                    epg.Slot(*s) for s in record["slots"]
                ]
            if count == total or count % 5 == 1:
                progress(
                    "private",
                    f"{day} · {count} / {total} · 命中缓存 {hits}",
                    count,
                    total,
                )
        save(path, saved)
    for path in cache.glob("????-??-??.json"):
        if path.stem < min(days).isoformat() or path.stem > max(days).isoformat():
            path.unlink()
    if errors:
        warn(f"专网节目请求失败 {errors} 次，已尝试其他来源")
    return {
        "cache_hits": hits,
        "restored": restored,
        "errors": errors,
        "private_failures": failures,
        "failure_counts": dict(counts),
    }


def collect_public(cfg, targets, days, candidates, progress, warn):
    for key, title, url in [
        ("public", "公网 A", cfg.public_url),
        ("backup", "公网 B", cfg.backup_url),
        ("extra", "公网 C", cfg.extra_url),
    ]:
        if not url:
            continue
        progress("public", f"下载并解析{title}")
        try:
            rows = epg.public_slots(epg.download(url), targets, days)
        except requests.RequestException as exc:
            code = (
                f"HTTP {exc.response.status_code}"
                if exc.response is not None
                else type(exc).__name__
            )
            warn(f"{title} 下载失败（{code}）")
            continue
        except (OSError, EOFError, zlib.error, ValueError, ParseError):
            warn(f"{title} 无法解析，请检查 XMLTV 或 gzip 文件")
            continue
        if not rows:
            warn(f"{title} 在日期范围内无匹配数据")
            continue
        for (channel, day, code), slots in rows.items():
            candidates[channel, day][key + ":" + code] = slots


def previous(path, targets, days, candidates, warn):
    """A same-date fallback, not a template for another day."""
    if not path.exists():
        return
    try:
        rows = epg.public_slots(gzip.decompress(path.read_bytes()), targets, days)
    except (OSError, EOFError, zlib.error, ValueError, ParseError):
        warn("上一版 EPG 无法解析，已忽略")
        return
    for (channel, day, _), slots in rows.items():
        options = candidates[channel, day]
        # Never let small score fluctuations lock in an old schedule.
        old = epg.assess(slots)[1]
        latest = max((epg.assess(s)[1]["score"] for s in options.values()), default=0)
        if not options or old["score"] > latest + 8:
            options["cache"] = slots


def summary(report):
    counts = Counter(x["source"].split(":")[0] for x in report.values())
    return {
        "channels": len(report) - counts["missing"],
        "targets": len(report),
        "good": sum(x["seconds"] >= 23 * 3600 for x in report.values()),
        "programmes": sum(x["count"] for x in report.values()),
        "filled": sum(x["added"] for x in report.values()),
        "sources": dict(counts),
    }


def check_replay_drop(old, new):
    # Ignore channels deliberately removed by the maintainer.
    def addresses(text, replay_only):
        return {
            x["multicast_addr"]
            for x in parse_m3u_entries(text)
            if not replay_only or 'catchup-source="' in x["extinf"]
        }

    expected = addresses(old, True) & addresses(new, False)
    if (
        len(expected) >= 10
        and len(expected & addresses(new, True)) < len(expected) * 0.7
    ):
        raise Problem("既有频道的回看匹配率低于 70%，保留旧列表，请检查专网返回的频道")


def run(cfg, data, output, progress, warn, update):
    cfg.validate()
    today = now().date()
    days = (
        [today]
        + [today - timedelta(days=i) for i in range(1, cfg.history + 1)]
        + [today + timedelta(days=i) for i in range(1, cfg.future + 1)]
    )
    progress("source", "读取公共 M3U")
    source, origin = github.playlist(cfg, data, warn, update)
    progress("playlist", "鉴权并读取专网频道")
    provider = Provider(cfg)
    try:
        started = time.monotonic()
        try:
            channels = provider.channels()
        except (
            requests.RequestException,
            Problem,
            ValueError,
            KeyError,
            TypeError,
        ) as exc:
            update(private_failures=[private_failure(provider, exc, started)])
            raise
        report = compare_channel_names(channels, source)
        save(data / "comparison.json", report)
        url = cfg.epg_url
        if not url and cfg.publish:
            url = f"https://raw.githubusercontent.com/{cfg.repo}/epg/{EPG}"
        private, targets, matched = prepare(channels, source, url)
        stats = {
            "origin": origin,
            "entries": len(parse_m3u_entries(source)),
            "channels": len(channels),
            "replay": matched,
            "comparison": report["summary"],
        }
        update(**stats)
        if not matched or not targets:
            raise Problem("未匹配到有效回看地址或 EPG 频道，保留原文件")
        if (output / M3U).exists():
            check_replay_drop((output / M3U).read_text(encoding="utf-8"), private)
        write(
            output / M3U,
            private.encode(),
            inherit_acl=os.getenv("IPTV_INHERIT_PLAYLIST_ACL") == "1",
        )
        update(playlist_at=now().isoformat(timespec="seconds"))
        candidates = defaultdict(dict)
        progress("private", "正在读取专网节目单")
        private_stats = collect_private(
            provider,
            cfg,
            data / "cache",
            days,
            today,
            targets,
            candidates,
            progress,
            warn,
        )
    finally:
        provider.session.close()
    update(**private_stats)
    progress("public", "检查公网源")
    if cfg.official:
        hnntv.collect(
            data / "cache" / "official",
            targets,
            days,
            today,
            candidates,
            progress,
            warn,
        )
    collect_public(cfg, targets, days, candidates, progress, warn)
    progress("merge", "比较每日节目覆盖与标题质量")
    previous(output / EPG, targets, days, candidates, warn)
    result, reports, total = epg.build(targets, days, candidates)
    stats = summary(reports[today.isoformat()])
    if (
        stats["good"] < len(targets) * 0.5
        or stats["sources"].get("cache", 0) > len(targets) * 0.4
    ):
        raise Problem("今日有效节目不足或大面积依赖旧数据，保留上一版 EPG 并停止发布")
    raw = gzip.decompress(result)
    if any(
        token and token.encode() in raw for token in (cfg.authenticator, cfg.pat)
    ) or re.search(rb"(?i)rtsp://|jsessionid=|catchup-source=|usertoken=", raw):
        raise Problem("EPG 内容异常，已阻止写入和上传")
    write(output / EPG, result)
    save(data / "quality.json", reports)
    update(
        epg_at=now().isoformat(timespec="seconds"),
        day=str(today),
        epg=stats,
        total=total,
        days=len(days),
        size=len(result),
    )
    progress("publish", "检查 GitHub 发布设置")
    if not cfg.publish:
        update(publication="off")
    elif origin in ("cache", "bundled"):
        update(publication="skipped")
    else:
        progress("publish", "正在同步 epg 分支")
        update(publication=github.publish(cfg, result))
