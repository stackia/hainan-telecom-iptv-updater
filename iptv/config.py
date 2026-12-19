"""Single-user, single-process configuration and atomic storage."""

import json
import os
import re
import tempfile
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from croniter import croniter

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "海南电信 IPTV.m3u8"
M3U = "hainan-telecom-iptv.m3u"
EPG = "epg.xml.gz"
CST = timezone(timedelta(hours=8))
SECRETS = {
    "authenticator": "AUTHENTICATOR",
    "password": "IPTV_PASSWORD",
    "pat": "GITHUB_EPG_PAT",
}


class Problem(Exception):
    """Safe, user-facing failure. Never include upstream bodies, URLs or secrets."""


def now():
    return datetime.now(CST)


def write(path, data, *, inherit_acl=False):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        temp = Path(f.name)
        try:
            # NamedTemporaryFile requests 0600. On fnOS an additional chmod
            # removes inherited app permissions, even for the same mode.
            if not inherit_acl:
                os.fchmod(f.fileno(), 0o600)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            f.close()
            temp.replace(path)
        finally:
            temp.unlink(missing_ok=True)


def save(path, data):
    write(path, json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode())


def read(path, default=None):
    try:
        return json.loads(path.read_bytes())
    except FileNotFoundError:
        return default


@dataclass(frozen=True)
class Settings:
    sync: bool = field(default_factory=lambda: os.getenv("IPTV_SYNC") == "1")
    repo: str = "stackia/hainan-telecom-iptv-updater"
    proxy: str = "http://192.168.50.2:5140/app/rtp2httpd"
    epg_url: str = ""
    official: bool = True
    public_url: str = "https://gitee.com/mytv-android/myepg/raw/master/output/epg.gz"
    backup_url: str = "https://raw.githubusercontent.com/fanmingming/live/main/e.xml"
    extra_url: str = "https://gitee.com/taksssss/tv/raw/main/epg/epgpw_cn.xml.gz"
    history: int = 7
    future: int = 2
    delay_ms: int = 250
    enabled: bool = True
    cron: str = "45 6,18 * * *"
    publish: bool = False
    authenticator: str = field(default="", repr=False)
    password: str = field(default="", repr=False)
    pat: str = field(default="", repr=False)

    def effective(self):
        return replace(
            self,
            **{k: os.getenv(env) or getattr(self, k) for k, env in SECRETS.items()},
        )

    def visible(self):
        d = asdict(self.effective())
        d["secrets"] = {
            k: "env" if os.getenv(env) else "saved" if d[k] else ""
            for k, env in SECRETS.items()
        }
        for k in SECRETS:
            del d[k]
        return d

    def updated(self, patch):
        fields = asdict(self)
        if not isinstance(patch, dict):
            raise Problem("设置格式不正确")
        for k, v in patch.items():
            if k not in fields or type(v) is not type(fields[k]):
                raise Problem("设置字段或类型不正确")
            if k in SECRETS and os.getenv(SECRETS[k]):
                raise Problem("环境变量管理的凭据不能在页面修改")
            fields[k] = v.strip() if isinstance(v, str) else v
        cfg = Settings(**fields)
        cfg.effective().validate()
        return cfg

    def next_time(self, base):
        return croniter(self.cron, base, max_years_between_matches=8).get_next(datetime)

    def validate(self, *, require_pat=True):
        if not re.fullmatch(r"[\w-]+/[\w.-]+", self.repo, re.ASCII) or self.repo.split(
            "/"
        )[1] in (".", ".."):
            raise Problem("请填写 GitHub 用户名/仓库名")
        for url in (
            self.proxy,
            self.public_url,
            self.backup_url,
            self.extra_url,
            self.epg_url,
        ):
            if not url:
                continue
            try:
                parsed = urlsplit(url)
                valid = (
                    parsed.scheme in ("https", "http")
                    and parsed.hostname
                    and not parsed.username
                    and parsed.port != 0
                )
            except ValueError:
                valid = False
            if not valid or len(url) > 2048 or re.search(r'[\s"<>\\#]', url):
                raise Problem("请填写有效的 HTTP 或 HTTPS 地址，无需账号密码")
        if self.proxy and "?" in self.proxy:
            raise Problem("反向代理地址不能包含查询参数")
        if (
            not 0 <= self.history <= 7
            or not 0 <= self.future <= 7
            or not 100 <= self.delay_ms <= 3000
        ):
            raise Problem("日期范围为 0–7 天，请求间隔为 100–3000 毫秒")
        try:
            if (
                len(self.cron.split()) != 5
                or len(self.cron) > 100
                or not re.fullmatch(r"[\d,*/ \-]+", self.cron)
            ):
                raise ValueError()
            self.next_time(now())
        except (KeyError, OverflowError, ValueError):
            raise Problem("无效的五段 Cron 表达式，如 45 6,18 * * *") from None
        if self.password and not re.fullmatch("[0-9]{6}", self.password):
            raise Problem("IPTV 密码应为 6 位数字")
        if self.authenticator and (
            len(self.authenticator) % 16
            or not re.fullmatch("[a-fA-F0-9]{16,4096}", self.authenticator)
        ):
            raise Problem("Authenticator 应为抓包得到的十六进制值，长度为 16 的倍数")
        if require_pat and self.publish and not self.pat:
            raise Problem("请先设置专用 GitHub PAT，再启用发布")
        if self.pat and not re.fullmatch(r"[A-Za-z0-9_]{20,512}", self.pat):
            raise Problem("GitHub PAT 格式不正确")
