"""ZTE set-top-box protocol. Session cookies live only for one run."""

import json
import re
import secrets
from urllib.parse import parse_qs, urlsplit

import requests
from Crypto.Cipher import DES
from Crypto.Util.Padding import pad, unpad

from .config import Problem

EAS_IP = "10.255.75.70"
EAS = "http://zteepg.iptv.hk.hi.cn:8080/iptvepg/"
EPG = "http://10.255.79.11:8080/iptvepg/"
UA = "Mozilla/5.0 (X11; Linux x86_64; ChromiumBrowser) AppleWebKit/534.24 (KHTML, like Gecko) Safari/534.24 SkWebKit-HA-CU"


def parse_channels(html):
    # ChannelSDP contains private replay credentials. Never persist the response.
    rows = re.findall(r"jsSetConfig\('Channel', *'([^']+)'\)", html)
    try:
        channels = [
            json.loads("{" + re.sub(r"(,|^) *([a-zA-Z0-9]+) *=", r'\1"\2":', row) + "}")
            for row in rows
        ]
    except ValueError:
        raise Problem("无法解析专网频道列表") from None
    required = {"ChannelID", "ChannelName", "ChannelURL", "UserChannelID"}
    if not channels or any(not required.issubset(c) for c in channels):
        raise Problem("专网未返回有效的频道列表，请检查鉴权和代理")
    return channels


class Provider:
    def __init__(self, cfg):
        self.cfg = cfg
        self.last_status = None
        self.session = requests.Session()
        self.session.trust_env = False
        self.session.headers["User-Agent"] = UA

    def _request(self, method, url, **kwargs):
        if not url.startswith((EAS, EPG)):
            raise Problem("鉴权跳转地址不属于配置的 IPTV 服务")
        if self.cfg.proxy:
            url = f"{self.cfg.proxy.rstrip('/')}/http/{url[7:]}"
        self.last_status = None
        response = self.session.request(
            method, url, timeout=(5, 12), allow_redirects=False, **kwargs
        )
        self.last_status = response.status_code
        response.raise_for_status()
        return response

    def login(self):
        if not self.cfg.authenticator:
            raise Problem("请在凭据设置中填写 Authenticator")
        self.session.cookies.clear()
        # The original six-digit password is zero-padded to 24 bytes.
        # The last two EDE components are identical. Use the compatible
        # library primitive without monkey-patching DES3 globally.
        cipher = DES.new(
            (self.cfg.password or "123456").ljust(8, "0").encode(), DES.MODE_ECB
        )
        try:
            fields = (
                unpad(
                    cipher.decrypt(bytes.fromhex(self.cfg.authenticator)),
                    DES.block_size,
                )
                .decode()
                .split("$")
            )
            if len(fields) < 5:
                raise ValueError
        except ValueError:
            raise Problem("无法读取 Authenticator，请检查 IPTV 密码或抓包值") from None
        try:
            challenge = self._request(
                "GET",
                EAS + "platform/getencrypttoken.jsp",
                params={
                    "UserID": fields[2],
                    "Action": "Login",
                    "TerminalFlag": 1,
                    "TerminalOsType": 0,
                    "STBID": "",
                    "stbtype": "",
                    "skipSilentUser": 1,
                },
            )
            fields[0] = f"{secrets.randbelow(100000000):08d}"
            fields[1] = re.search(r"GetAuthInfo\('([^']*)'\)", challenge.text)[1]
            auth = self._request(
                "POST",
                EPG + "platform/auth.jsp",
                params={"easip": EAS_IP, "ipVersion": 4, "networkid": 1},
                data={
                    "UserID": fields[2],
                    "Authenticator": cipher.encrypt(
                        pad("$".join(fields).encode(), DES.block_size)
                    )
                    .hex()
                    .upper(),
                    "StbIP": fields[4],
                },
            )
            cookies = self.session.cookies
            cookies.set("JSESSIONID", cookies.pop("JSESSIONID"))
            redirect = re.search(
                r"window\.location(?:\.href)? *= *'([^']+)'", auth.text
            )[1]
            self._request("GET", redirect)
            args = parse_qs(urlsplit(redirect).query)
            data = {
                k: args[k][0]
                for k in ("UserToken", "UserID", "STBID", "easip", "networkid")
            }
            data.update(stbinfo="", prmid="", stbtype="Z86", drmsupplier="")
            portal = self._request(
                "POST", EPG + "function/funcportalauth.jsp", data=data
            )
            if portal.headers.get("X-Frame-UserToken") != data["UserToken"]:
                raise ValueError
        except (TypeError, KeyError, IndexError, ValueError):
            raise Problem("专网鉴权失败，请检查代理、IPTV 账号状态和凭据") from None

    def query(self, method, path, **kwargs):
        for attempt in range(2):
            res = self._request(method, EPG + path, **kwargs)
            if not re.search(
                r"qrcodeerror\.jsp|rebuildsession", res.text, re.IGNORECASE
            ):
                return res
            if not attempt:
                self.login()
        raise Problem("IPTV 会话失效，重新鉴权后仍不可用")

    def channels(self):
        self.login()
        return parse_channels(
            self.query(
                "POST",
                "function/frameset_builder.jsp",
                data={
                    "MAIN_WIN_SRC": "/iptvepg/frame1442/portal.jsp?tempno=-1",
                    "NEED_UPDATE_STB": "1",
                    "BUILD_ACTION": "FRAMESET_BUILDER",
                    "hdmistatus": "undefined",
                },
            ).text
        )

    def programmes(self, channel, day):
        res = self.query(
            "GET",
            "frame80/channel/ztedatajsp/prevueList.jsp",
            params={
                "pageIndex": 1,
                "pageSize": 999,
                "isAjax": 1,
                "isJson": -1,
                "curdate": day.strftime("%Y%m%d"),
                "channelID": channel,
            },
        )
        rows = res.json()["channelPrevueList"]
        if not isinstance(rows, list):
            raise TypeError("invalid prevue")
        return rows
