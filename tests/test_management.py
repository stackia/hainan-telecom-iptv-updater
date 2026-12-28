import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import requests

from iptv.config import CST, EPG, M3U, Problem, Settings, read, write
from iptv.runner import Runner
from iptv.server import create_app, set_admin_password

AUTH = "01" * 80
PAT = "github_pat_" + "x" * 46
ADMIN = "test-password-123"
HEADERS = {"X-IPTV": "1"}


class Management(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.data = Path(temp.name)
        self.runner = Runner(self.data, self.data / "web")
        env = patch.dict(
            os.environ,
            {
                "IPTV_ADMIN_PASSWORD": ADMIN,
                "AUTHENTICATOR": "",
                "IPTV_PASSWORD": "",
                "GITHUB_EPG_PAT": "",
            },
        )
        env.start()
        self.addCleanup(env.stop)
        self.app = create_app(self.runner)
        self.client = self.app.test_client()

    def post(self, path, **data):
        return self.client.post("/api/" + path, json=data, headers=HEADERS)

    def login(self):
        self.assertEqual(self.post("login", password=ADMIN).status_code, 200)

    def test_login_required_and_csrf(self):
        for route in (
            "status",
            "comparison",
            "config",
            "quality",
            "playlist",
            "programmes",
        ):
            self.assertEqual(self.client.get("/api/" + route).status_code, 401)
        self.assertEqual(self.post("run").status_code, 401)
        self.assertEqual(self.post("login", password="bad").status_code, 401)
        self.login()
        self.assertEqual(
            self.client.post("/api/config", json={"publish": True}).status_code, 403
        )
        self.assertEqual(self.client.get("/api/status").status_code, 200)
        self.post("logout")
        self.assertEqual(self.client.get("/api/config").status_code, 401)

    def test_secret_handling_and_persistence(self):
        self.login()
        reply = self.post(
            "config", authenticator=AUTH, password="875124", pat=PAT, publish=True
        )
        self.assertEqual(reply.status_code, 200)
        self.assertEqual(reply.json["secrets"]["pat"], "saved")
        for route in ("config", "status", "comparison", "quality"):
            body = self.client.get("/api/" + route).text
            for secret in (AUTH, "875124", PAT, ADMIN):
                self.assertNotIn(secret, body)
        self.assertEqual((self.data / "config.json").stat().st_mode & 0o777, 0o600)
        self.post("config", history=2)
        cfg = Runner(self.data, self.data / "web").config
        self.assertEqual(cfg.authenticator, AUTH)
        self.assertEqual(cfg.history, 2)
        self.assertNotIn(PAT, repr(cfg))
        self.assertEqual(self.post("config", pat="").status_code, 400)
        self.assertEqual(self.post("config", pat="", publish=False).status_code, 200)
        self.assertEqual(read(self.data / "config.json")["pat"], "")

    def test_environment_has_priority_and_is_never_saved(self):
        self.login()
        with patch.dict(os.environ, {"AUTHENTICATOR": AUTH}):
            self.assertEqual(self.post("config", authenticator="").status_code, 400)
            self.assertEqual(
                self.post("config", history=0).json["secrets"]["authenticator"], "env"
            )
            self.assertNotIn(AUTH, (self.data / "config.json").read_text())

    def test_recover_when_pat_env_removed(self):
        with patch.dict(os.environ, {"GITHUB_EPG_PAT": PAT}):
            self.runner.configure({"publish": True})
        restarted = Runner(self.data, self.runner.output)
        with self.assertRaises(Problem):
            restarted.config.effective().validate()
        restarted.configure({"publish": False})
        self.assertFalse(restarted.config.publish)

    def test_validate_invalid_patch(self):
        self.login()
        for patch_data in [
            {"proxy": "file:///tmp/stuff"},
            {"public_url": "http://foo:pw@fake/"},
            {"history": True},
            {"repo": "foo/.."},
            {"epg_url": 'https://host/a"\n#private'},
            {"cron": "* * * * * *"},
            {"cron": "0 0 31 2 *"},
            {"history": 33},
            {"future": -1},
            {"delay_ms": 0},
            {"authenticator": "x"},
            {"password": "abc"},
            {"pat": "abc"},
            {"other": False},
            {"publish": True},
        ]:
            with self.subTest(patch_data=patch_data):
                self.assertEqual(self.post("config", **patch_data).status_code, 400)
        self.assertFalse((self.data / "config.json").exists())

    def test_private_feed_and_rotation(self):
        write(self.runner.output / M3U, b"private")
        write(self.runner.output / EPG, b"public")
        with self.client.get("/epg.xml.gz") as response:
            self.assertEqual(response.data, b"public")
        self.assertEqual(self.post("playlist-link").status_code, 401)
        self.login()
        url = self.post("playlist-link").json["path"]
        anonymous = self.app.test_client()
        with anonymous.get(url) as response:
            self.assertEqual(response.data, b"private")
        self.post("rotate-key")
        self.assertEqual(anonymous.get(url).status_code, 404)
        self.assertEqual(anonymous.get("/data/admin-password").status_code, 404)
        self.assertEqual(anonymous.get("/static/../config.json").status_code, 404)

    def test_password_reset_survives_restart_and_preserves_feed(self):
        new = "NewPass-123"
        key_file = self.data / "playlist-key"
        key = key_file.read_bytes()
        path = self.data / "admin-password"
        with patch.dict(os.environ, {"IPTV_ADMIN_PASSWORD": ""}):
            old_client = create_app(self.runner).test_client()
            old = path.read_text().strip()
            self.assertEqual(
                old_client.post(
                    "/api/login", json={"password": old}, headers=HEADERS
                ).status_code,
                200,
            )
            cookie = old_client.get_cookie("hn_iptv")
            set_admin_password(self.data, new)
            stored = path.read_text().strip()
            self.assertTrue(stored.startswith("scrypt:"))
            self.assertNotIn(new, stored)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            fresh = create_app(self.runner).test_client()
            fresh.set_cookie("hn_iptv", cookie.value)
            self.assertEqual(fresh.get("/api/status").status_code, 401)
            for value, expected in [(old, 401), (stored, 401), (new, 200)]:
                result = fresh.post(
                    "/api/login", json={"password": value}, headers=HEADERS
                )
                self.assertEqual(result.status_code, expected)
            self.assertEqual(fresh.get("/api/status").status_code, 200)
            self.assertEqual(key, key_file.read_bytes())

    def test_admin_reset_guards(self):
        path = self.data / "admin-password"
        with self.assertRaises(Problem):
            set_admin_password(self.data, "managed-by-env")
        self.assertFalse(path.exists())
        with patch.dict(os.environ, {"IPTV_ADMIN_PASSWORD": ""}):
            with self.assertRaises(Problem):
                set_admin_password(self.data, "short")
            self.assertFalse(path.exists())
            write(path, b"scrypt:32768:8:3$incomplete")
            with self.assertRaises(Problem):
                create_app(self.runner)
        self.client = create_app(self.runner).test_client()
        self.login()

    def test_inherited_acl_survives_replace_but_secrets_stay_private(self):
        path = self.runner.output / M3U
        write(path, b"old")
        with (
            patch.dict(os.environ, {"IPTV_INHERIT_PLAYLIST_ACL": "1"}),
            patch("iptv.config.os.fchmod", wraps=os.fchmod) as chmod,
        ):
            with path.open("rb") as reader:
                write(path, b"new", inherit_acl=True)
                self.assertEqual(reader.read(), b"old")
            self.assertEqual(path.read_bytes(), b"new")
            chmod.assert_not_called()
            write(self.data / "playlist-key", b"secret")
            self.assertEqual(chmod.call_count, 1)
            self.assertEqual(chmod.call_args.args[1], 0o600)
        with (
            patch.object(Path, "replace", side_effect=OSError),
            self.assertRaises(OSError),
        ):
            write(path, b"incomplete", inherit_acl=True)
        self.assertEqual(path.read_bytes(), b"new")
        self.assertEqual(list(path.parent.iterdir()), [path])

    def test_cron_uses_cst_and_single_flight(self):
        self.assertIsNone(self.runner.due)
        before = datetime(2026, 12, 20, 6, 44, tzinfo=CST)
        with patch("iptv.runner.now", return_value=before):
            self.runner.configure({"authenticator": AUTH})
        self.assertEqual(self.runner.due, before + timedelta(minutes=1))
        with (
            patch("iptv.runner.now", return_value=self.runner.due),
            patch.object(self.runner, "start") as call,
        ):
            self.runner.tick()
            self.runner.tick()
            call.assert_called_once_with("cron")
            self.assertEqual(self.runner.due, before + timedelta(days=1, minutes=1))
        self.runner.configure({"enabled": False})
        self.assertIsNone(self.runner.due)
        with patch("iptv.runner.threading.Thread.start"):
            self.runner.start()
            with self.assertRaises(Problem):
                self.runner.start()
            self.login()
            self.assertEqual(self.post("run").status_code, 409)

    def test_runner_redacts_upstream_exception(self):
        self.runner.configure({"authenticator": AUTH})
        with patch(
            "iptv.pipeline.run",
            side_effect=requests.ConnectionError("stb?userid=" + AUTH),
        ):
            result = self.runner.start("cli", background=False)
        self.assertEqual(result["status"], "error")
        self.assertFalse(self.runner.status()["running"])
        self.assertNotIn(AUTH, json.dumps(self.runner.status()))
        self.assertNotIn(AUTH, (self.data / "history.json").read_text())

    def test_config_cron(self):
        self.assertEqual(
            Settings(cron="0 0 * * *").next_time(
                datetime(2026, 12, 20, 20, tzinfo=CST)
            ),
            datetime(2026, 12, 21, tzinfo=CST),
        )
