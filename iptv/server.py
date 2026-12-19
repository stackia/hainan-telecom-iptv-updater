"""Authenticated management API. Serve only the two explicit output files."""

import gzip
import os
import re
import secrets
import threading
import time
from collections import deque
from datetime import timedelta

from defusedxml import ElementTree as ET
from flask import Flask, request, send_file, session
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

from .config import EPG, M3U, Problem, read, write

ADMIN_HASH_METHOD = "scrypt:32768:8:3"


def get_secret(path):
    if not path.exists():
        write(path, (secrets.token_urlsafe(24) + "\n").encode())
    secret = path.read_text().strip()
    if len(secret) < 16:
        raise Problem(f"请检查 {path.name} 文件，密钥长度至少 16 位")
    return secret


def set_admin_password(data, password):
    """Replace only the console credential. Existing sessions end on restart."""
    if os.getenv("IPTV_ADMIN_PASSWORD"):
        raise Problem("当前由 IPTV_ADMIN_PASSWORD 管理密码，请修改环境变量")
    if len(password) < 10 or not password.strip():
        raise Problem("自定义管理密码至少需要 10 个字符")
    hashed = generate_password_hash(password, method=ADMIN_HASH_METHOD)
    write(data / "admin-password", (hashed + "\n").encode())


def admin_verifier(data):
    admin = os.getenv("IPTV_ADMIN_PASSWORD")
    if not admin:
        admin = get_secret(data / "admin-password")
        if admin.startswith("scrypt:"):
            if not re.fullmatch(
                re.escape(ADMIN_HASH_METHOD) + r"\$[A-Za-z0-9]{16}\$[0-9a-f]{128}",
                admin,
            ):
                raise Problem("管理密码哈希无效，请重新设置管理密码")
            return lambda password: check_password_hash(admin, password)
    if len(admin) < 12:
        raise Problem("管理密码至少需要 12 个字符")
    return lambda password: secrets.compare_digest(password.encode(), admin.encode())


def create_app(runner):
    app = Flask(__name__)
    app.json.sort_keys = False
    app.config.update(
        SECRET_KEY=secrets.token_bytes(32),
        MAX_CONTENT_LENGTH=32 * 1024,
        SESSION_COOKIE_NAME="hn_iptv",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=os.getenv("IPTV_HTTPS") == "1",
        PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
        SESSION_REFRESH_EACH_REQUEST=False,
    )
    verify_admin = admin_verifier(runner.data)
    key_path = runner.data / "playlist-key"
    get_secret(key_path)
    failures = deque(maxlen=12)
    guard = threading.Lock()

    @app.after_request
    def headers(r):
        r.headers["Content-Security-Policy"] = (
            "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        )
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["Referrer-Policy"] = "no-referrer"
        r.headers["Cache-Control"] = "no-store"
        return r

    @app.errorhandler(Problem)
    def invalid(exc):
        return {"error": str(exc)}, 400

    @app.errorhandler(HTTPException)
    def http_error(exc):
        return {"error": exc.name}, exc.code

    @app.before_request
    def authenticate():
        if request.method not in ("GET", "HEAD") and (
            request.headers.get("X-IPTV") != "1" or not request.is_json
        ):
            return {"error": "请求格式不正确"}, 403
        if (
            request.path.startswith("/api/")
            and request.path != "/api/login"
            and not session.get("admin")
        ):
            return {"error": "请登录"}, 401

    @app.get("/")
    def index():
        return app.send_static_file("index.html")

    @app.get("/healthz")
    def health():
        return {"ok": True}

    @app.post("/api/login")
    def login():
        body = request.get_json()
        pwd = body.get("password") if isinstance(body, dict) else None
        with guard:
            current = time.monotonic()
            if len(failures) == failures.maxlen and failures[0] > current - 60:
                return {"error": "尝试过于频繁，请稍后再试"}, 429
            if not isinstance(pwd, str) or not verify_admin(pwd):
                failures.append(current)
                return {"error": "管理密码不正确"}, 401
            failures.clear()
            session.clear()
            session.permanent = True
            session["admin"] = True
        return {"ok": True}

    @app.post("/api/logout")
    def logout():
        session.clear()
        return {"ok": True}

    @app.get("/api/status")
    def status():
        return runner.status()

    @app.route("/api/config", methods=["GET", "POST"])
    def config():
        if request.method == "POST":
            return runner.configure(request.get_json())
        return runner.config.visible()

    @app.get("/api/comparison")
    def comparison():
        return read(runner.data / "comparison.json", {})

    @app.get("/api/quality")
    def quality():
        return read(runner.data / "quality.json", {})

    @app.get("/api/programmes")
    def programmes():
        day = request.args.get("day", "").replace("-", "")
        tvg = request.args.get("id")
        if len(day) != 8 or not day.isdigit() or not tvg:
            raise Problem("日期或频道无效")
        rows = []
        if (runner.output / EPG).exists():
            with gzip.open(runner.output / EPG) as f:
                for _, p in ET.iterparse(f):
                    if p.tag != "programme":
                        continue
                    a, b = p.get("start"), p.get("stop")
                    if p.get("channel") == tvg and a.startswith(day):
                        rows.append(
                            [
                                a[8:10] + ":" + a[10:12],
                                b[8:10] + ":" + b[10:12]
                                if b.startswith(day)
                                else "24:00",
                                p.findtext("title"),
                            ]
                        )
                    p.clear()
        return {"rows": rows}

    @app.post("/api/run")
    def run():
        try:
            runner.start()
        except Problem as exc:
            return {"error": str(exc)}, 409
        return {"ok": True}, 202

    @app.post("/api/playlist-link")
    def link():
        return {"path": f"/feed/{get_secret(key_path)}/{M3U}"}

    @app.post("/api/rotate-key")
    def rotate():
        write(key_path, (secrets.token_urlsafe(24) + "\n").encode())
        return {"ok": True}

    def artifact(filename):
        path = runner.output / filename
        if not path.is_file():
            return {"error": "文件尚未生成"}, 404
        return send_file(
            path.resolve(),
            mimetype="application/gzip" if filename == EPG else "audio/x-mpegurl",
            as_attachment=True,
            download_name=filename,
        )

    @app.get("/api/playlist")
    def playlist():
        return artifact(M3U)

    @app.get("/feed/<token>/" + M3U)
    def feed(token):
        if not secrets.compare_digest(get_secret(key_path).encode(), token.encode()):
            return {"error": "Not Found"}, 404
        return artifact(M3U)

    @app.get("/" + EPG)
    def guide():
        return artifact(EPG)

    return app
