"""Run the pipeline once, or serve the NAS dashboard and its scheduler."""

import argparse
import fcntl
import getpass
import logging
import os
from pathlib import Path

from iptv.config import ROOT, Problem
from iptv.runner import Runner

logger = logging.getLogger(__name__)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--serve", action="store_true", help="Web 管理和定时任务")
    mode.add_argument(
        "--set-admin-password", action="store_true", help="交互式修改管理台密码"
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    os.umask(0o077)
    data = Path(os.getenv("IPTV_DATA", ROOT / "data"))
    output = Path(os.getenv("IPTV_OUTPUT", ROOT / "web"))
    data.mkdir(parents=True, exist_ok=True)
    if args.set_admin_password:
        from iptv.server import set_admin_password

        password = getpass.getpass("新管理密码（至少 10 个字符）：")
        if password != getpass.getpass("再次输入新密码："):
            raise Problem("两次输入不一致，密码未修改")
        set_admin_password(data, password)
        logger.info("已保存新密码的哈希，重启管理台后生效")
        return 0
    with (data / "pipeline.lock").open("a") as lock:
        os.fchmod(lock.fileno(), 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Problem("已有实例使用此数据目录，请通过 Web UI 触发任务") from None
        runner = Runner(data, output)
        if not args.serve:
            result = runner.start("cli", background=False)
            if "comparison" in result:
                logger.info("频道对比 %s", result["comparison"])
            if "epg" in result:
                logger.info("今日 EPG %s", result["epg"])
            return int(result["status"] == "error")
        from waitress import serve

        from iptv.server import create_app

        app = create_app(runner)
        if not os.getenv("IPTV_ADMIN_PASSWORD"):
            logger.info("管理台凭据文件为 %s", data / "admin-password")
        runner.schedule()
        serve(
            app, host=args.host, port=args.port, threads=4, max_request_body_size=32768
        )
        return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Problem as exc:
        raise SystemExit(str(exc)) from None
