"""Single-writer scheduler and status snapshots for CLI and Web."""

import logging
import threading
from dataclasses import asdict

import requests

from . import pipeline
from .config import EPG, M3U, Problem, Settings, now, read, save

logger = logging.getLogger(__name__)


def stamp():
    return now().isoformat(timespec="seconds")


class Runner:
    def __init__(self, data, output):
        self.data, self.output = data, output
        self.lock = threading.RLock()
        self.config = Settings(**read(data / "config.json", {}))
        # Keep the console available to replace a removed environment PAT.
        self.config.effective().validate(require_pat=False)
        self.history = read(data / "history.json", [])
        self.current = None
        self.due = None
        self.reschedule()

    def reschedule(self):
        cfg = self.config.effective()
        self.due = cfg.next_time(now()) if cfg.enabled and cfg.authenticator else None

    def configure(self, patch):
        with self.lock:
            cfg = self.config.updated(patch)
            save(self.data / "config.json", asdict(cfg))
            self.config = cfg
            self.reschedule()
            return cfg.visible()

    def status(self):
        with self.lock:
            return {
                "running": self.current is not None,
                "current": dict(self.current) if self.current else None,
                "history": list(self.history),
                "next": self.due.isoformat() if self.due else None,
                "ready": bool(self.config.effective().authenticator),
                "playlist": (self.output / M3U).is_file(),
                "epg": (self.output / EPG).is_file(),
                "today": str(now().date()),
            }

    def update(self, **fields):
        with self.lock:
            self.current.update(fields)

    def progress(self, stage, message, done=0, total=0):
        if stage != self.current["stage"]:
            logger.info("%s · %s", stage, message)
        self.update(stage=stage, message=message, done=done, steps=total)

    def warn(self, message):
        self.update(warnings=[*self.current["warnings"], message])
        logger.warning("%s", message)

    def execute(self, cfg):
        try:
            pipeline.run(
                cfg, self.data, self.output, self.progress, self.warn, self.update
            )
            self.update(
                status="warning" if self.current["warnings"] else "success",
                message="处理完成",
            )
        except Problem as exc:
            self.update(status="error", message=str(exc))
        except requests.RequestException as exc:
            code = (
                exc.response.status_code
                if exc.response is not None
                else type(exc).__name__
            )
            self.update(
                status="error",
                message=f"网络请求失败（{code}），请检查本阶段的连接设置",
            )
        except Exception as exc:  # noqa: BLE001 - redact third-party errors at job boundary
            # URLs, upstream bodies and tracebacks can contain credentials.
            self.update(
                status="error",
                message=f"处理失败（{type(exc).__name__}），请检查数据和存储权限",
            )
        finally:
            with self.lock:
                item = self.current
                self.current = None
                item["finished"] = stamp()
                self.history = [item, *self.history[:29]]
                logger.info("%s · %s", item["status"], item["message"])
                save(self.data / "history.json", self.history)
        return item

    def start(self, trigger="manual", background=True):
        with self.lock:
            if self.current:
                raise Problem("已有任务正在运行")
            cfg = self.config.effective()
            if not cfg.authenticator:
                raise Problem("请先在设置中填写 Authenticator")
            self.current = {
                "started": stamp(),
                "trigger": trigger,
                "status": "running",
                "warnings": [],
                "stage": "",
                "message": "准备开始",
                "done": 0,
                "steps": 0,
            }
        if not background:
            return self.execute(cfg)
        threading.Thread(
            target=self.execute, args=(cfg,), daemon=True, name="pipeline"
        ).start()

    def tick(self):
        with self.lock:
            if self.due and now() >= self.due:
                self.reschedule()
                if not self.current:
                    self.start("cron")

    def schedule(self):
        stop = threading.Event()

        def loop():
            while not stop.wait(2):
                self.tick()

        threading.Thread(target=loop, daemon=True, name="scheduler").start()
        return stop
