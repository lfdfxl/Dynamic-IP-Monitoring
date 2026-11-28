#!/usr/bin/env python3
"""监测程序入口：守护模式（默认）或单轮模式（crontab）。"""
from __future__ import annotations

import argparse
import sys

from app import db
from app.monitor import run_daemon, run_once


def main() -> None:
    parser = argparse.ArgumentParser(description="DDNS 动态 IP 白名单监测")
    parser.add_argument("--once", action="store_true", help="只执行一次监测后退出（适合 crontab）")
    parser.add_argument("--force", action="store_true", help="配合 --once：IP 未变化时也重新应用并通知")
    parser.add_argument("--interval", type=int, default=0, help="守护间隔秒数，0 表示读取配置（分钟）")
    args = parser.parse_args()

    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except AttributeError:
        pass

    db.init_db()

    if args.once:
        result = run_once(force=args.force)
        status = result.get("status")
        print(f"本轮结果: {status} - {result.get('message', result.get('ip', ''))}")
        sys.exit(0 if status != "error" else 1)

    settings = db.get_all_settings()
    interval = args.interval or max(30, int(settings.get("interval_minutes") or "5") * 60)
    run_daemon(interval)


if __name__ == "__main__":
    main()
