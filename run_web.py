#!/usr/bin/env python3
"""Web 配置页面入口：强制只绑定 127.0.0.1，不对外提供访问。"""
from __future__ import annotations

import argparse
import sys

from app import db
from app.web import app


def main() -> None:
    parser = argparse.ArgumentParser(description="本地配置页面")
    parser.add_argument("--port", type=int, default=10053, help="本地监听端口，默认 10053")
    args = parser.parse_args()

    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except AttributeError:
        pass

    db.init_db()
    print(f"配置页面地址：http://127.0.0.1:{args.port}")
    # 本地单用户场景用单线程即可，避免每请求创建线程带来的额外开销
    app.run(host="127.0.0.1", port=args.port, debug=False, threaded=False)


if __name__ == "__main__":
    main()
