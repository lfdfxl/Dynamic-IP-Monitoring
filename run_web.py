#!/usr/bin/env python3
"""Web 配置页面入口：强制只绑定 127.0.0.1，不对外提供访问。"""
from __future__ import annotations

import argparse
import subprocess
import sys
import urllib.request

from app import db
from app.web import app


def access_hint(port: int) -> str:
    """直接给出可复制的 SSH 隧道命令，自动探测 SSH 端口与公网 IP。"""
    ssh_port = ""
    try:
        output = subprocess.run(
            ["sshd", "-T"], capture_output=True, text=True, timeout=3
        ).stdout
        for line in output.splitlines():
            if line.startswith("port "):
                ssh_port = line.split()[1]
                break
    except Exception:
        pass
    if not ssh_port:
        ssh_port = "<你的SSH端口>"

    server_ip = ""
    try:
        server_ip = urllib.request.urlopen("https://api.ipify.org", timeout=3).read().decode("ascii").strip()
    except Exception:
        pass
    if not server_ip:
        server_ip = "<服务器公网IP>"

    return (
        "从你自己的电脑访问（在本机终端执行，不是在服务器上）：\n"
        f"  ssh -p {ssh_port} -L {port}:127.0.0.1:{port} root@{server_ip}\n"
        f"  然后本地浏览器打开 http://127.0.0.1:{port}\n"
        "  保持终端开着，用完按 Ctrl+C 关闭隧道。\n"
        "  （<服务器公网IP> 换成云控制台显示的公网 IP，即你平时 SSH 连接的地址。）"
    )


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
    print(access_hint(args.port))
    # 本地单用户场景用单线程即可，避免每请求创建线程带来的额外开销
    app.run(host="127.0.0.1", port=args.port, debug=False, threaded=False)


if __name__ == "__main__":
    main()
