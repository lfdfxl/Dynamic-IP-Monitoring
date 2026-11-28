#!/usr/bin/env bash
# 按需启动本地配置页面（轻量模式使用；部署脚本会把它复制到安装目录根目录）
set -euo pipefail

cd "$(dirname "$0")"

if [[ ! -x .venv/bin/python ]]; then
  echo "未找到虚拟环境，请先执行 install.sh" >&2
  exit 1
fi

echo "配置页面监听 127.0.0.1:10053，用完按 Ctrl+C 退出。"
exec .venv/bin/python run_web.py --port 10053
