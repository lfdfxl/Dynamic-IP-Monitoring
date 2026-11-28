#!/usr/bin/env bash
# 停止 systemd 服务与 crontab 规则；保留安装目录与数据，不删任何文件
set -euo pipefail

INSTALL_DIR="${1:-/opt/dynamic-ip-monitor}"

echo "将停止本工具的 systemd 服务并移除 crontab 规则。"
echo "安装目录及其中的数据会保留：$INSTALL_DIR"
read -r -p "确认继续？[y/N] " answer
case "$answer" in
  y|Y) ;;
  *) echo "已取消"; exit 0 ;;
esac

systemctl disable --now dynamic-ip-monitor dynamic-ip-monitor-web >/dev/null 2>&1 || true
rm -f /etc/systemd/system/dynamic-ip-monitor.service /etc/systemd/system/dynamic-ip-monitor-web.service
systemctl daemon-reload >/dev/null 2>&1 || true

CRON_TMP="$(mktemp)"
(crontab -l 2>/dev/null || true) | grep -v 'run_monitor.py --once' > "$CRON_TMP" || true
crontab "$CRON_TMP" 2>/dev/null || true
rm -f "$CRON_TMP"

echo "已停止服务与定时任务。如需彻底删除，请自行处理 $INSTALL_DIR。"
