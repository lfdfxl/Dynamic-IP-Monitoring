#!/usr/bin/env bash
# 动态 IP 监测工具一键部署脚本
# 默认：systemd 守护（监测 + Web 两个服务常驻，无需手动启动）
# --lite：crontab 单轮 + Web 按需启动（最省资源，无常驻进程）
set -euo pipefail

MODE="systemd"
DRY_RUN=0
INSTALL_DIR="/opt/dynamic-ip-monitor"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

usage() {
  cat <<'EOF'
用法: sudo bash deploy/install.sh [选项]

选项:
  --systemd        默认。安装并启动 systemd 监测服务与本地 Web 服务
  --lite           轻量模式。安装 crontab 每 5 分钟单轮监测，Web 用 ./web.sh 按需启动
  --dry-run        只预览将要执行的操作，不改动系统（无需 root）
  --dir <路径>     安装目录，默认 /opt/dynamic-ip-monitor
  -h, --help       显示帮助

示例:
  sudo bash deploy/install.sh
  sudo bash deploy/install.sh --lite
  bash deploy/install.sh --dry-run
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --systemd) MODE="systemd"; shift ;;
    --lite) MODE="lite"; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --dir)
      [[ $# -ge 2 ]] || { echo "--dir 需要一个路径参数" >&2; exit 1; }
      INSTALL_DIR="$2"; shift 2
      ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $1" >&2; usage; exit 1 ;;
  esac
done

log() { echo "[$(date '+%H:%M:%S')] $*"; }

log "模式=$MODE  安装目录=$INSTALL_DIR  源码目录=$SRC_DIR"

if [[ $DRY_RUN -eq 0 ]]; then
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "需要 root 权限，请使用 sudo 执行" >&2
    exit 1
  fi
  command -v python3 >/dev/null 2>&1 || { echo "未找到 python3，请先安装" >&2; exit 1; }
  command -v tar >/dev/null 2>&1 || { echo "未找到 tar，请先安装" >&2; exit 1; }
fi

# 1. 复制源码（排除运行时数据、密钥、虚拟环境与缓存）
log "步骤 1/5：复制源码"
if [[ "$SRC_DIR" == "$INSTALL_DIR" ]]; then
  # 直接在安装目录运行时无需自我复制，否则 tar 会因目录变化报错
  log "源码目录与安装目录相同，跳过复制"
  if [[ $DRY_RUN -eq 1 ]]; then
    echo "[DRY-RUN] 将 deploy/web.sh 复制为 $INSTALL_DIR/web.sh 并设为可执行"
  else
    cp "$INSTALL_DIR/deploy/web.sh" "$INSTALL_DIR/web.sh"
    chmod +x "$INSTALL_DIR/web.sh"
  fi
elif [[ $DRY_RUN -eq 1 ]]; then
  echo "[DRY-RUN] 复制源码到 $INSTALL_DIR（排除 .venv / data / .workbuddy / __pycache__ / .git）"
  echo "[DRY-RUN] 将 deploy/web.sh 复制为 $INSTALL_DIR/web.sh 并设为可执行"
else
  mkdir -p "$INSTALL_DIR"
  tar --exclude='.venv' --exclude='data' --exclude='.workbuddy' \
      --exclude='__pycache__' --exclude='.git' --exclude='*.pyc' \
      -cf - -C "$SRC_DIR" . | tar -xf - -C "$INSTALL_DIR"
  cp "$INSTALL_DIR/deploy/web.sh" "$INSTALL_DIR/web.sh"
  chmod +x "$INSTALL_DIR/web.sh"
fi

# 2. 虚拟环境与依赖
log "步骤 2/5：创建虚拟环境并安装依赖"
if [[ $DRY_RUN -eq 1 ]]; then
  echo "[DRY-RUN] python3 -m venv $INSTALL_DIR/.venv"
  echo "[DRY-RUN] $INSTALL_DIR/.venv/bin/pip install -r $INSTALL_DIR/requirements.txt"
else
  python3 -m venv "$INSTALL_DIR/.venv"
  "$INSTALL_DIR/.venv/bin/pip" install --disable-pip-version-check -r "$INSTALL_DIR/requirements.txt"
fi

# 3. 初始化数据库（不创建管理员，首次访问 Web 时创建）
log "步骤 3/5：初始化数据库"
if [[ $DRY_RUN -eq 1 ]]; then
  echo "[DRY-RUN] cd $INSTALL_DIR && .venv/bin/python -c 'from app import db; db.init_db()'"
else
  (cd "$INSTALL_DIR" && "$INSTALL_DIR/.venv/bin/python" -c "from app import db; db.init_db()")
fi

# 4. 安装调度方式
if [[ "$MODE" == "systemd" ]]; then
  log "步骤 4/5：安装 systemd 服务"
  if [[ $DRY_RUN -eq 1 ]]; then
    echo "[DRY-RUN] 生成服务文件（路径替换为 $INSTALL_DIR）并安装到 /etc/systemd/system/"
    echo "[DRY-RUN] systemctl daemon-reload && enable --now dynamic-ip-monitor dynamic-ip-monitor-web"
  else
    sed "s|/opt/dynamic-ip-monitor|$INSTALL_DIR|g" \
      "$INSTALL_DIR/deploy/dynamic-ip-monitor.service" > /etc/systemd/system/dynamic-ip-monitor.service
    sed "s|/opt/dynamic-ip-monitor|$INSTALL_DIR|g" \
      "$INSTALL_DIR/deploy/dynamic-ip-monitor-web.service" > /etc/systemd/system/dynamic-ip-monitor-web.service
    systemctl daemon-reload
    systemctl enable dynamic-ip-monitor dynamic-ip-monitor-web
    systemctl restart dynamic-ip-monitor dynamic-ip-monitor-web
  fi
else
  log "步骤 4/5：安装 crontab 轻量定时（并停用 systemd 服务）"
  if [[ $DRY_RUN -eq 1 ]]; then
    echo "[DRY-RUN] systemctl disable --now dynamic-ip-monitor dynamic-ip-monitor-web（忽略不存在）"
    echo "[DRY-RUN] 写入 crontab: */5 * * * * cd $INSTALL_DIR && $INSTALL_DIR/.venv/bin/python run_monitor.py --once >> $INSTALL_DIR/data/cron.log 2>&1"
  else
    systemctl disable --now dynamic-ip-monitor dynamic-ip-monitor-web >/dev/null 2>&1 || true
    CRON_TMP="$(mktemp)"
    (crontab -l 2>/dev/null || true) | grep -v 'run_monitor.py --once' > "$CRON_TMP" || true
    echo "*/5 * * * * cd $INSTALL_DIR && $INSTALL_DIR/.venv/bin/python run_monitor.py --once >> $INSTALL_DIR/data/cron.log 2>&1" >> "$CRON_TMP"
    crontab "$CRON_TMP"
    rm -f "$CRON_TMP"
  fi
fi

# 5. 完成提示
log "步骤 5/5：完成"
if [[ $DRY_RUN -eq 1 ]]; then
  echo "[DRY-RUN] 预览结束，未对系统做任何改动。"
  exit 0
fi

# 自动探测 SSH 端口和公网 IP，直接给出可复制的完整命令，不要求用户翻文档
SSH_PORT="$(sshd -T 2>/dev/null | awk '$1=="port"{print $2; exit}')"
if [[ -z "$SSH_PORT" ]]; then
  SSH_PORT="$(ss -lntp 2>/dev/null | awk '/sshd/{for(i=1;i<=NF;i++) if($i ~ /:[0-9]+$/) {split($i,a,":"); print a[2]; exit}}')"
fi
[[ -z "$SSH_PORT" ]] && SSH_PORT="<你的SSH端口>"

SERVER_IP="$(curl -s --max-time 4 https://api.ipify.org 2>/dev/null || true)"
if [[ -z "$SERVER_IP" ]]; then
  SERVER_IP="$(curl -s --max-time 4 https://ifconfig.me 2>/dev/null || true)"
fi
[[ -z "$SERVER_IP" ]] && SERVER_IP="<服务器公网IP>"

echo
echo "===== 部署完成（$MODE 模式）====="
echo "安装目录: $INSTALL_DIR"
if [[ "$MODE" == "systemd" ]]; then
  echo "服务状态: systemctl status dynamic-ip-monitor dynamic-ip-monitor-web"
  echo "查看日志: journalctl -u dynamic-ip-monitor -f"
else
  echo "定时任务: 已写入 crontab（每 5 分钟单轮监测，无常驻进程）"
  echo "运行日志: tail -f $INSTALL_DIR/data/cron.log"
  echo "按需启动配置页: $INSTALL_DIR/web.sh"
fi
echo
echo "【怎么打开配置页面】"
echo "1. 在你自己的电脑上打开终端（不是服务器），执行："
echo "   ssh -p $SSH_PORT -L 50053:127.0.0.1:50053 root@$SERVER_IP"
echo "2. 保持这个终端窗口不要关闭，在本地浏览器打开："
echo "   http://127.0.0.1:50053"
echo "3. 首次访问会提示创建管理员账号，按提示设置即可（密码至少 8 位）。"
echo "4. 用完后回到终端按 Ctrl+C 关闭隧道。"
echo
echo "（上面 <服务器公网IP> 换成云控制台显示的公网 IP，也就是你平时 SSH 连接的那个地址。）"
echo "说明：配置页面只监听服务器本地 127.0.0.1:50053，不对外网开放。"
