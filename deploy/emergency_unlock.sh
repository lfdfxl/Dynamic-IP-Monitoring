#!/usr/bin/env bash
# 紧急解锁：删除 nftables 白名单表，立即恢复 SSH 正常访问。
# 场景：白名单模式下把自己锁在门外，通过云控制台 VNC 登录后执行本脚本。
set -uo pipefail

TABLE="inet dim_whitelist"

if ! command -v nft >/dev/null 2>&1; then
  echo "[错误] 未找到 nft 命令，无法自动解锁。" >&2
  echo "       请手动执行：nft delete table $TABLE" >&2
  exit 1
fi

if nft list table "$TABLE" >/dev/null 2>&1; then
  if nft delete table "$TABLE"; then
    echo "[成功] 已删除 $TABLE，SSH 已恢复为黑名单模式（fail2ban 仍生效）。"
    echo "       下一步：把你的公网 IP 加入白名单，再从 Web 后台切回白名单模式。"
  else
    echo "[错误] 删除表失败，请检查权限（是否 root）或手动执行：nft delete table $TABLE" >&2
    exit 1
  fi
else
  echo "[提示] 当前没有 $TABLE 白名单表，无需解锁。"
fi

echo
echo "当前 SSH 相关规则："
nft list ruleset 2>/dev/null | grep -A 20 -i 'dim_whitelist' || echo "（无 dim_whitelist 规则）"
