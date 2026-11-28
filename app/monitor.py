"""监测主逻辑：解析 DDNS IP → 更新 fail2ban 白名单 → 发送通知邮件。"""
from __future__ import annotations

import time
from datetime import datetime
from typing import Any

from . import db
from .ddns import resolve_current_ip
from .fail2ban import apply_whitelist
from .mailer import send_update_mail


def log(level: str, message: str) -> None:
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        print(f"[{stamp}] [{level}] {message}", flush=True)
    except UnicodeEncodeError:
        print(f"[{stamp}] [{level}] {message.encode('ascii', 'replace').decode()}", flush=True)
    try:
        db.add_log(level, message)
    except Exception:
        pass


def run_once(force: bool = False) -> dict[str, Any]:
    """执行单轮监测。force=True 时即使 IP 未变化也重新应用白名单并通知。"""
    settings = db.get_all_settings()
    if settings.get("ip_source") != "dnspod" and not settings.get("ddns_host", "").strip():
        log("ERROR", "未配置 DDNS 域名，跳过本轮监测")
        return {"status": "error", "message": "未配置 DDNS 域名"}

    ip, note = resolve_current_ip(settings)
    if not ip:
        log("ERROR", f"公网 IP 解析失败：{note}")
        return {"status": "error", "message": note}

    last_ip = db.get_state("last_ip", "")
    check_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    db.set_state("last_check", check_time)

    if ip == last_ip and not force:
        log("INFO", f"IP 未变化（{ip}），{note}")
        return {"status": "unchanged", "ip": ip, "message": note}

    if force and ip == last_ip:
        log("INFO", f"强制刷新白名单（IP 仍为 {ip}）；{note}")
    else:
        log("INFO", f"检测到 IP 变化：{last_ip or '(首次同步)'} → {ip}；{note}")
    result = apply_whitelist(settings, ip)
    level = "INFO" if result.get("reloaded") else "WARNING"
    log(level, f"fail2ban 白名单：{result['detail']}")

    db.set_state("last_ip", ip)
    db.set_state("last_ip_change", check_time)
    db.set_state("current_ignore", " ".join(result.get("ips", [])))

    if settings.get("mail_enabled") == "1":
        ok, message = send_update_mail(
            settings,
            last_ip,
            ip,
            str(result["detail"]),
            check_time,
            list(result.get("ips", [])),
        )
        log("INFO" if ok else "WARNING", f"通知邮件：{message}")

    return {
        "status": "changed",
        "old_ip": last_ip,
        "ip": ip,
        "whitelist": result,
        "message": note,
        "check_time": check_time,
    }


def run_daemon(interval_seconds: int) -> None:
    """常驻循环监测，interval_seconds 为每轮间隔。"""
    interval = max(30, int(interval_seconds))
    log("INFO", f"监测守护启动，每 {interval} 秒检查一次")
    try:
        while True:
            try:
                run_once()
            except Exception as exc:
                log("ERROR", f"监测过程异常：{exc}")
            time.sleep(interval)
    except KeyboardInterrupt:
        log("INFO", "收到中断信号，监测守护已停止")
