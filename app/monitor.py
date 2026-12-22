"""监测主逻辑：多目标并发解析 → 汇聚 fail2ban 白名单 → 发送通知邮件。"""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import Any

from . import db, dns_providers, security
from .access_control import MODE_BLACKLIST, MODE_WHITELIST, apply_mode, current_state, normalize_mode
from .ddns import resolve_dns
from .fail2ban import apply_whitelist, build_ignore_list, ipv6_settings
from .mailer import IP_CHECK_SERVICES, public_ip, send_update_mail
from .probe import resolve_ipv6_source

MAX_WORKERS = 8


def log(level: str, message: str, write_db: bool = True) -> None:
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        print(f"[{stamp}] [{level}] {message}", flush=True)
    except UnicodeEncodeError:
        print(f"[{stamp}] [{level}] {message.encode('ascii', 'replace').decode()}", flush=True)
    if write_db:
        try:
            db.add_log(level, message)
        except Exception:
            pass


def _resolve_target(
    target: dict[str, Any], account: dict[str, Any] | None
) -> tuple[list[str] | None, str]:
    """解析单个目标。成功返回 (ips, '')；失败返回 (None, 原因)。

    账号由主线程预先取好传入：子线程共享 db 的线程局部存储，不能自行读库。
    """
    if target["source"] == "provider":
        if account is None:
            return None, "托管平台账号不存在"
        result = dns_providers.resolve_provider(account, target)
    else:
        result = resolve_dns(target["host"], target["record_type"], target.get("dns_server", ""))
    if not result.ok:
        return None, result.error
    return result.ips, result.note


def detect_server_ip(settings: dict[str, str]) -> tuple[str, str]:
    """探测服务器公网 IPv4：优先用配置的检测地址，失败时依次尝试其它内置回显服务。"""
    ip, error = public_ip(settings)
    if ip:
        return ip, ""
    first_error = error or "公网 IP 探测失败"
    current = (settings.get("host_ip_check_url") or "").strip()
    for key in IP_CHECK_SERVICES:
        if key == current:
            continue
        fallback = dict(settings)
        fallback["host_ip_check_url"] = key
        fallback["host_ip_check_url_custom"] = ""
        ip, _ = public_ip(fallback)
        if ip:
            return ip, ""
    return "", first_error


def sync_server_ip(settings: dict[str, str], at: str) -> dict[str, Any]:
    """通过外网回显服务探测服务器自身公网 IPv4，并把生效区间写入 ip_history。

    首次探测到某个地址时，生效起点按库里该 IP 相关的最早记录估算（服务器公网 IP 通常长期固定）；
    地址变化时关闭旧区间、开启新区间，并按时间点重算该 IP 的登录事件级别。
    """
    ip, error = detect_server_ip(settings)
    if not ip:
        previous_error = db.get_state("server_public_ip_error", "")
        if error and error != previous_error:
            log("WARNING", f"服务器公网 IP 探测失败：{error}")
            db.set_state("server_public_ip_error", error)
        return {"ok": False, "ip": "", "error": error, "added": [], "closed": [], "reclassified": 0}
    if db.get_state("server_public_ip_error", ""):
        db.set_state("server_public_ip_error", "")
    previous = db.get_state("server_public_ip", "")
    history = db.apply_ip_history(
        "server",
        [ip],
        at,
        note="外网探测服务器公网 IP",
        initial_from=db.earliest_record_ts(ip) or at,
    )
    db.set_state("server_public_ip", ip)
    touched = history["added"] + history["closed"]
    reclassified = security.reclassify_events(ips=touched) if touched else 0
    if previous != ip:
        log("INFO", f"服务器公网 IP：{previous or '(首次探测)'} → {ip}，已记录到 IP 历史")
    return {
        "ok": True,
        "ip": ip,
        "error": "",
        **history,
        "reclassified": reclassified,
        "previous": previous,
    }


def run_once(force: bool = False) -> dict[str, Any]:
    """执行单轮监测。force=True 时即使 IP 未变化也重新应用白名单并通知。"""
    settings = db.get_all_settings()
    targets = db.list_targets(enabled_only=True)
    check_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    # 心跳：无论本轮结果如何都记录最近运行时间，总览页据此展示运行状态
    db.set_state("last_run_at", check_time)
    # 服务器自身公网 IP：安全监测开启时通过外网回显地址识别并记录生效区间，失败不影响主流程
    if settings.get("security_enabled", "1") == "1":
        try:
            sync_server_ip(settings, check_time)
        except Exception as exc:  # noqa: BLE001
            log("WARNING", f"服务器公网 IP 记录异常：{exc}")
    # 登录安全监测：跟随每轮监测增量采集，失败不影响 IP 监测主流程
    try:
        security.collect(settings)
    except Exception as exc:  # noqa: BLE001
        log("WARNING", f"安全监测采集异常：{exc}")
    if not targets:
        log("ERROR", "未配置任何监测目标，跳过本轮监测")
        return {"status": "error", "message": "未配置监测目标"}

    # 账号在主线程预先取好，避免子线程访问线程局部数据库
    accounts: dict[int, dict[str, Any] | None] = {}
    for target in targets:
        if target["source"] == "provider" and target.get("account_id"):
            accounts[target["id"]] = db.get_account(int(target["account_id"]))

    # 并发解析各目标（线程数不超过 8）
    outcomes: dict[int, tuple[list[str] | None, str]] = {}
    with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(targets))) as pool:
        futures = {
            pool.submit(_resolve_target, target, accounts.get(target["id"])): target
            for target in targets
        }
        for future in as_completed(futures):
            target = futures[future]
            try:
                outcomes[target["id"]] = future.result()
            except Exception as exc:  # noqa: BLE001 单目标异常不影响其它目标
                outcomes[target["id"]] = (None, f"解析异常: {exc}")

    changes: list[dict[str, Any]] = []
    resolved: dict[int, list[str]] = {}
    effective_ips: list[str] = []
    errors: list[str] = []
    for target in targets:
        target_id = target["id"]
        old = list(target.get("ips") or [])
        ips, note = outcomes[target_id]
        if ips is None:
            errors.append(f"{target['label']}: {note}")
            log("ERROR", f"[{target['label']}] 解析失败：{note}")
            db.update_target_state(target_id, checked_at=check_time, error=note)
            effective_ips.extend(old)  # 解析失败时保留旧 IP，避免把人锁在外面
            continue
        resolved[target_id] = ips
        if ips != old:
            changes.append(
                {
                    "target_id": target_id,
                    "label": target["label"],
                    "old": old,
                    "new": ips,
                    "source": target["source"],
                }
            )
            log("INFO", f"[{target['label']}] IP 变化：{','.join(old) or '(首次)'} → {','.join(ips)}；{note}")
        else:
            db.update_target_state(target_id, checked_at=check_time, error="")
        effective_ips.extend(ips)

    all_ips = sorted(set(effective_ips))
    # IPv6 可按掩码放行整个网段（非 NAT6 家庭宽带每台设备一个地址）
    mode, prefix_len = ipv6_settings(settings)
    whitelist_ips, source_note = resolve_ipv6_source(settings, all_ips)
    expected_ignore = build_ignore_list(
        settings.get("fixed_ips", ""), whitelist_ips, prefix_len if mode != "exact" else 0
    )
    previous_ignore = (db.get_state("current_ignore", "") or "").split()
    # 上一次记录来自模拟模式、这次不再模拟时必须重写，否则真实配置文件里是旧内容
    previous_simulated = db.get_state("current_ignore_simulated", "") == "1"
    simulate_mode = settings.get("simulate") == "1"
    whitelist_changed = sorted(expected_ignore) != sorted(previous_ignore) or (
        previous_simulated and not simulate_mode
    )

    if not changes and not whitelist_changed and not force:
        # 白名单模式自愈：IP 未变但 nftables 表可能因重启/flush 丢失，静默补装
        if normalize_mode(settings.get("access_mode")) == MODE_WHITELIST:
            state = current_state()
            if not state.get("installed"):
                healed = apply_mode(settings, expected_ignore)
                log(
                    "INFO" if healed.get("ok") else "WARNING",
                    f"白名单规则缺失，已尝试自动恢复：{healed['detail']}",
                )
        log("INFO", f"所有目标 IP 未变化（共 {len(all_ips)} 个地址），跳过白名单更新", write_db=False)
        return {"status": "unchanged", "ips": all_ips, "changes": [], "message": "IP 未变化"}

    if source_note:
        log("INFO", source_note, write_db=False)

    if force and not changes:
        for target in targets:
            current = list(target.get("ips") or [])
            changes.append(
                {
                    "target_id": target["id"],
                    "label": target["label"],
                    "old": current,
                    "new": current,
                    "source": target["source"],
                }
            )

    result = apply_whitelist(settings, whitelist_ips, prefix_len if mode != "exact" else 0)
    level = "INFO" if result.get("reloaded") else "WARNING"
    log(level, f"fail2ban 白名单：{result['detail']}")

    # 白名单写入失败时不推进任何目标的 IP 状态，下一轮会重试
    if not result.get("ok"):
        for change in changes:
            db.update_target_state(change["target_id"], checked_at=check_time, error=str(result["detail"]))
        return {
            "status": "error",
            "message": str(result["detail"]),
            "whitelist": result,
            "changes": changes,
        }

    # 访问控制模式：白名单模式下每轮重放 nftables 规则（规则重启后不持久，需自愈跟随 IP）
    # 黑名单模式不在此处调用，清理动作由设置页切换时显式执行
    access_result: dict[str, object] = {"mode": MODE_BLACKLIST, "ok": True, "detail": "跳过（黑名单模式）"}
    if normalize_mode(settings.get("access_mode")) == MODE_WHITELIST:
        access_result = apply_mode(settings, result.get("ips", []))
        alevel = "INFO" if access_result.get("ok") else "WARNING"
        log(alevel, f"nftables 访问控制：{access_result['detail']}")
        # nftables 应用失败同样不推进 IP 状态，下一轮重试
        if not access_result.get("ok"):
            for change in changes:
                db.update_target_state(change["target_id"], checked_at=check_time, error=str(access_result["detail"]))
            return {
                "status": "error",
                "message": str(access_result["detail"]),
                "whitelist": result,
                "access_control": access_result,
                "changes": changes,
            }

    # 白名单成功后才提交 IP 变更，避免写入失败导致状态丢失
    history_ips: list[str] = []
    for change in changes:
        target_id = change["target_id"]
        if target_id in resolved:
            db.update_target_state(
                target_id, ips=resolved[target_id], changed_at=check_time, checked_at=check_time, error=""
            )
            # 记录目标 IP 生效/失效时间，供安全监测按时间点判断可信来源
            history = db.apply_ip_history(
                "target",
                resolved[target_id],
                check_time,
                target_id=target_id,
                label=change["label"],
                note="监测到目标解析变化",
            )
            history_ips.extend(history["added"])
            history_ips.extend(history["closed"])
    if history_ips:
        try:
            security.reclassify_events(ips=history_ips)
        except Exception as exc:  # noqa: BLE001 分类修正失败不影响白名单与通知
            log("WARNING", f"安全监测历史事件重算异常：{exc}")

    # 记录本轮结果，并标记是否只是模拟——关掉模拟后据此强制重写真实文件
    db.set_state("current_ignore", " ".join(result.get("ips", [])))
    db.set_state("current_ignore_simulated", "1" if result.get("simulated") else "0")

    if settings.get("mail_enabled") == "1" and changes:
        ok, message = send_update_mail(
            settings,
            changes,
            check_time,
            str(result["detail"]),
            list(result.get("ips", [])),
        )
        log("INFO" if ok else "WARNING", f"通知邮件：{message}")

    return {
        "status": "changed" if changes else "unchanged",
        "ips": all_ips,
        "ip": ", ".join(all_ips),
        "old_ip": ", ".join(dict.fromkeys(ip for change in changes for ip in change["old"])),
        "changes": changes,
        "errors": errors,
        "whitelist": result,
        "access_control": access_result,
        "message": f"{len(changes)} 个目标变更，{len(all_ips)} 个地址",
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
