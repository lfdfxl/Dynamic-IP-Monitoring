"""登录安全监测：采集 SSH / fail2ban / 管理后台登录日志，归类分析并在异常成功登录时告警。

分类标准（10 分钟滑动窗口，失败来源含 SSH 与管理后台）：
- 可信来源：自定义可信网段 + 固定 IP + 当前 fail2ban 白名单地址 + 回环地址，
  以及按事件时间点命中的 ip_history 生效区间（监测目标曾用动态 IP、服务器自身公网 IP）。
- 正常：可信来源成功登录（不触发“失败后成功”爆破规则）；或其它非失败事件。
- 异常：登录失败但未达恶意阈值；可信来源的登录失败（不触发恶意阈值）；或非可信来源成功登录
  （异常成功，需告警）。
- 恶意：非可信来源同 IP 10 分钟内失败 >= 5 次；或尝试 >= 3 个不同用户名；
  或无效用户名 >= 3 次；或失败 >= 3 次后登录成功；或 fail2ban 封禁记录。
"""
from __future__ import annotations

import base64
import contextlib
import csv
import io
import ipaddress
import json
import os
import re
import threading
import time
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any

from . import db

try:
    import fcntl
except ImportError:  # Windows 本地调试 / 测试
    fcntl = None
try:
    import msvcrt
except ImportError:
    msvcrt = None

SOURCES = ("ssh", "fail2ban", "web")
EVENT_TYPES = ("success", "failure", "ban")
SEVERITIES = ("normal", "abnormal", "malicious")

SOURCE_LABELS = {"ssh": "SSH 登录", "fail2ban": "fail2ban 封禁", "web": "管理后台"}
EVENT_LABELS = {"success": "成功", "failure": "失败", "ban": "封禁"}
SEVERITY_LABELS = {"normal": "正常", "abnormal": "异常", "malicious": "恶意"}

WINDOW_MINUTES = 10
FAIL_THRESHOLD = 5
USER_THRESHOLD = 3
INVALID_THRESHOLD = 3
SUCCESS_FAIL_GUARD = 3

ALERT_FREQUENCIES = (
    ("immediate", "立即发送（每次发现即发）"),
    ("10m", "每 10 分钟合并发送"),
    ("30m", "每 30 分钟合并发送"),
    ("hourly", "每小时汇总发送"),
)
ALERT_INTERVAL_SECONDS = {"immediate": 0, "10m": 600, "30m": 1800, "hourly": 3600}
ALERT_LOOKBACK_HOURS = 24  # 首次采集历史日志时，超过这个时间的事件只归档不发告警邮件
RECLASS_STATE_KEY = db.RECLASS_STATE_KEY  # 升级后按时间区间重算历史事件的一次性标记

DEFAULT_AUTH_LOGS = ("/var/log/auth.log", "/var/log/secure")
DEFAULT_FAIL2BAN_LOG = "/var/log/fail2ban.log"
MAX_READ_BYTES = 2 * 1024 * 1024
CURSOR_HEAD_BYTES = 256  # 游标记录的文件头字节数，用于识别 copytruncate 轮转
MAX_DAILY_SPAN = 365  # 起止日期最多相差 365 天，含首尾共 366 天
FMT = "%Y-%m-%d %H:%M:%S"

# 回环地址始终视为可信来源，不依赖用户配置或 fail2ban 白名单
LOOPBACK_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
)

_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}
_RE_SYSLOG = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+\S+\s+(.*)$")
_RE_ISO = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,]\d+)?(?:[+-]\d{2}:?\d{2}|Z)?\s+\S+\s+(.*)$")
_RE_ACCEPT = re.compile(r"Accepted\s+(\S+)\s+for\s+(\S+)\s+from\s+(\S+)\s+port\s+(\d+)")
_RE_FAIL = re.compile(r"Failed\s+(\S+)\s+for\s+(invalid user\s+)?(\S+)\s+from\s+(\S+)\s+port\s+(\d+)")
_RE_F2B = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:[.,]\d+)?\s+.*\[([^\]:\s]+)\]\s+(Ban|Unban|Restore Ban)\s+(\S+)")


# ---------------- 解析 ----------------

def _parse_timestamp(line: str, now: datetime) -> tuple[str, str]:
    """解析 syslog / ISO 时间戳，返回 ('YYYY-MM-DD HH:MM:SS', 剩余消息)。"""
    match = _RE_ISO.match(line)
    if match:
        year, month, day, hour, minute, second, rest = match.groups()
        try:
            stamp = datetime(int(year), int(month), int(day), int(hour), int(minute), int(second))
        except ValueError:
            return "", ""
        return stamp.strftime(FMT), rest
    match = _RE_SYSLOG.match(line)
    if match:
        mon_name, day_s, hour, minute, second, rest = match.groups()
        month = _MONTHS.get(mon_name)
        if not month:
            return "", ""
        try:
            stamp = datetime(now.year, month, int(day_s), int(hour), int(minute), int(second))
        except ValueError:
            return "", ""
        # 无年份的 syslog 时间：落在未来说明是去年 12 月的日志
        if stamp > now + timedelta(days=1):
            try:
                stamp = stamp.replace(year=now.year - 1)
            except ValueError:
                return "", ""
        return stamp.strftime(FMT), rest
    return "", ""


def _clean_ip(value: str) -> str:
    text = (value or "").strip()
    if text.startswith("[") and "]" in text:
        text = text[1 : text.index("]")]
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return ""
    # IPv4-mapped IPv6（::ffff:192.168.1.5）归一化成 IPv4，才能命中 IPv4 可信网段
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return str(addr)


def parse_auth_line(line: str, now: datetime | None = None) -> dict[str, Any] | None:
    """解析一行 SSH auth 日志，返回事件字典；无关行返回 None。"""
    now = now or datetime.now()
    ts, message = _parse_timestamp(line.strip(), now)
    if not ts:
        return None
    match = _RE_ACCEPT.search(message)
    if match:
        method, username, ip, port = match.groups()
        ip = _clean_ip(ip)
        if not ip:
            return None
        return {
            "ts": ts,
            "source": "ssh",
            "event_type": "success",
            "username": username[:64],
            "ip": ip,
            "port": _port(port),
            "is_invalid": 0,
            "detail": f"SSH {method} 登录成功",
        }
    match = _RE_FAIL.search(message)
    if match:
        method, invalid, username, ip, port = match.groups()
        ip = _clean_ip(ip)
        if not ip:
            return None
        is_invalid = 1 if invalid else 0
        return {
            "ts": ts,
            "source": "ssh",
            "event_type": "failure",
            "username": username[:64],
            "ip": ip,
            "port": _port(port),
            "is_invalid": is_invalid,
            "detail": "SSH 无效用户失败" if is_invalid else f"SSH {method} 失败",
        }
    return None


def parse_fail2ban_line(line: str, now: datetime | None = None) -> dict[str, Any] | None:
    """解析 fail2ban 日志里的 Ban 记录（忽略 Found/Unban/Restore Ban）。"""
    match = _RE_F2B.match(line.strip())
    if not match:
        return None
    ts, jail, action, ip_raw = match.groups()
    if action != "Ban":
        return None
    ip = _clean_ip(ip_raw)
    if not ip:
        return None
    try:
        stamp = datetime.strptime(ts, FMT)
    except ValueError:
        return None
    return {
        "ts": stamp.strftime(FMT),
        "source": "fail2ban",
        "event_type": "ban",
        "username": "",
        "ip": ip,
        "port": 0,
        "is_invalid": 0,
        "detail": f"fail2ban 封禁（{jail}）",
    }


def _port(value: Any) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return 0
    return number if 0 <= number <= 65535 else 0


# ---------------- 可信来源 ----------------

def parse_networks(
    text: str, warnings: list[str] | None = None
) -> list[ipaddress._BaseNetwork]:
    nets: list[ipaddress._BaseNetwork] = []
    for line in (text or "").splitlines():
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        for token in re.split(r"[\s,;]+", value):
            if not token or token.startswith("#"):
                continue
            try:
                nets.append(ipaddress.ip_network(token, strict=False))
            except ValueError:
                if warnings is not None:
                    warnings.append(f"可信来源网段格式无效，已忽略：{token}")
    return nets


def trusted_networks(
    settings: dict[str, str], warnings: list[str] | None = None
) -> list[ipaddress._BaseNetwork]:
    """始终可信来源：回环地址 + 自定义网段 + 固定 IP + 当前 fail2ban 白名单地址。

    动态目标 IP 与服务器公网 IP 的“历史某时刻是否可信”另由 ip_history 区间按时间点判定，
    避免 IP 变更后追溯旧日志时把当时合法的登录误判为恶意。
    """
    nets: list[ipaddress._BaseNetwork] = list(LOOPBACK_NETWORKS)
    nets.extend(parse_networks(settings.get("security_trusted_ips", ""), warnings))
    nets.extend(parse_networks(settings.get("fixed_ips", ""), warnings))
    for value in (db.get_state("current_ignore", "") or "").split():
        try:
            nets.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            continue
    return nets


def ip_history_trusted(conn: Any, ip: str, ts: str) -> bool:
    """ip 在事件时间点 ts 是否处于 ip_history 记录的生效区间内。"""
    return db.ip_history_covers(conn, ip, ts)


def ip_trusted_at(
    conn: Any, ip: str, ts: str, nets: list[ipaddress._BaseNetwork]
) -> bool:
    """按事件时间点判断来源是否可信：静态可信集合或该时刻生效过的历史 IP。"""
    return ip_trusted(ip, nets) or ip_history_trusted(conn, ip, ts)



def ip_trusted(ip: str, nets: list[ipaddress._BaseNetwork]) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return any(addr.version == net.version and addr in net for net in nets)


# ---------------- 分类与写入 ----------------

def _classify(
    conn: Any,
    row_id: int,
    ts: str,
    source: str,
    event_type: str,
    username: str,
    ip: str,
    is_invalid: int,
    nets: list[ipaddress._BaseNetwork],
) -> tuple[str, str]:
    try:
        base = datetime.strptime(ts, FMT)
    except ValueError:
        if event_type == "ban":
            return "malicious", "fail2ban 判定为恶意并封禁"
        return "abnormal", "时间格式异常"
    since = (base - timedelta(minutes=WINDOW_MINUTES)).strftime(FMT)
    # 按事件时间点判定：登录发生时该 IP 属于我方（目标历史动态 IP / 服务器公网 IP）即可信
    trusted = ip_trusted_at(conn, ip, ts, nets)

    if event_type == "ban":
        if trusted:
            return "abnormal", "可信来源被 fail2ban 封禁（请检查白名单是否生效）"
        return "malicious", "fail2ban 判定为恶意并封禁"

    if event_type == "failure":
        if trusted:
            # 可信来源自身的失败不升级为恶意（不触发爆破/枚举/喷洒阈值）
            if is_invalid:
                return "abnormal", "可信来源无效用户名登录失败"
            return "abnormal", "可信来源登录失败"
        row = conn.execute(
            "SELECT COUNT(*) AS n, COUNT(DISTINCT CASE WHEN username != '' THEN username END) AS users, "
            "COALESCE(SUM(is_invalid), 0) AS invalid FROM login_events "
            "WHERE event_type = 'failure' AND source IN ('ssh', 'web') AND ip = ? "
            "AND ts >= ? AND ts <= ?",
            (ip, since, ts),
        ).fetchone()
        fails = int(row["n"] or 0)
        users = int(row["users"] or 0)
        invalid = int(row["invalid"] or 0)
        if invalid >= INVALID_THRESHOLD:
            return "malicious", f"{WINDOW_MINUTES} 分钟内无效用户名尝试 {invalid} 次（疑似账号枚举）"
        if fails >= FAIL_THRESHOLD:
            return "malicious", f"{WINDOW_MINUTES} 分钟内登录失败 {fails} 次（疑似暴力破解）"
        if users >= USER_THRESHOLD:
            return "malicious", f"{WINDOW_MINUTES} 分钟内尝试 {users} 个不同用户名（疑似密码喷洒）"
        if is_invalid:
            return "abnormal", "无效用户名登录失败（疑似扫描）"
        return "abnormal", "登录认证失败"

    if event_type == "success":
        if trusted:
            return "normal", "可信来源登录成功"
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM login_events "
            "WHERE event_type = 'failure' AND source IN ('ssh', 'web') AND ip = ? "
            "AND ts >= ? AND ts <= ? AND id < ?",
            (ip, since, ts, row_id),
        ).fetchone()
        prior = int(row["n"] or 0)
        if prior >= SUCCESS_FAIL_GUARD:
            return "malicious", f"{WINDOW_MINUTES} 分钟内失败 {prior} 次后登录成功（疑似爆破成功）"
        return "abnormal", "非可信来源登录成功，请立即核查"
    return "normal", ""


def _ingest_one(
    conn: Any,
    event: dict[str, Any],
    nets: list[ipaddress._BaseNetwork],
    ingested_at: str,
) -> dict[str, Any] | None:
    """写入单条事件并回填分类；重复事件返回 None。"""
    cursor = conn.execute(
        "INSERT OR IGNORE INTO login_events("
        "ts, source, event_type, username, ip, port, is_invalid, severity, reason, detail, ingested_at"
        ") VALUES (?, ?, ?, ?, ?, ?, ?, 'normal', '', ?, ?)",
        (
            event["ts"], event["source"], event["event_type"], event.get("username", ""),
            event.get("ip", ""), int(event.get("port") or 0), int(event.get("is_invalid") or 0),
            event.get("detail", ""), ingested_at,
        ),
    )
    if cursor.rowcount == 0 or cursor.lastrowid is None:
        return None
    row_id = int(cursor.lastrowid)
    severity, reason = _classify(
        conn, row_id, event["ts"], event["source"], event["event_type"],
        event.get("username", ""), event.get("ip", ""), int(event.get("is_invalid") or 0), nets,
    )
    conn.execute(
        "UPDATE login_events SET severity = ?, reason = ? WHERE id = ?", (severity, reason, row_id)
    )
    return {
        "id": row_id,
        "ts": event["ts"],
        "source": event["source"],
        "event_type": event["event_type"],
        "username": event.get("username", ""),
        "ip": event.get("ip", ""),
        "port": int(event.get("port") or 0),
        "severity": severity,
        "reason": reason,
        "detail": event.get("detail", ""),
    }


def reclassify_events(ips: list[str] | None = None, conn: Any = None) -> int:
    """按当前可信规则（含 ip_history 时间区间）重新研判已入库事件。

    ips 为空时重算全部事件；指定时只重算这些 IP 的事件（区间新增/关闭后调用）。
    返回分类（级别或原因）发生变化的条数。
    """
    settings = db.get_all_settings()
    nets = trusted_networks(settings)
    clauses: list[str] = []
    args: list[Any] = []
    if ips is not None:
        cleaned = sorted({ip for ip in (_clean_ip(item) for item in ips) if ip})
        if not cleaned:
            return 0
        clauses.append(f"ip IN ({','.join('?' * len(cleaned))})")
        args.extend(cleaned)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    sql = (
        "SELECT id, ts, source, event_type, username, ip, is_invalid, severity, reason "
        f"FROM login_events{where} ORDER BY ts ASC, id ASC"
    )
    changed = 0

    def run(active_conn: Any) -> int:
        nonlocal changed
        rows = active_conn.execute(sql, tuple(args)).fetchall()
        for row in rows:
            severity, reason = _classify(
                active_conn,
                int(row["id"]),
                row["ts"],
                row["source"],
                row["event_type"],
                row["username"],
                row["ip"],
                int(row["is_invalid"] or 0),
                nets,
            )
            if severity != row["severity"] or reason != row["reason"]:
                active_conn.execute(
                    "UPDATE login_events SET severity = ?, reason = ? WHERE id = ?",
                    (severity, reason, row["id"]),
                )
                changed += 1
        return changed

    if conn is not None:
        return run(conn)
    with db.get_conn() as own_conn:
        return run(own_conn)


def record_web_login(username: str, success: bool, ip: str) -> dict[str, Any] | None:
    """记录管理后台登录结果；异常成功登录时异步触发告警邮件检查。"""
    settings = db.get_all_settings()
    if settings.get("security_enabled", "1") != "1":
        return None
    now = datetime.now()
    event = {
        "ts": now.strftime(FMT),
        "source": "web",
        "event_type": "success" if success else "failure",
        "username": (username or "").strip()[:64],
        "ip": _clean_ip(ip) or (ip or "").strip(),
        "port": 0,
        "is_invalid": 0,
        "detail": "管理后台登录成功" if success else "管理后台登录失败",
    }
    nets = trusted_networks(settings)
    with db.get_conn() as conn:
        saved = _ingest_one(conn, event, nets, now.strftime(FMT))
    if saved and saved["event_type"] == "success" and saved["severity"] != "normal":
        notify_async()
    return saved


def notify_async() -> None:
    """后台线程检查并发送告警邮件，避免 SMTP 超时拖慢登录请求。"""
    path = db.current_db_file()

    def runner() -> None:
        try:
            db.use_database(path)
            maybe_send_alerts()
        except Exception:  # noqa: BLE001 后台告警失败不影响登录
            pass
        finally:
            try:
                db.use_database(None)
            except Exception:  # noqa: BLE001
                pass

    try:
        threading.Thread(target=runner, daemon=True).start()
    except Exception:  # noqa: BLE001
        pass


# ---------------- 采集 ----------------

def resolve_auth_logs(
    settings: dict[str, str], warnings: list[str] | None = None
) -> list[Path]:
    configured = (settings.get("security_auth_log") or "").strip()
    if configured:
        path = Path(configured)
        if path.is_file():
            return [path]
        if warnings is not None:
            warnings.append(f"系统登录日志不存在或不可读：{configured}")
        return []
    return [Path(item) for item in DEFAULT_AUTH_LOGS if Path(item).is_file()]


def resolve_fail2ban_log(
    settings: dict[str, str], warnings: list[str] | None = None
) -> Path | None:
    configured = (settings.get("security_fail2ban_log") or "").strip()
    path = Path(configured) if configured else Path(DEFAULT_FAIL2BAN_LOG)
    if path.is_file():
        return path
    if configured and warnings is not None:
        warnings.append(f"fail2ban 日志不存在或不可读：{configured}")
    return None


def _load_cursors() -> dict[str, Any]:
    raw = db.get_state("security_cursors", "")
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _open_log(path: Path):
    """单独封装以便测试模拟权限不足等读取失败。"""
    return open(path, "rb")


def _read_head(path: Path, size: int) -> bytes | None:
    if size <= 0:
        return b""
    try:
        with _open_log(path) as handle:
            return handle.read(size)
    except OSError:
        return None


def _cursor_entry(path: Path, identity: str, offset: int) -> dict[str, Any]:
    """游标项：inode + 已读偏移 + 文件头指纹（识别 copytruncate 覆盖写）。"""
    entry: dict[str, Any] = {"id": identity, "offset": offset}
    head_len = min(max(offset, 0), CURSOR_HEAD_BYTES)
    if head_len > 0:
        head = _read_head(path, head_len)
        if head:
            entry["head"] = base64.b64encode(head).decode("ascii")
    return entry


def _read_new_lines(
    path: Path, cursors: dict[str, Any], warnings: list[str] | None = None
) -> list[str]:
    """按游标增量读取新增的完整行；轮转（inode 变化或 copytruncate）时从头读取。"""
    try:
        stat = os.stat(path)
    except OSError as exc:
        if warnings is not None:
            warnings.append(f"无法访问日志文件 {path}：{exc.strerror or exc}")
        return []
    identity = f"{stat.st_dev}:{stat.st_ino}"
    key = str(path)
    current = cursors.get(key) or {}
    same_file = current.get("id") == identity
    offset = int(current.get("offset") or 0) if same_file else 0
    reset = False
    if same_file and offset > 0:
        if offset > stat.st_size:
            offset = 0
            reset = True
        else:
            head_len = min(offset, CURSOR_HEAD_BYTES)
            stored = current.get("head")
            if stored:
                try:
                    expected = base64.b64decode(stored)
                except (TypeError, ValueError):
                    expected = b""
                actual = _read_head(path, head_len)
                if len(expected) != head_len or actual != expected:
                    # copytruncate 后文件变大超过旧 offset：文件头变了，从头读
                    offset = 0
                    reset = True
    jumped = False
    if stat.st_size - offset > MAX_READ_BYTES:
        # 首次读取或积压超过单轮上限：只取最近一段，避免一次性导入海量历史
        offset = max(0, stat.st_size - MAX_READ_BYTES)
        jumped = True
    if stat.st_size <= offset:
        if same_file and not reset:
            return []
        cursors[key] = _cursor_entry(path, identity, offset)
        return []
    try:
        with _open_log(path) as handle:
            handle.seek(offset)
            chunk = handle.read(MAX_READ_BYTES)
    except OSError as exc:
        if warnings is not None:
            warnings.append(f"无法读取日志文件 {path}：{exc.strerror or exc}")
        return []
    if not chunk:
        return []
    if jumped or (not same_file and offset > 0):
        newline = chunk.find(b"\n")
        if newline < 0:
            cursors[key] = _cursor_entry(path, identity, offset + len(chunk))
            return []
        chunk = chunk[newline + 1 :]
        offset += newline + 1
    # 只消费以换行结尾的完整行，文件末尾尚未写完的半行留给下一轮
    cut = chunk.rfind(b"\n")
    if cut < 0:
        return []
    complete = chunk[: cut + 1]
    new_offset = offset + cut + 1
    if (
        not same_file
        or not current
        or reset
        or current.get("id") != identity
        or int(current.get("offset") or 0) != new_offset
    ):
        cursors[key] = _cursor_entry(path, identity, new_offset)
        return complete.decode("utf-8", errors="replace").splitlines()
    return []


def collect(
    settings: dict[str, str] | None = None,
    now: datetime | None = None,
    send_alerts: bool = True,
) -> dict[str, Any]:
    """采集系统登录日志、fail2ban 日志与管理后台记录，分类入库并处理告警邮件。

    send_alerts=False 时告警邮件检查转入后台线程，避免 Web 请求阻塞在 SMTP 上。
    """
    settings = settings or db.get_all_settings()
    now = now or datetime.now()
    stamp = now.strftime(FMT)
    summary: dict[str, Any] = {
        "enabled": settings.get("security_enabled", "1") == "1",
        "files": [],
        "new": 0,
        "abnormal_success": 0,
        "malicious": 0,
        "events": [],
        "warnings": [],
        "source_message": "",
        "alert_sent": False,
        "alert_message": "",
    }
    if not summary["enabled"]:
        return summary
    # 升级首次采集：按新的时间区间规则回算历史事件，修正旧动态 IP 被误判的级别
    if db.get_state(RECLASS_STATE_KEY, "") != "1":
        reclassify_events()
        db.set_state(RECLASS_STATE_KEY, "1")

    warnings: list[str] = []
    nets = trusted_networks(settings, warnings)
    sources: list[tuple[Path, Any]] = [
        (path, parse_auth_line) for path in resolve_auth_logs(settings, warnings)
    ]
    fail2ban_log = resolve_fail2ban_log(settings, warnings)
    if fail2ban_log is not None:
        sources.append((fail2ban_log, parse_fail2ban_line))
    summary["warnings"] = warnings

    new_rows: list[dict[str, Any]] = []
    if not sources:
        summary["source_message"] = "未找到 SSH 登录日志或 fail2ban 日志"
    else:
        cursors = _load_cursors()
        before_cursors = json.dumps(cursors, sort_keys=True, ensure_ascii=False)
        with db.get_conn() as conn:
            for path, parser in sources:
                lines = _read_new_lines(path, cursors, warnings)
                if str(path) not in summary["files"]:
                    summary["files"].append(str(path))
                for line in lines:
                    event = parser(line, now)
                    if not event:
                        continue
                    saved = _ingest_one(conn, event, nets, stamp)
                    if saved:
                        new_rows.append(saved)
        if json.dumps(cursors, sort_keys=True, ensure_ascii=False) != before_cursors:
            db.set_state("security_cursors", json.dumps(cursors, ensure_ascii=False))

    summary["new"] = len(new_rows)
    summary["abnormal_success"] = sum(
        1 for item in new_rows if item["event_type"] == "success" and item["severity"] != "normal"
    )
    summary["malicious"] = sum(1 for item in new_rows if item["severity"] == "malicious")
    summary["events"] = new_rows
    if warnings:
        db.add_log("WARNING", "安全监测采集警告：" + "；".join(warnings))
    if new_rows:
        text = f"安全监测采集：新增 {len(new_rows)} 条事件"
        if summary["abnormal_success"]:
            text += f"，异常成功登录 {summary['abnormal_success']} 起"
        if summary["malicious"]:
            text += f"，恶意事件 {summary['malicious']} 条"
        db.add_log("WARNING" if summary["abnormal_success"] else "INFO", text)

    # 即使没有任何日志文件也检查告警：否则合并窗口/重试中的待发告警会一直滞留
    if send_alerts:
        alert = maybe_send_alerts(settings, now)
        summary["alert_sent"] = bool(alert.get("sent"))
        summary["alert_message"] = alert.get("message", "")
    else:
        summary["alert_message"] = "告警邮件检查已在后台执行"
        notify_async()
    return summary


# ---------------- 告警邮件 ----------------

_ALERT_THREAD_LOCK = threading.Lock()


@contextlib.contextmanager
def _alert_guard():
    """告警发送互斥：进程内线程锁 + 数据库旁的跨进程文件锁。"""
    lock_path = Path(str(db.current_db_file()) + ".alert.lock")
    with _ALERT_THREAD_LOCK:
        handle = None
        locked = False
        try:
            try:
                lock_path.parent.mkdir(parents=True, exist_ok=True)
                handle = open(lock_path, "a+b")
                if lock_path.stat().st_size == 0:
                    handle.write(b"\0")
                    handle.flush()
                if fcntl is not None:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
                    locked = True
                elif msvcrt is not None:
                    deadline = time.monotonic() + 60
                    while True:
                        try:
                            handle.seek(0)
                            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                            locked = True
                            break
                        except OSError as exc:
                            if getattr(exc, "errno", None) not in (None, 11, 13, 36) or time.monotonic() >= deadline:
                                raise
                            time.sleep(0.05)
            except OSError:
                locked = False  # 锁文件不可用时退化为进程内互斥，不阻塞告警
            yield
        finally:
            if locked and handle is not None:
                try:
                    if fcntl is not None:
                        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                    elif msvcrt is not None:
                        handle.seek(0)
                        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
            if handle is not None:
                handle.close()


def maybe_send_alerts(
    settings: dict[str, str] | None = None, now: datetime | None = None
) -> dict[str, Any]:
    """把尚未通知的异常成功登录按频率设置发送告警邮件。"""
    settings = settings or db.get_all_settings()
    now = now or datetime.now()
    summary: dict[str, Any] = {"sent": False, "message": "", "count": 0}
    with _alert_guard():
        try:
            cursor = int(db.get_state("security_alert_cursor", "0") or 0)
        except ValueError:
            cursor = 0

        with db.get_conn() as conn:
            max_row = conn.execute("SELECT COALESCE(MAX(id), 0) AS n FROM login_events").fetchone()
            max_id = int(max_row["n"] or 0)

        if settings.get("security_enabled", "1") != "1":
            if max_id > cursor:
                db.set_state("security_alert_cursor", str(max_id))
            return summary
        if settings.get("security_alert_mail") != "1":
            if max_id > cursor:
                db.set_state("security_alert_cursor", str(max_id))
            summary["message"] = "告警邮件未开启"
            return summary

        # 24 小时回溯只用于首次评估（归档历史日志）；之后待发事件全部重试，
        # 避免发信失败超过 24 小时后事件被时间窗口过滤而被静默跳过。
        baseline_done = cursor > 0 or db.get_state("security_alert_baseline", "") == "1"
        sql = (
            "SELECT id, ts, source, event_type, username, ip, severity, reason, detail "
            "FROM login_events WHERE id > ? AND event_type = 'success' "
            "AND severity IN ('abnormal', 'malicious')"
        )
        args: list[Any] = [cursor]
        if not baseline_done:
            cutoff = (now - timedelta(hours=ALERT_LOOKBACK_HOURS)).strftime(FMT)
            sql += " AND ts >= ?"
            args.append(cutoff)
        sql += " ORDER BY id LIMIT 200"
        with db.get_conn() as conn:
            rows = conn.execute(sql, args).fetchall()
        events = [dict(row) for row in rows]
        if not baseline_done:
            db.set_state("security_alert_baseline", "1")
        if not events:
            if max_id > cursor:
                db.set_state("security_alert_cursor", str(max_id))
            return summary

        frequency = (settings.get("security_alert_frequency") or "immediate").strip().lower()
        interval = ALERT_INTERVAL_SECONDS.get(frequency, 0)
        last_raw = db.get_state("security_alert_last_at", "")
        if interval > 0 and last_raw:
            try:
                last_at = datetime.strptime(last_raw, FMT)
                if 0 <= (now - last_at).total_seconds() < interval:
                    summary["message"] = f"告警邮件处于合并窗口（{frequency}），{len(events)} 起待下次发送"
                    return summary
            except ValueError:
                pass

        from .mailer import send_security_alert_mail

        ok, message = send_security_alert_mail(settings, events)
        summary["count"] = len(events)
        if ok:
            db.set_state("security_alert_cursor", str(events[-1]["id"]))
            db.set_state("security_alert_last_at", now.strftime(FMT))
            summary["sent"] = True
            summary["message"] = f"告警邮件已发送（{len(events)} 起）：{message}"
            db.add_log("WARNING", f"异常登录成功告警邮件已发送：{len(events)} 起，{message}")
        else:
            summary["message"] = f"告警邮件发送失败：{message}"
            db.add_log("WARNING", f"异常登录成功告警邮件发送失败：{message}")
    return summary


# ---------------- 查询与统计 ----------------

def _like_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _labels(row: dict[str, Any]) -> dict[str, Any]:
    row["source_text"] = SOURCE_LABELS.get(row.get("source", ""), row.get("source", ""))
    row["event_text"] = EVENT_LABELS.get(row.get("event_type", ""), row.get("event_type", ""))
    row["severity_text"] = SEVERITY_LABELS.get(row.get("severity", ""), row.get("severity", ""))
    return row


def _event_where(
    severity: str = "",
    source: str = "",
    event_type: str = "",
    keyword: str = "",
    start: str = "",
    end: str = "",
) -> tuple[str, list[Any]]:
    clauses: list[str] = []
    args: list[Any] = []
    if severity in SEVERITIES:
        clauses.append("severity = ?")
        args.append(severity)
    if source in SOURCES:
        clauses.append("source = ?")
        args.append(source)
    if event_type in EVENT_TYPES:
        clauses.append("event_type = ?")
        args.append(event_type)
    word = (keyword or "").strip()
    if word:
        escaped = f"%{_like_escape(word)}%"
        clauses.append(
            "(ip LIKE ? ESCAPE '\\' OR username LIKE ? ESCAPE '\\' OR reason LIKE ? ESCAPE '\\' "
            "OR detail LIKE ? ESCAPE '\\')"
        )
        args.extend([escaped, escaped, escaped, escaped])
    if start:
        clauses.append("ts >= ?")
        args.append(start)
    if end:
        clauses.append("ts <= ?")
        args.append(end)
    return (" WHERE " + " AND ".join(clauses) if clauses else ""), args


def query_events(
    severity: str = "",
    source: str = "",
    event_type: str = "",
    keyword: str = "",
    start: str = "",
    end: str = "",
    page: int = 1,
    per_page: int = 50,
) -> dict[str, Any]:
    """分页查询登录安全事件。"""
    where, args = _event_where(severity, source, event_type, keyword, start, end)
    with db.get_conn() as conn:
        total_row = conn.execute(f"SELECT COUNT(*) AS n FROM login_events{where}", args).fetchone()
        total = int(total_row["n"] or 0) if total_row else 0
        per_page = max(20, min(int(per_page or 50), 200))
        pages = max(1, (total + per_page - 1) // per_page)
        page = max(1, min(int(page or 1), pages))
        rows = conn.execute(
            f"SELECT id, ts, source, event_type, username, ip, port, severity, reason, detail "
            f"FROM login_events{where} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
            (*args, per_page, (page - 1) * per_page),
        ).fetchall()
    return {
        "rows": [_labels(dict(row)) for row in rows],
        "total": total,
        "page": page,
        "pages": pages,
        "per_page": per_page,
    }


def _date_span(start: str, end: str) -> tuple[date, date]:
    try:
        start_day = datetime.strptime(start[:10], "%Y-%m-%d").date()
    except (TypeError, ValueError):
        start_day = datetime.now().date()
    try:
        end_day = datetime.strptime(end[:10], "%Y-%m-%d").date()
    except (TypeError, ValueError):
        end_day = start_day
    if end_day < start_day:
        start_day, end_day = end_day, start_day
    if (end_day - start_day).days > MAX_DAILY_SPAN:
        start_day = end_day - timedelta(days=MAX_DAILY_SPAN)
    return start_day, end_day


def stats(start: str, end: str) -> dict[str, Any]:
    """统计指定时间段 [start, end] 内的登录安全事件。"""
    start_day, end_day = _date_span(start, end)
    if not start:
        start = f"{start_day.isoformat()} 00:00:00"
    if not end:
        end = f"{end_day.isoformat()} 23:59:59"

    with db.get_conn() as conn:
        grouped = conn.execute(
            "SELECT severity, event_type, source, COUNT(*) AS n FROM login_events "
            "WHERE ts >= ? AND ts <= ? GROUP BY severity, event_type, source",
            (start, end),
        ).fetchall()
        by_severity = {key: 0 for key in SEVERITIES}
        by_type = {key: 0 for key in EVENT_TYPES}
        by_source = {key: 0 for key in SOURCES}
        by_combo: dict[tuple[str, str], int] = {}
        for row in grouped:
            count = int(row["n"] or 0)
            sev, typ, src = row["severity"], row["event_type"], row["source"]
            if sev in by_severity:
                by_severity[sev] += count
            if typ in by_type:
                by_type[typ] += count
            if src in by_source:
                by_source[src] += count
            by_combo[(sev, typ)] = by_combo.get((sev, typ), 0) + count

        daily_rows = conn.execute(
            "SELECT substr(ts, 1, 10) AS day, severity, COUNT(*) AS n FROM login_events "
            "WHERE ts >= ? AND ts <= ? GROUP BY day, severity",
            (start, end),
        ).fetchall()
        hour_rows = conn.execute(
            "SELECT substr(ts, 12, 2) AS hour, COUNT(*) AS n FROM login_events "
            "WHERE ts >= ? AND ts <= ? GROUP BY hour",
            (start, end),
        ).fetchall()
        abnormal_events = conn.execute(
            "SELECT id, ts, source, event_type, username, ip, port, severity, reason, detail "
            "FROM login_events WHERE event_type = 'success' AND severity IN ('abnormal', 'malicious') "
            "AND ts >= ? AND ts <= ? ORDER BY ts DESC, id DESC LIMIT 30",
            (start, end),
        ).fetchall()
        top_ip_rows = conn.execute(
            "SELECT ip, "
            "SUM(CASE WHEN event_type = 'failure' THEN 1 ELSE 0 END) AS failures, "
            "SUM(CASE WHEN event_type = 'success' THEN 1 ELSE 0 END) AS successes, "
            "SUM(CASE WHEN severity = 'malicious' THEN 1 ELSE 0 END) AS malicious, "
            "SUM(CASE WHEN severity = 'abnormal' THEN 1 ELSE 0 END) AS abnormal, "
            "COUNT(DISTINCT CASE WHEN username != '' THEN username END) AS users, "
            "MIN(ts) AS first_seen, MAX(ts) AS last_seen "
            "FROM login_events WHERE ts >= ? AND ts <= ? AND ip != '' GROUP BY ip "
            "ORDER BY malicious DESC, failures DESC, successes DESC, last_seen DESC LIMIT 10",
            (start, end),
        ).fetchall()
        top_user_rows = conn.execute(
            "SELECT username, COUNT(*) AS n, COUNT(DISTINCT ip) AS ips FROM login_events "
            "WHERE ts >= ? AND ts <= ? AND event_type = 'failure' AND username != '' "
            "GROUP BY username ORDER BY n DESC LIMIT 10",
            (start, end),
        ).fetchall()
        ip_count_row = conn.execute(
            "SELECT COUNT(DISTINCT ip) AS n FROM login_events "
            "WHERE ts >= ? AND ts <= ? AND ip != ''",
            (start, end),
        ).fetchone()
        attack_ip_row = conn.execute(
            "SELECT COUNT(DISTINCT ip) AS n FROM login_events "
            "WHERE ts >= ? AND ts <= ? AND ip != '' AND severity = 'malicious'",
            (start, end),
        ).fetchone()

    day_map: dict[str, dict[str, int]] = {}
    for row in daily_rows:
        bucket = day_map.setdefault(row["day"], {key: 0 for key in SEVERITIES})
        if row["severity"] in bucket:
            bucket[row["severity"]] = int(row["n"] or 0)
    daily: list[dict[str, Any]] = []
    cursor_day = start_day
    while cursor_day <= end_day:
        key = cursor_day.isoformat()
        bucket = day_map.get(key, {key: 0 for key in SEVERITIES})
        total = bucket["normal"] + bucket["abnormal"] + bucket["malicious"]
        daily.append(
            {
                "day": key,
                "label": key[5:],
                "normal": bucket["normal"],
                "abnormal": bucket["abnormal"],
                "malicious": bucket["malicious"],
                "total": total,
            }
        )
        cursor_day += timedelta(days=1)

    hours = [0] * 24
    for row in hour_rows:
        try:
            hours[int(row["hour"])] = int(row["n"] or 0)
        except (TypeError, ValueError):
            continue

    top_ips: list[dict[str, Any]] = []
    max_failures = 1
    for row in top_ip_rows:
        item = dict(row)
        item["failures"] = int(item["failures"] or 0)
        item["successes"] = int(item["successes"] or 0)
        item["malicious"] = int(item["malicious"] or 0)
        item["abnormal"] = int(item["abnormal"] or 0)
        item["users"] = int(item["users"] or 0)
        max_failures = max(max_failures, item["failures"])
        if item["malicious"]:
            item["risk_text"], item["risk_cls"] = "恶意", "err"
        elif item["abnormal"]:
            item["risk_text"], item["risk_cls"] = "异常", "warn"
        else:
            item["risk_text"], item["risk_cls"] = "正常", "ok"
        top_ips.append(item)
    for item in top_ips:
        item["bar_pct"] = round(item["failures"] / max_failures * 100, 1) if max_failures else 0.0

    success_total = by_type.get("success", 0)
    failure_total = by_type.get("failure", 0)
    ban_total = by_type.get("ban", 0)
    login_total = success_total + failure_total
    normal_success = by_combo.get(("normal", "success"), 0)
    abnormal_success = sum(
        by_combo.get((sev, "success"), 0) for sev in ("abnormal", "malicious")
    )
    abnormal_failure = by_combo.get(("abnormal", "failure"), 0)
    malicious_failure = by_combo.get(("malicious", "failure"), 0)

    def pct(part: int, whole: int) -> float:
        return round(part / whole * 100, 1) if whole else 0.0

    breakdown: list[dict[str, Any]] = []
    for sev in SEVERITIES:
        s = by_combo.get((sev, "success"), 0)
        f = by_combo.get((sev, "failure"), 0)
        b = by_combo.get((sev, "ban"), 0)
        login = s + f
        breakdown.append(
            {
                "severity": sev,
                "label": SEVERITY_LABELS[sev],
                "success": s,
                "failure": f,
                "ban": b,
                "total": s + f + b,
                "login_total": login,
                "success_pct": pct(s, login),
                "failure_pct": pct(f, login),
                "login_pct": pct(login, login_total),
                "event_pct": pct(s + f + b, sum(by_severity.values())),
            }
        )

    return {
        "start": start,
        "end": end,
        "total": sum(by_severity.values()),
        "by_severity": by_severity,
        "by_type": by_type,
        "by_source": by_source,
        "success": success_total,
        "failure": failure_total,
        "ban": ban_total,
        "login_total": login_total,
        "success_pct": pct(success_total, login_total),
        "failure_pct": pct(failure_total, login_total),
        "breakdown": breakdown,
        "normal_count": by_severity.get("normal", 0),
        "abnormal_count": by_severity.get("abnormal", 0),
        "malicious_count": by_severity.get("malicious", 0),
        "normal_success": normal_success,
        "abnormal_success": abnormal_success,
        "abnormal_failure": abnormal_failure,
        "malicious_failure": malicious_failure,
        "malicious_success": sum(by_combo.get(("malicious", "success"), 0) for _ in (0,)),
        "daily": daily,
        "max_daily": max((item["total"] for item in daily), default=0),
        "hours": hours,
        "max_hour": max(hours, default=0),
        "abnormal_success_events": [_labels(dict(row)) for row in abnormal_events],
        "top_ips": top_ips,
        "top_users": [dict(row) for row in top_user_rows],
        "ip_count": int(ip_count_row["n"] or 0) if ip_count_row else 0,
        "attack_ips": int(attack_ip_row["n"] or 0) if attack_ip_row else 0,
    }


def recent_alerts(start: str, end: str, limit: int = 3) -> dict[str, Any]:
    """总览页用：最近时间段内的异常成功登录总数与最新几条。"""
    with db.get_conn() as conn:
        count_row = conn.execute(
            "SELECT COUNT(*) AS n FROM login_events WHERE event_type = 'success' "
            "AND severity IN ('abnormal', 'malicious') AND ts >= ? AND ts <= ?",
            (start, end),
        ).fetchone()
        rows = conn.execute(
            "SELECT id, ts, source, event_type, username, ip, severity, reason, detail "
            "FROM login_events WHERE event_type = 'success' AND severity IN ('abnormal', 'malicious') "
            "AND ts >= ? AND ts <= ? ORDER BY ts DESC, id DESC LIMIT ?",
            (start, end, int(limit)),
        ).fetchall()
    return {
        "count": int(count_row["n"] or 0) if count_row else 0,
        "events": [_labels(dict(row)) for row in rows],
    }


def _csv_safe(value: Any) -> str:
    text = str(value)
    # 以 = + - @ 开头会被 Excel 当公式；\t / \r / \n 开头的值在部分表格软件里同样会被解析为公式
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r", "\n") else text


def events_csv(
    severity: str = "",
    source: str = "",
    event_type: str = "",
    keyword: str = "",
    start: str = "",
    end: str = "",
) -> str:
    """导出筛选后的登录安全事件为 CSV（带 BOM）。"""
    where, args = _event_where(severity, source, event_type, keyword, start, end)
    with db.get_conn() as conn:
        rows = conn.execute(
            f"SELECT ts, source, event_type, username, ip, port, severity, reason, detail "
            f"FROM login_events{where} ORDER BY ts DESC, id DESC",
            args,
        ).fetchall()
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["时间", "来源", "类型", "用户名", "IP", "端口", "风险级别", "判定原因", "详情"])
    for row in rows:
        writer.writerow(
            [
                row["ts"],
                SOURCE_LABELS.get(row["source"], row["source"]),
                EVENT_LABELS.get(row["event_type"], row["event_type"]),
                _csv_safe(row["username"]),
                _csv_safe(row["ip"]),
                row["port"] or "",
                SEVERITY_LABELS.get(row["severity"], row["severity"]),
                _csv_safe(row["reason"]),
                _csv_safe(row["detail"]),
            ]
        )
    return "\ufeff" + buffer.getvalue()
