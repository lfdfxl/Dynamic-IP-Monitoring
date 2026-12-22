"""SQLite 持久化层：管理员、全局配置、监测目标、托管平台账号、状态与日志。"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterator

from . import crypto
from .auth import hash_password, verify_password
from .crypto import DATA_DIR, decrypt_text, encrypt_text

DB_FILE = DATA_DIR / "monitor.db"
_write_lock = threading.Lock()
_local = threading.local()

RECORD_TYPES = ("A", "AAAA", "BOTH")
SOURCES = ("dns", "provider")
TARGET_FIELDS = ("label", "source", "host", "record_type", "dns_server", "account_id", "zone", "zone_name")
HOST_PATTERN = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

DEFAULT_SETTINGS: dict[str, str] = {
    "fixed_ips": "",                 # 每行一个 IP 或 CIDR
    "ipv6_mode": "exact",            # exact=原地址(/128)；prefix=监测地址按掩码成网段；probe=公网探测地址按掩码成网段
    "ipv6_prefix_len": "64",         # ipv6_mode 非 exact 时使用的掩码长度
    "jail_name": "sshd",
    "jail_config_path": "/etc/fail2ban/jail.d/zz-dynamic-ip.local",
    "fail2ban_client": "fail2ban-client",
    "ssh_port": "",
    "write_port": "0",               # 1 = 将 port 写入 jail 配置
    "simulate": "0",                 # 1 = 模拟模式，不执行 fail2ban 命令
    # 访问控制模式：blacklist=仅 fail2ban 封禁异常 IP；whitelist=nftables 只放行白名单访问 SSH
    "access_mode": "blacklist",
    "mail_enabled": "1",
    "mail_preset": "qq",
    "smtp_host": "smtp.qq.com",
    "smtp_port": "465",
    "smtp_ssl": "1",                 # 1 = SSL(465), 0 = STARTTLS(587)
    "smtp_user": "",
    "smtp_password": "",             # 邮箱授权码/应用专用密码，加密存储
    "mail_to": "",                   # 多个收件邮箱，逗号或换行分隔
    "interval_minutes": "5",
    # 邮件发信主机标识：interface_ip=接口IP，public_ip=公网探测，host_name=本机名称
    "host_identity_source": "interface_ip",
    "host_ip_check_url": "ipify",     # 公网 IP 检测来源（IP_CHECK_SERVICES 的键，或 custom）
    "host_ip_check_url_custom": "",               # 自定义检测地址
    "host_name_mode": "fixed",        # fixed=固定名称，template=命名模板
    "host_name_fixed": "",            # 手动输入的固定名称
    "host_name_template": "{hostname} ({interface_ip})",  # 命名模板
    # ---------------- 安全监测 ----------------
    "security_enabled": "1",          # 1 = 每轮监测与手动采集时读取系统登录日志与 fail2ban 日志
    "security_trusted_ips": "127.0.0.1/8\n::1/128\n10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16",
    "security_auth_log": "",          # 留空自动探测 /var/log/auth.log 或 /var/log/secure
    "security_fail2ban_log": "",      # 留空使用 /var/log/fail2ban.log
    "security_alert_mail": "0",       # 1 = 异常成功登录时发送告警邮件（默认关闭，需用户主动开启）
    "security_alert_frequency": "immediate",  # immediate / 10m / 30m / hourly
}
EDITABLE_KEYS = set(DEFAULT_SETTINGS)

# 旧版单域名配置项，迁移到 targets / provider_accounts 后删除
LEGACY_KEYS = ("ddns_host", "ip_source", "dnspod_id", "dnspod_token", "dnspod_domain", "dnspod_subdomain")

# 旧的默认文件名会被 jail.d 里字母序在后的 .local（如 sshd.local）覆盖，迁移到 zz- 前缀
LEGACY_JAIL_PATHS = {"/etc/fail2ban/jail.d/dynamic-ip.local": "/etc/fail2ban/jail.d/zz-dynamic-ip.local"}

# 旧版单目标时代的全局状态键，已有 target_state 表后不再使用，迁移时清掉
LEGACY_STATE_KEYS = ("last_ip", "last_ip_change", "last_check")

# 日志表保留的记录条数
LOG_KEEP = 10000

# 登录安全事件表保留的记录条数
LOGIN_EVENT_KEEP = 50000

# 升级后按 IP 生效区间重算历史登录事件的一次性状态标记
RECLASS_STATE_KEY = "security_ip_history_reclass"

MASK = "••••••"


def use_database(path: Path | None) -> None:
    """切换当前线程使用的数据库文件（测试隔离用），传 None 恢复默认。"""
    _local.db_file = path
    crypto.use_key_file(path.parent / "secret.key" if path is not None else None)


def _db_file() -> Path:
    return getattr(_local, "db_file", None) or DB_FILE


def current_db_file() -> Path:
    """当前线程使用的数据库文件路径（后台线程需要沿用调用方的库时使用）。"""
    return _db_file()


def _now() -> str:
    # 与 monitor 的日志/邮件时间保持同一种格式，避免页面上出现 2026-12-05T10:20:46
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _connect() -> sqlite3.Connection:
    path = _db_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    # journal_mode 在 init_db 中一次性设置；timeout 参数已覆盖 busy_timeout
    conn = sqlite3.connect(str(path), timeout=15)
    conn.row_factory = sqlite3.Row
    return conn


@contextmanager
def get_conn() -> Iterator[sqlite3.Connection]:
    conn = _connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _fetch_all(sql: str, args: tuple = ()) -> list[sqlite3.Row]:
    with get_conn() as conn:
        return conn.execute(sql, args).fetchall()


def _fetch_one(sql: str, args: tuple = ()) -> sqlite3.Row | None:
    with get_conn() as conn:
        return conn.execute(sql, args).fetchone()


# ---------------- 初始化与迁移 ----------------

SCHEMA = f"""
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS admin (
    id            INTEGER PRIMARY KEY CHECK (id = 1),
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS state (
    key   TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS logs (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts      TEXT NOT NULL,
    level   TEXT NOT NULL,
    message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_logs_id ON logs(id DESC);
CREATE INDEX IF NOT EXISTS idx_logs_ts ON logs(ts DESC);
CREATE INDEX IF NOT EXISTS idx_logs_level ON logs(level);
-- 已安装实例的触发器是旧上限，先删后建才能让 LOG_KEEP 生效
DROP TRIGGER IF EXISTS trg_logs_limit;
CREATE TRIGGER trg_logs_limit AFTER INSERT ON logs
BEGIN
    DELETE FROM logs WHERE id <= (SELECT MAX(id) - {LOG_KEEP} FROM logs);
END;
CREATE TABLE IF NOT EXISTS provider_accounts (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    provider   TEXT NOT NULL,
    label      TEXT NOT NULL,
    auth       TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS targets (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    label       TEXT NOT NULL,
    source      TEXT NOT NULL,
    host        TEXT NOT NULL,
    record_type TEXT NOT NULL,
    dns_server  TEXT NOT NULL DEFAULT '',
    account_id  INTEGER,
    zone        TEXT NOT NULL DEFAULT '',
    zone_name   TEXT NOT NULL DEFAULT '',
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS target_state (
    target_id   INTEGER PRIMARY KEY,
    ips         TEXT NOT NULL DEFAULT '[]',
    last_change TEXT,
    last_check  TEXT,
    last_error  TEXT
);
-- 登录安全事件：SSH / fail2ban / 管理后台登录，按风险级别分类后长期保存
CREATE TABLE IF NOT EXISTS login_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,
    source      TEXT NOT NULL,
    event_type  TEXT NOT NULL,
    username    TEXT NOT NULL DEFAULT '',
    ip          TEXT NOT NULL DEFAULT '',
    port        INTEGER NOT NULL DEFAULT 0,
    is_invalid  INTEGER NOT NULL DEFAULT 0,
    severity    TEXT NOT NULL DEFAULT 'normal',
    reason      TEXT NOT NULL DEFAULT '',
    detail      TEXT NOT NULL DEFAULT '',
    ingested_at TEXT NOT NULL
);
-- IP 生效时间段记录：监测目标动态 IP 与服务器公网 IP 的地址、生效时间、失效时间
CREATE TABLE IF NOT EXISTS ip_history (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    ip             TEXT NOT NULL,
    scope          TEXT NOT NULL DEFAULT 'target',
    target_id      INTEGER,
    label          TEXT NOT NULL DEFAULT '',
    effective_from TEXT NOT NULL,
    effective_to   TEXT,
    note           TEXT NOT NULL DEFAULT '',
    created_at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ip_history_ip ON ip_history(ip);
CREATE INDEX IF NOT EXISTS idx_ip_history_time ON ip_history(effective_from, effective_to);
CREATE INDEX IF NOT EXISTS idx_ip_history_scope ON ip_history(scope, effective_to);
CREATE UNIQUE INDEX IF NOT EXISTS idx_login_events_uniq
    ON login_events(source, ts, event_type, username, ip, port, detail)
    WHERE source != 'web';
CREATE INDEX IF NOT EXISTS idx_login_events_ts ON login_events(ts DESC);
CREATE INDEX IF NOT EXISTS idx_login_events_ip ON login_events(ip);
CREATE INDEX IF NOT EXISTS idx_login_events_sev ON login_events(severity);
DROP TRIGGER IF EXISTS trg_login_events_limit;
CREATE TRIGGER trg_login_events_limit AFTER INSERT ON login_events
BEGIN
    DELETE FROM login_events WHERE id <= (SELECT MAX(id) - {LOGIN_EVENT_KEEP} FROM login_events);
END;
"""


def init_db() -> None:
    with _write_lock, get_conn() as conn:
        conn.executescript(SCHEMA)
        existing = {row["key"] for row in conn.execute("SELECT key FROM settings")}
        for key, value in DEFAULT_SETTINGS.items():
            if key not in existing:
                conn.execute(
                    "INSERT INTO settings(key, value) VALUES (?, ?)", (key, encrypt_text(value))
                )
        _migrate_legacy(conn)
        _migrate_jail_path(conn)
        _migrate_host_ip_check_url(conn)
        _migrate_login_events_index(conn)
        _migrate_ip_history(conn)
        _normalize_ip_history_times(conn)
        _cleanup_legacy_state(conn)
        _trim_logs(conn)


def _cleanup_legacy_state(conn: sqlite3.Connection) -> None:
    """删除旧版遗留的全局状态键（必须在 _migrate_legacy 之后，迁移还要读 last_ip）。"""
    placeholders = ",".join("?" * len(LEGACY_STATE_KEYS))
    conn.execute(f"DELETE FROM state WHERE key IN ({placeholders})", LEGACY_STATE_KEYS)


def _trim_logs(conn: sqlite3.Connection) -> None:
    """触发器只在插入时裁剪；这里补一次，让已超量的历史日志立刻收敛。"""
    conn.execute("DELETE FROM logs WHERE id <= (SELECT MAX(id) - ? FROM logs)", (LOG_KEEP,))


def _migrate_login_events_index(conn: sqlite3.Connection) -> None:
    """管理后台登录事件不参与唯一去重：同一秒多次失败/成功都是独立事件。

    旧库的索引没有 WHERE 条件，IF NOT EXISTS 不会更新，需检测后重建。
    """
    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_login_events_uniq'"
    ).fetchone()
    if row is None or "WHERE source" in (row["sql"] or ""):
        return
    conn.execute("DROP INDEX idx_login_events_uniq")
    conn.execute(
        "CREATE UNIQUE INDEX idx_login_events_uniq ON login_events"
        "(source, ts, event_type, username, ip, port, detail) WHERE source != 'web'"
    )


IP_HISTORY_SCOPES = ("target", "server")
_RE_IP_CHANGE = re.compile(
    r"^(?:\[(?P<label>[^\]]*)\]\s*)?IP 变化\s*[：:]\s*(?P<old>.*?)\s*→\s*(?P<new>[^；;]*)(?:[；;].*)?$"
)


def _history_ts(value: Any) -> str:
    """把时间统一成 YYYY-MM-DD HH:MM:SS；旧日志的 ISO `T` 分隔/毫秒会破坏字符串比较。"""
    text = str(value or "").strip()
    if not text:
        return ""
    match = re.match(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})", text)
    if match:
        return f"{match.group(1)} {match.group(2)}"
    match = re.match(r"^(\d{4}-\d{2}-\d{2})$", text)
    if match:
        return f"{match.group(1)} 00:00:00"
    return text.replace("T", " ")


def _history_ip(value: Any) -> str:
    """把 IP 规范化为可比较的文本；非法值返回空串。"""
    text = str(value or "").strip()
    if text.startswith("[") and "]" in text:
        text = text[1 : text.index("]")]
    if not text:
        return ""
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return ""
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return str(addr)


def _split_history_ips(text: str) -> list[str]:
    """解析日志中的 `a,b` 地址列表；`(首次)` 等占位内容返回空列表。"""
    raw = (text or "").strip()
    if not raw or "首次" in raw:
        return []
    ips: list[str] = []
    for token in re.split(r"[\s,，]+", raw):
        ip = _history_ip(token)
        if ip and ip not in ips:
            ips.append(ip)
    return ips


def _migrate_ip_history(conn: sqlite3.Connection) -> None:
    """从历史「IP 变化」日志与 targets/target_state 回填 ip_history（仅在表为空时执行一次）。

    区间按左闭右开 [effective_from, effective_to) 记录，effective_to 为空表示当前仍生效。
    旧库日志被裁剪、缺少首次变化记录时，旧地址的起始时间按库里最早记录估算。
    """
    if conn.execute("SELECT 1 FROM ip_history LIMIT 1").fetchone():
        return
    created = _now()
    row = conn.execute("SELECT MIN(ts) AS ts FROM logs").fetchone()
    earliest_log = _history_ts(row["ts"] if row and row["ts"] else "") or created
    target_rows = conn.execute(
        "SELECT t.id, t.label, s.ips, s.last_change FROM targets t "
        "LEFT JOIN target_state s ON s.target_id = t.id ORDER BY t.id"
    ).fetchall()
    targets: dict[str, dict[str, Any]] = {}
    for item in target_rows:
        # 允许目标重名：同名只取第一条用于关联 target_id，区间仍按 label 回放
        targets.setdefault(item["label"] or "", dict(item))

    active: dict[str, dict[str, int]] = {}

    def open_interval(label: str, target_id: int | None, ip: str, start: str, note: str) -> int:
        cur = conn.execute(
            "INSERT INTO ip_history(ip, scope, target_id, label, effective_from, effective_to, note, created_at) "
            "VALUES (?, 'target', ?, ?, ?, NULL, ?, ?)",
            (ip, target_id, label, start, note, created),
        )
        return int(cur.lastrowid)

    def close_interval(row_id: int, at: str) -> None:
        conn.execute(
            "UPDATE ip_history SET effective_to = ? WHERE id = ? AND (effective_to IS NULL OR effective_to > ?)",
            (at, row_id, at),
        )

    logs = conn.execute(
        "SELECT ts, message FROM logs WHERE message LIKE '%IP 变化%' ORDER BY ts ASC, id ASC"
    ).fetchall()
    for entry in logs:
        match = _RE_IP_CHANGE.match(entry["message"] or "")
        if not match:
            continue
        ts = _history_ts(entry["ts"])
        if not ts:
            continue
        label = (match.group("label") or "").strip()
        old_ips = _split_history_ips(match.group("old"))
        new_ips = _split_history_ips(match.group("new"))
        if not new_ips:
            continue
        target = targets.get(label)
        target_id = target["id"] if target else None
        slots = active.setdefault(label, {})
        if not slots and old_ips:
            for ip in old_ips:
                if ip not in new_ips:
                    slots[ip] = open_interval(
                        label, target_id, ip, earliest_log, "历史日志回填（起始时间按最早记录估算）"
                    )
        for ip, row_id in list(slots.items()):
            if ip not in new_ips:
                close_interval(row_id, ts)
                del slots[ip]
        for ip in new_ips:
            if ip not in slots:
                slots[ip] = open_interval(label, target_id, ip, ts, "历史日志回填")

    # 用目标当前状态补齐或收尾（日志被裁剪、从未记录变化的情况）
    for label, target in targets.items():
        target_id = target["id"]
        try:
            current = [_history_ip(item) for item in json.loads(target.get("ips") or "[]")]
        except (TypeError, ValueError):
            current = []
        current = [ip for ip in current if ip]
        if not current:
            continue
        last_change = _history_ts(target.get("last_change") or "")
        slots = active.setdefault(label, {})
        for ip, row_id in list(slots.items()):
            if ip not in current:
                close_interval(row_id, last_change or earliest_log)
                del slots[ip]
        for ip in current:
            if ip not in slots:
                slots[ip] = open_interval(
                    label, target_id, ip, last_change or earliest_log, "按目标当前状态回填"
                )


def _normalize_ip_history_times(conn: sqlite3.Connection) -> None:
    """统一已有间隔记录的时间格式；格式被修正过时触发下一次全量重算。"""
    changed = False
    rows = conn.execute(
        "SELECT id, effective_from, effective_to FROM ip_history"
    ).fetchall()
    for row in rows:
        start = _history_ts(row["effective_from"])
        end = _history_ts(row["effective_to"]) if row["effective_to"] else None
        if start != row["effective_from"] or end != row["effective_to"]:
            conn.execute(
                "UPDATE ip_history SET effective_from = ?, effective_to = ? WHERE id = ?",
                (start, end, row["id"]),
            )
            changed = True
    if changed:
        # 区间边界修正后，旧事件的分类可能随之变化，清掉标记让下一次采集重新研判
        conn.execute("DELETE FROM state WHERE key = ?", (RECLASS_STATE_KEY,))


def _migrate_jail_path(conn: sqlite3.Connection) -> None:
    """把旧默认的 jail 配置文件名换成排序更靠后的名字；自定义路径不动。"""
    row = conn.execute("SELECT value FROM settings WHERE key = 'jail_config_path'").fetchone()
    if row is None:
        return
    current = (decrypt_text(row["value"]) or "").strip()
    target = LEGACY_JAIL_PATHS.get(current)
    if target:
        conn.execute(
            "UPDATE settings SET value = ? WHERE key = 'jail_config_path'", (encrypt_text(target),)
        )


def _migrate_host_ip_check_url(conn: sqlite3.Connection) -> None:
    """旧版默认直接把检测地址 URL 存在 host_ip_check_url 里；迁移成内置键或 custom。

    兼容三种历史值：内置服务的 URL、自定义 http(s) URL、其它非法值（回退 ipify）。
    """
    row = conn.execute("SELECT value FROM settings WHERE key = 'host_ip_check_url'").fetchone()
    if row is None:
        return
    from .mailer import IP_CHECK_SERVICES

    current = (decrypt_text(row["value"]) or "").strip()
    if current in IP_CHECK_SERVICES or current == "custom":
        return
    reverse = {url: key for key, url in IP_CHECK_SERVICES.items()}
    custom_url = ""
    if current in reverse:
        target = reverse[current]
    elif current.startswith(("http://", "https://")):
        target, custom_url = "custom", current
    else:
        target = "ipify" if "ipify" in IP_CHECK_SERVICES else next(iter(IP_CHECK_SERVICES))
    conn.execute(
        "UPDATE settings SET value = ? WHERE key = 'host_ip_check_url'", (encrypt_text(target),)
    )
    if custom_url:
        custom_row = conn.execute(
            "SELECT value FROM settings WHERE key = 'host_ip_check_url_custom'"
        ).fetchone()
        existing = (decrypt_text(custom_row["value"]) or "").strip() if custom_row else ""
        if not existing:
            conn.execute(
                "INSERT INTO settings(key, value) VALUES ('host_ip_check_url_custom', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (encrypt_text(custom_url),),
            )


def _migrate_legacy(conn: sqlite3.Connection) -> None:
    """把旧版的单域名配置迁移为一条监测目标；迁移后删除旧键，重复调用无副作用。"""
    placeholders = ",".join("?" * len(LEGACY_KEYS))
    rows = conn.execute(
        f"SELECT key, value FROM settings WHERE key IN ({placeholders})", LEGACY_KEYS
    ).fetchall()
    if not rows:
        return
    legacy = {row["key"]: decrypt_text(row["value"]) for row in rows}
    host = (legacy.get("ddns_host") or "").strip().lower().rstrip(".")
    has_targets = conn.execute("SELECT 1 FROM targets LIMIT 1").fetchone() is not None
    if host and not has_targets and HOST_PATTERN.match(host):
        if legacy.get("ip_source") == "dnspod" and all(
            (legacy.get(k) or "").strip() for k in ("dnspod_id", "dnspod_token", "dnspod_domain", "dnspod_subdomain")
        ):
            zone = legacy["dnspod_domain"].strip().lower()
            auth = encrypt_text(json.dumps({"id": legacy["dnspod_id"].strip(), "token": legacy["dnspod_token"].strip()}))
            cur = conn.execute(
                "INSERT INTO provider_accounts(provider, label, auth, created_at) VALUES (?, ?, ?, ?)",
                ("dnspod", f"DNSPod {zone}", auth, _now()),
            )
            cur = conn.execute(
                "INSERT INTO targets(label, source, host, record_type, account_id, zone, zone_name, enabled, created_at) "
                "VALUES (?, 'provider', ?, 'A', ?, ?, ?, 1, ?)",
                (host, host, cur.lastrowid, zone, zone, _now()),
            )
        else:
            cur = conn.execute(
                "INSERT INTO targets(label, source, host, record_type, enabled, created_at) "
                "VALUES (?, 'dns', ?, 'A', 1, ?)",
                (host, host, _now()),
            )
        last_ip = conn.execute("SELECT value FROM state WHERE key = 'last_ip'").fetchone()
        if last_ip and last_ip["value"]:
            changed = conn.execute("SELECT value FROM state WHERE key = 'last_ip_change'").fetchone()
            conn.execute(
                "INSERT INTO target_state(target_id, ips, last_change) VALUES (?, ?, ?)",
                (cur.lastrowid, json.dumps([last_ip["value"]]), changed["value"] if changed else None),
            )
    conn.execute(f"DELETE FROM settings WHERE key IN ({placeholders})", LEGACY_KEYS)


# ---------------- 管理员 ----------------

def has_admin() -> bool:
    return _fetch_one("SELECT 1 FROM admin WHERE id = 1") is not None


def create_admin(username: str, password: str) -> bool:
    if has_admin():
        return False
    with _write_lock, get_conn() as conn:
        conn.execute(
            "INSERT INTO admin(id, username, password_hash, created_at) VALUES (1, ?, ?, ?)",
            (username.strip(), hash_password(password), _now()),
        )
    return True


def verify_admin(username: str, password: str) -> bool:
    row = _fetch_one("SELECT username, password_hash FROM admin WHERE id = 1")
    if row is None:
        return False
    return row["username"] == username.strip() and verify_password(password, row["password_hash"])


def get_admin_username() -> str:
    row = _fetch_one("SELECT username FROM admin WHERE id = 1")
    return row["username"] if row else ""


def update_admin_password(password: str) -> None:
    with _write_lock, get_conn() as conn:
        conn.execute("UPDATE admin SET password_hash = ? WHERE id = 1", (hash_password(password),))


# ---------------- 全局配置 ----------------

def get_setting(key: str, default: str = "") -> str:
    row = _fetch_one("SELECT value FROM settings WHERE key = ?", (key,))
    return decrypt_text(row["value"]) if row else default


def get_all_settings() -> dict[str, str]:
    result = dict(DEFAULT_SETTINGS)
    for row in _fetch_all("SELECT key, value FROM settings"):
        if row["key"] in EDITABLE_KEYS:
            result[row["key"]] = decrypt_text(row["value"])
    return result


def set_settings(values: dict[str, Any]) -> None:
    """只更新传入的键，不会清空未传入的配置。"""
    payload = {k: str(v) for k, v in values.items() if k in EDITABLE_KEYS}
    if not payload:
        return
    with _write_lock, get_conn() as conn:
        for key, value in payload.items():
            conn.execute(
                "INSERT INTO settings(key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, encrypt_text(value)),
            )


# ---------------- 托管平台账号 ----------------

def list_accounts() -> list[dict[str, Any]]:
    rows = _fetch_all("SELECT id, provider, label, created_at FROM provider_accounts ORDER BY id")
    return [dict(row) for row in rows]


def get_account(account_id: int, with_auth: bool = True) -> dict[str, Any] | None:
    row = _fetch_one("SELECT * FROM provider_accounts WHERE id = ?", (account_id,))
    if row is None:
        return None
    account = dict(row)
    if with_auth:
        try:
            account["auth"] = json.loads(decrypt_text(account.pop("auth")) or "{}")
        except (TypeError, ValueError):
            account["auth"] = {}
    else:
        account.pop("auth", None)
    return account


def save_account(provider: str, label: str, auth: dict[str, str], account_id: int | None = None) -> tuple[int | None, str]:
    """新增或修改平台账号。编辑时字段值为空表示保留原值。成功返回 (id, '')。"""
    label = label.strip() or provider
    if account_id is not None:
        current = get_account(account_id)
        if current is None:
            return None, "账号不存在"
        merged = dict(current["auth"])
        for key, value in auth.items():
            if value.strip():
                merged[key] = value.strip()
        auth = merged
    cleaned = {k.strip(): v.strip() for k, v in auth.items() if v.strip()}
    if not cleaned:
        return None, "至少填写一项凭据"
    encrypted = encrypt_text(json.dumps(cleaned, ensure_ascii=False))
    with _write_lock, get_conn() as conn:
        if account_id is None:
            cur = conn.execute(
                "INSERT INTO provider_accounts(provider, label, auth, created_at) VALUES (?, ?, ?, ?)",
                (provider, label, encrypted, _now()),
            )
            return int(cur.lastrowid), ""
        conn.execute(
            "UPDATE provider_accounts SET provider = ?, label = ?, auth = ? WHERE id = ?",
            (provider, label, encrypted, account_id),
        )
    return account_id, ""


def delete_account(account_id: int) -> None:
    with _write_lock, get_conn() as conn:
        conn.execute("DELETE FROM provider_accounts WHERE id = ?", (account_id,))


# ---------------- 监测目标 ----------------

def _normalize_dns_server(value: str) -> str:
    """规范化 DNS 服务器地址，返回纯 IP；支持 [IPv6]:port 与 IPv4:port 写法。

    dnspython 的 nameservers 只接受地址本身，带端口会直接解析失败，所以这里去掉端口。
    """
    text = value.strip()
    if text.startswith("[") and "]" in text:
        text = text[1 : text.index("]")]
    elif text.count(":") == 1:
        text = text.rsplit(":", 1)[0]
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return ""


def validate_target(values: dict[str, Any]) -> tuple[dict[str, str], str]:
    """校验并规范化监测目标字段，成功返回 (cleaned, '')。"""
    source = str(values.get("source") or "dns").strip()
    if source not in SOURCES:
        return {}, "来源只能是 DNS 查询或托管平台"
    host = str(values.get("host") or "").strip().lower().rstrip(".")
    if not HOST_PATTERN.match(host):
        return {}, "域名格式不正确"
    record_type = str(values.get("record_type") or "A").strip().upper()
    if record_type not in RECORD_TYPES:
        return {}, "记录类型只能是 A、AAAA 或 BOTH"
    dns_server = str(values.get("dns_server") or "").strip()
    if dns_server:
        dns_server = _normalize_dns_server(dns_server)
        if not dns_server:
            return {}, "DNS 服务器必须是一个 IP 地址"
    cleaned: dict[str, str] = {
        "label": str(values.get("label") or "").strip() or host,
        "source": source,
        "host": host,
        "record_type": record_type,
        "dns_server": dns_server if source == "dns" else "",
        "account_id": "",
        "zone": str(values.get("zone") or "").strip(),
        "zone_name": str(values.get("zone_name") or "").strip().lower().rstrip("."),
    }
    if source == "provider":
        try:
            cleaned["account_id"] = str(int(values.get("account_id") or 0))
        except (TypeError, ValueError):
            return {}, "请选择托管平台账号"
        account = get_account(int(cleaned["account_id"]))
        if account is None:
            return {}, "请选择托管平台账号"
        if account["provider"] in ("azure", "linode") and not (cleaned["zone"] and cleaned["zone_name"]):
            return {}, "该平台需要同时填写区域和区域名（主域名）"
        if account["provider"] in ("dnspod", "aliyun", "godaddy", "digitalocean") and not HOST_PATTERN.match(
            cleaned["zone"].lower().rstrip(".")
        ):
            return {}, "该平台需要填写主域名作为区域"
        if not cleaned["zone"]:
            return {}, "请填写区域（Zone / 域名 / 资源组）"
    return cleaned, ""


def list_targets(enabled_only: bool = False) -> list[dict[str, Any]]:
    sql = (
        "SELECT t.*, a.provider, a.label AS account_label, s.ips, s.last_change, s.last_check, s.last_error "
        "FROM targets t LEFT JOIN provider_accounts a ON a.id = t.account_id "
        "LEFT JOIN target_state s ON s.target_id = t.id"
    )
    if enabled_only:
        sql += " WHERE t.enabled = 1"
    result = []
    for row in _fetch_all(sql + " ORDER BY t.id"):
        item = dict(row)
        try:
            item["ips"] = json.loads(item.get("ips") or "[]")
        except (TypeError, ValueError):
            item["ips"] = []
        result.append(item)
    return result


def get_target(target_id: int) -> dict[str, Any] | None:
    for item in list_targets():
        if item["id"] == target_id:
            return item
    return None


def save_target(values: dict[str, Any], target_id: int | None = None) -> tuple[int | None, str]:
    cleaned, error = validate_target(values)
    if error:
        return None, error
    fields = ("label", "source", "host", "record_type", "dns_server", "zone", "zone_name")
    params = [cleaned[name] for name in fields]
    with _write_lock, get_conn() as conn:
        if target_id is None:
            cur = conn.execute(
                "INSERT INTO targets(label, source, host, record_type, dns_server, zone, zone_name, account_id, enabled, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)",
                (*params, int(cleaned["account_id"] or 0) or None, _now()),
            )
            return int(cur.lastrowid), ""
        if conn.execute("SELECT 1 FROM targets WHERE id = ?", (target_id,)).fetchone() is None:
            return None, "监测目标不存在"
        assignments = ", ".join(f"{name} = ?" for name in fields)
        conn.execute(
            f"UPDATE targets SET {assignments}, account_id = ? WHERE id = ?",
            (*params, int(cleaned["account_id"] or 0) or None, target_id),
        )
    return target_id, ""


def set_target_enabled(target_id: int, enabled: bool) -> None:
    with _write_lock, get_conn() as conn:
        conn.execute("UPDATE targets SET enabled = ? WHERE id = ?", (1 if enabled else 0, target_id))
        if not enabled:
            # 停用后目标不再参与白名单，关闭其生效区间，避免旧地址继续被当成可信来源
            stamp = _now()
            conn.execute(
                "UPDATE ip_history SET effective_to = ? WHERE scope = 'target' AND target_id = ? "
                "AND (effective_to IS NULL OR effective_to > ?)",
                (stamp, target_id, stamp),
            )


def delete_target(target_id: int) -> None:
    with _write_lock, get_conn() as conn:
        conn.execute("DELETE FROM target_state WHERE target_id = ?", (target_id,))
        conn.execute("DELETE FROM targets WHERE id = ?", (target_id,))
        stamp = _now()
        conn.execute(
            "UPDATE ip_history SET effective_to = ? WHERE scope = 'target' AND target_id = ? "
            "AND (effective_to IS NULL OR effective_to > ?)",
            (stamp, target_id, stamp),
        )


# ---------------- 运行状态 ----------------

def get_state(key: str, default: str = "") -> str:
    row = _fetch_one("SELECT value FROM state WHERE key = ?", (key,))
    return row["value"] if row and row["value"] is not None else default


def set_state(key: str, value: str) -> None:
    with _write_lock, get_conn() as conn:
        conn.execute(
            "INSERT INTO state(key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, str(value)),
        )


def update_target_state(
    target_id: int,
    ips: list[str] | None = None,
    changed_at: str | None = None,
    checked_at: str | None = None,
    error: str | None = None,
) -> None:
    """只更新传入的字段；ips 为 None 表示保留上次的 IP（解析失败时避免把人锁在外面）。"""
    with _write_lock, get_conn() as conn:
        row = conn.execute("SELECT ips FROM target_state WHERE target_id = ?", (target_id,)).fetchone()
        if row is None:
            conn.execute(
                "INSERT INTO target_state(target_id, ips) VALUES (?, ?)", (target_id, json.dumps(ips or []))
            )
        elif ips is not None:
            conn.execute("UPDATE target_state SET ips = ? WHERE target_id = ?", (json.dumps(ips), target_id))
        sets, args = [], []
        if changed_at is not None:
            sets.append("last_change = ?")
            args.append(changed_at)
        if checked_at is not None:
            sets.append("last_check = ?")
            args.append(checked_at)
        if error is not None:
            sets.append("last_error = ?")
            args.append(error)
        if sets:
            args.append(target_id)
            conn.execute(f"UPDATE target_state SET {', '.join(sets)} WHERE target_id = ?", args)


# ---------------- IP 生效历史 ----------------

def apply_ip_history(
    scope: str,
    current_ips: list[str],
    at: str,
    target_id: int | None = None,
    label: str = "",
    note: str = "",
    initial_from: str | None = None,
) -> dict[str, list[str]]:
    """按当前有效 IP 集合维护生效区间：消失的地址在 at 失效，新出现的从 at 生效。

    scope='target' 按 target_id 维度维护；scope='server' 维护服务器自身公网 IP。
    initial_from 仅在该 scope 尚无任何历史记录时作为首个区间的生效起点（首次探测回溯用）。
    返回本次新增/失效的地址，调用方可据此重算相关登录事件。
    """
    scope = scope if scope in IP_HISTORY_SCOPES else "target"
    at = _history_ts(at)
    initial_from = _history_ts(initial_from) if initial_from else None
    ips: list[str] = []
    for item in current_ips or []:
        ip = _history_ip(item)
        if ip and ip not in ips:
            ips.append(ip)
    if not at or not ips:
        return {"added": [], "closed": []}  # 探测/解析为空时不清空历史，避免误解封
    with _write_lock, get_conn() as conn:
        if scope == "target":
            where, where_args = "scope = 'target' AND target_id = ?", [target_id]
        else:
            where, where_args = "scope = 'server'", []
        rows = conn.execute(
            f"SELECT id, ip, effective_from FROM ip_history WHERE {where} "
            "AND (effective_to IS NULL OR effective_to > ?)",
            (*where_args, at),
        ).fetchall()
        active = {row["ip"]: row for row in rows}
        closed: list[str] = []
        for ip, row in active.items():
            if ip not in ips:
                conn.execute(
                    "UPDATE ip_history SET effective_to = ? WHERE id = ? "
                    "AND (effective_to IS NULL OR effective_to > ?)",
                    (at, row["id"], at),
                )
                closed.append(ip)
        has_prior = (
            conn.execute("SELECT 1 FROM ip_history WHERE scope = ? LIMIT 1", (scope,)).fetchone()
            is not None
        )
        start = at
        if initial_from and not has_prior and initial_from <= at:
            start = initial_from
        created = _now()
        added: list[str] = []
        for ip in ips:
            if ip in active:
                continue
            conn.execute(
                "INSERT INTO ip_history(ip, scope, target_id, label, effective_from, effective_to, note, created_at) "
                "VALUES (?, ?, ?, ?, ?, NULL, ?, ?)",
                (ip, scope, target_id if scope == "target" else None, label, start, note, created),
            )
            added.append(ip)
        return {"added": added, "closed": closed}


def close_target_ip_history(target_id: int, at: str | None = None) -> None:
    """目标被停用/删除时关闭其未失效区间，避免旧地址长期被当成可信来源。"""
    stamp = at or _now()
    with _write_lock, get_conn() as conn:
        conn.execute(
            "UPDATE ip_history SET effective_to = ? WHERE scope = 'target' AND target_id = ? "
            "AND (effective_to IS NULL OR effective_to > ?)",
            (stamp, target_id, stamp),
        )


def ip_history_covers(conn: sqlite3.Connection, ip: str, ts: str) -> bool:
    """判断 ip 在时间点 ts 是否落在某段已记录的生效区间内（左闭右开）。"""
    normalized = _history_ip(ip)
    stamp = _history_ts(ts)
    if not normalized or not stamp:
        return False
    row = conn.execute(
        "SELECT 1 FROM ip_history WHERE ip = ? AND effective_from <= ? "
        "AND (effective_to IS NULL OR effective_to > ?) LIMIT 1",
        (normalized, stamp, stamp),
    ).fetchone()
    return row is not None


def list_ip_history(limit: int = 100, scope: str = "") -> list[dict[str, Any]]:
    """按生效时间倒序列出 IP 生效区间记录。"""
    clauses: list[str] = []
    args: list[Any] = []
    if scope in IP_HISTORY_SCOPES:
        clauses.append("scope = ?")
        args.append(scope)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    try:
        size = max(1, min(int(limit or 100), 500))
    except (TypeError, ValueError):
        size = 100
    rows = _fetch_all(
        "SELECT id, ip, scope, target_id, label, effective_from, effective_to, note, created_at "
        f"FROM ip_history{where} "
        "ORDER BY (effective_to IS NULL) DESC, effective_from DESC, id DESC LIMIT ?",
        (*args, size),
    )
    return [dict(row) for row in rows]


def earliest_record_ts(ip: str = "") -> str:
    """取与该 IP 相关的最早记录时间（登录事件 / 历史区间 / 日志），用于估算首次生效起点。"""
    times: list[str] = []
    normalized = _history_ip(ip)
    with get_conn() as conn:
        if normalized:
            row = conn.execute(
                "SELECT MIN(ts) AS ts FROM login_events WHERE ip = ?", (normalized,)
            ).fetchone()
            if row and row["ts"]:
                times.append(_history_ts(row["ts"]))
            row = conn.execute(
                "SELECT MIN(effective_from) AS ts FROM ip_history WHERE ip = ?", (normalized,)
            ).fetchone()
            if row and row["ts"]:
                times.append(_history_ts(row["ts"]))
        row = conn.execute("SELECT MIN(ts) AS ts FROM logs").fetchone()
        if row and row["ts"]:
            times.append(_history_ts(row["ts"]))
    times = [item for item in times if item]
    return min(times) if times else ""


# ---------------- 日志 ----------------

LOG_LEVELS = ("ERROR", "WARNING", "INFO")

# 归一化日志文本：把标签、IP、数字抹平，同类事件才能聚到一起统计
_RE_LABEL = re.compile(r"\[[^\]]*\]")
_RE_IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,3})?\b")
_RE_IPV6 = re.compile(r"\b(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}\b")
# 数字两侧只排除数字本身，不能用 \b：\b 在「3s」「502ms」这类写法里不成立。
# 前一位排除字母，避免把 fail2ban、sha256、v2 这类固定名词拆开。
_RE_NUM = re.compile(r"(?<![0-9A-Za-z])\d+(?!\d)")

# 事件分类按关键词匹配，顺序敏感：越具体的越靠前
_EVENT_RULES = (
    ("解析失败", ("解析失败", "解析异常", "账号不存在", "记录不存在")),
    ("IP 变化", ("IP 变化",)),
    ("白名单", ("白名单", "ignoreip", "jail", "fail2ban")),
    ("邮件通知", ("邮件", "smtp")),
    ("配置变更", ("设置", "保存", "删除", "启用", "停用", "密码", "账号已")),
    ("启动停止", ("守护", "启动", "停止", "中断")),
)


def add_log(level: str, message: str) -> None:
    with _write_lock, get_conn() as conn:
        conn.execute(
            "INSERT INTO logs(ts, level, message) VALUES (?, ?, ?)", (_now(), level, message)
        )


def get_logs(limit: int = 100) -> list[dict[str, str]]:
    rows = _fetch_all("SELECT ts, level, message FROM logs ORDER BY id DESC LIMIT ?", (limit,))
    return [dict(row) for row in rows]


def _log_where(level: str = "", keyword: str = "", start: str = "", end: str = "") -> tuple[str, list[Any]]:
    clauses: list[str] = []
    args: list[Any] = []
    level = (level or "").strip().upper()
    if level in LOG_LEVELS:
        clauses.append("level = ?")
        args.append(level)
    keyword = (keyword or "").strip()
    if keyword:
        # LIKE 通配符转义，避免用户输入 % 变成全表匹配
        escaped = keyword.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        clauses.append("message LIKE ? ESCAPE '\\'")
        args.append(f"%{escaped}%")
    if start:
        clauses.append("ts >= ?")
        args.append(start)
    if end:
        clauses.append("ts <= ?")
        args.append(end)
    return (" WHERE " + " AND ".join(clauses) if clauses else ""), args


def query_logs(
    level: str = "",
    keyword: str = "",
    start: str = "",
    end: str = "",
    page: int = 1,
    per_page: int = 100,
) -> dict[str, Any]:
    """按条件分页查询日志，返回 rows/total/page/pages/per_page。"""
    where, args = _log_where(level, keyword, start, end)
    total_row = _fetch_one(f"SELECT COUNT(*) AS n FROM logs{where}", tuple(args))
    total = int(total_row["n"]) if total_row else 0

    per_page = max(20, min(int(per_page or 100), 500))
    pages = max(1, (total + per_page - 1) // per_page)
    page = max(1, min(int(page or 1), pages))
    rows = _fetch_all(
        f"SELECT id, ts, level, message FROM logs{where} ORDER BY id DESC LIMIT ? OFFSET ?",
        (*args, per_page, (page - 1) * per_page),
    )
    return {
        "rows": [dict(row) for row in rows],
        "total": total,
        "page": page,
        "pages": pages,
        "per_page": per_page,
    }


def _event_category(message: str) -> str:
    text = message.lower()
    for name, keys in _EVENT_RULES:
        if any(key.lower() in text for key in keys):
            return name
    return "其他"


def normalize_log_message(message: str) -> str:
    """抹掉标签/IP/数字，得到可聚合的事件模板。"""
    text = _RE_LABEL.sub("[*]", message)
    text = _RE_IPV4.sub("<ip>", text)
    text = _RE_IPV6.sub("<ip>", text)
    text = _RE_NUM.sub("<n>", text)
    return " ".join(text.split())[:120]


def _cluster_events(rows: list[dict[str, str]]) -> list[dict[str, Any]]:
    """把消息按「分类 + 归一化模板」聚类，返回按次数降序的分组。"""
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    for row in rows:
        category = _event_category(row["message"])
        pattern = normalize_log_message(row["message"])
        key = (category, pattern)
        item = groups.get(key)
        if item is None:
            groups[key] = {
                "category": category,
                "pattern": pattern,
                "count": 1,
                "first": row["ts"],
                "last": row["ts"],
                "sample": row["message"],
                "level": row["level"],
            }
            continue
        item["count"] += 1
        if row["ts"] < item["first"]:
            item["first"] = row["ts"]
        if row["ts"] > item["last"]:
            item["last"] = row["ts"]
        if row["level"] == "ERROR":
            item["level"] = "ERROR"
    return sorted(groups.values(), key=lambda item: (-item["count"], item["category"]))


def log_stats(days: int = 7) -> dict[str, Any]:
    """统计与事件分析。days<=0 表示全量范围。"""
    try:
        days = int(days)
    except (TypeError, ValueError):
        days = 7
    if days > 365:
        days = 365
    since = ""
    if days > 0:
        since = (datetime.now() - timedelta(days=days - 1)).strftime("%Y-%m-%d 00:00:00")
    scope_where = "WHERE ts >= ?" if since else ""
    scope_args: tuple = (since,) if since else ()

    overall = _fetch_one("SELECT COUNT(*) AS n, MIN(ts) AS first_ts, MAX(ts) AS last_ts FROM logs")
    scoped = _fetch_one(f"SELECT COUNT(*) AS n FROM logs {scope_where}", scope_args)
    by_level = {"ERROR": 0, "WARNING": 0, "INFO": 0}
    for row in _fetch_all(
        f"SELECT level, COUNT(*) AS n FROM logs {scope_where} GROUP BY level", scope_args
    ):
        if row["level"] in by_level:
            by_level[row["level"]] = int(row["n"])

    # 每日趋势：只取需要的天数，缺口补零，保证图表横轴连续
    day_map: dict[str, dict[str, int]] = {}
    for row in _fetch_all(
        f"SELECT substr(ts, 1, 10) AS day, level, COUNT(*) AS n FROM logs {scope_where} "
        "GROUP BY day, level",
        scope_args,
    ):
        bucket = day_map.setdefault(row["day"], {"ERROR": 0, "WARNING": 0, "INFO": 0})
        if row["level"] in bucket:
            bucket[row["level"]] = int(row["n"])

    span = days if days > 0 else 90  # 「全部」时趋势图仍只画最近 90 天，避免柱宽挤成一条线
    today = datetime.now()
    daily: list[dict[str, Any]] = []
    for offset in range(span - 1, -1, -1):
        day = (today - timedelta(days=offset)).strftime("%Y-%m-%d")
        bucket = day_map.get(day, {"ERROR": 0, "WARNING": 0, "INFO": 0})
        total = bucket["ERROR"] + bucket["WARNING"] + bucket["INFO"]
        daily.append(
            {
                "day": day,
                "label": day[5:],
                "error": bucket["ERROR"],
                "warning": bucket["WARNING"],
                "info": bucket["INFO"],
                "total": total,
            }
        )

    hours = [0] * 24
    for row in _fetch_all(
        f"SELECT substr(ts, 12, 2) AS hour, COUNT(*) AS n FROM logs {scope_where} GROUP BY hour",
        scope_args,
    ):
        try:
            hours[int(row["hour"])] = int(row["n"])
        except (TypeError, ValueError):
            continue

    # 事件分析：只看问题级别，正常 INFO 无需聚合
    problem_where = "WHERE level IN ('ERROR', 'WARNING')"
    problem_args: tuple = ()
    if since:
        problem_where += " AND ts >= ?"
        problem_args = (since,)
    problems = _fetch_all(
        f"SELECT ts, level, message FROM logs {problem_where} ORDER BY id DESC LIMIT 2000",
        problem_args,
    )
    events = _cluster_events([dict(row) for row in problems])
    sample_total = sum(item["count"] for item in events)
    for item in events:
        item["percent"] = round(item["count"] / sample_total * 100, 1) if sample_total else 0.0
    events = events[:20]

    ip_where = "WHERE message LIKE '%IP 变化%'"
    ip_args: tuple = ()
    if since:
        ip_where += " AND ts >= ?"
        ip_args = (since,)
    ip_events = _fetch_all(
        f"SELECT ts, message FROM logs {ip_where} ORDER BY id DESC LIMIT 20", ip_args
    )
    ip_count_row = _fetch_one(f"SELECT COUNT(*) AS n FROM logs {ip_where}", ip_args)

    last_check_row = _fetch_one(
        "SELECT MAX(last_check) AS ts FROM target_state WHERE last_check IS NOT NULL"
    )
    last_error_row = _fetch_one(
        "SELECT MAX(ts) AS ts FROM logs WHERE level = 'ERROR'"
    )

    return {
        "days": days,
        "since": since,
        "trend_span": span,
        "total": int(overall["n"]) if overall else 0,
        "first_ts": (overall["first_ts"] if overall else "") or "",
        "last_ts": (overall["last_ts"] if overall else "") or "",
        "scope_total": int(scoped["n"]) if scoped else 0,
        "by_level": by_level,
        "daily": daily,
        "max_daily": max((item["total"] for item in daily), default=0),
        "hours": hours,
        "max_hour": max(hours, default=0),
        "events": events,
        "event_sample": sample_total,
        "ip_events": [dict(row) for row in ip_events],
        "ip_count": int(ip_count_row["n"]) if ip_count_row else 0,
        "last_check": (last_check_row["ts"] if last_check_row else "") or "",
        "last_error": (last_error_row["ts"] if last_error_row else "") or "",
    }


def _csv_safe(text: str) -> str:
    """防止 Excel 把 = + - @ 开头的单元格当公式执行。"""
    value = str(text)
    return "'" + value if value[:1] in ("=", "+", "-", "@") else value


def logs_csv(level: str = "", keyword: str = "", start: str = "", end: str = "", limit: int = 0) -> str:
    """导出筛选结果为 CSV 文本（带 BOM，Excel 打开不乱码）。"""
    where, args = _log_where(level, keyword, start, end)
    sql = f"SELECT ts, level, message FROM logs{where} ORDER BY id DESC"
    if limit and limit > 0:
        sql += " LIMIT ?"
        args = (*args, int(limit))
    rows = _fetch_all(sql, tuple(args))
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["时间", "级别", "内容"])
    for row in rows:
        writer.writerow([row["ts"], row["level"], _csv_safe(row["message"])])
    return "\ufeff" + buffer.getvalue()


def clear_logs() -> None:
    with _write_lock, get_conn() as conn:
        conn.execute("DELETE FROM logs")
