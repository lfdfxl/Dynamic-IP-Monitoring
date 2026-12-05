"""SQLite 持久化层：管理员、全局配置、监测目标、托管平台账号、状态与日志。"""
from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime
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
    "mail_enabled": "1",
    "mail_preset": "qq",
    "smtp_host": "smtp.qq.com",
    "smtp_port": "465",
    "smtp_ssl": "1",                 # 1 = SSL(465), 0 = STARTTLS(587)
    "smtp_user": "",
    "smtp_password": "",             # 邮箱授权码/应用专用密码，加密存储
    "mail_to": "",                   # 多个收件邮箱，逗号或换行分隔
    "interval_minutes": "5",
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

MASK = "••••••"


def use_database(path: Path | None) -> None:
    """切换当前线程使用的数据库文件（测试隔离用），传 None 恢复默认。"""
    _local.db_file = path
    crypto.use_key_file(path.parent / "secret.key" if path is not None else None)


def _db_file() -> Path:
    return getattr(_local, "db_file", None) or DB_FILE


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
        _cleanup_legacy_state(conn)
        _trim_logs(conn)


def _cleanup_legacy_state(conn: sqlite3.Connection) -> None:
    """删除旧版遗留的全局状态键（必须在 _migrate_legacy 之后，迁移还要读 last_ip）。"""
    placeholders = ",".join("?" * len(LEGACY_STATE_KEYS))
    conn.execute(f"DELETE FROM state WHERE key IN ({placeholders})", LEGACY_STATE_KEYS)


def _trim_logs(conn: sqlite3.Connection) -> None:
    """触发器只在插入时裁剪；这里补一次，让已超量的历史日志立刻收敛。"""
    conn.execute("DELETE FROM logs WHERE id <= (SELECT MAX(id) - ? FROM logs)", (LOG_KEEP,))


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


def delete_target(target_id: int) -> None:
    with _write_lock, get_conn() as conn:
        conn.execute("DELETE FROM target_state WHERE target_id = ?", (target_id,))
        conn.execute("DELETE FROM targets WHERE id = ?", (target_id,))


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


# ---------------- 日志 ----------------

def add_log(level: str, message: str) -> None:
    with _write_lock, get_conn() as conn:
        conn.execute(
            "INSERT INTO logs(ts, level, message) VALUES (?, ?, ?)", (_now(), level, message)
        )


def get_logs(limit: int = 100) -> list[dict[str, str]]:
    rows = _fetch_all("SELECT ts, level, message FROM logs ORDER BY id DESC LIMIT ?", (limit,))
    return [dict(row) for row in rows]


def clear_logs() -> None:
    with _write_lock, get_conn() as conn:
        conn.execute("DELETE FROM logs")
