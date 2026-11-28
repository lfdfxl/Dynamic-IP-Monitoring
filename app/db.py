"""SQLite 持久化层：管理员、配置、运行状态与日志。"""
from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime
from typing import Any, Iterator

from .auth import hash_password, verify_password
from .crypto import DATA_DIR, decrypt_text, encrypt_text

DB_FILE = DATA_DIR / "monitor.db"
_write_lock = threading.Lock()

# 所有配置项以字符串形式保存；敏感项同样使用 Fernet 加密后落库。
DEFAULT_SETTINGS: dict[str, str] = {
    "ddns_host": "",
    "ip_source": "dns",              # dns | dnspod
    "dnspod_id": "",
    "dnspod_token": "",
    "dnspod_domain": "",
    "dnspod_subdomain": "",
    "fixed_ips": "",                 # 每行一个 IP 或 CIDR
    "jail_name": "sshd",
    "jail_config_path": "/etc/fail2ban/jail.d/dynamic-ip.local",
    "fail2ban_client": "fail2ban-client",
    "ssh_port": "",
    "write_port": "0",               # 1 = 将 port 写入 jail 配置
    "simulate": "0",                 # 1 = 模拟模式，不执行 fail2ban 命令
    "smtp_host": "smtp.qq.com",
    "smtp_port": "465",
    "smtp_ssl": "1",                 # 1 = SSL(465), 0 = STARTTLS(587)
    "smtp_user": "",
    "smtp_password": "",             # QQ 邮箱授权码，加密存储
    "mail_to": "",                   # 多个收件邮箱，逗号或换行分隔
    "mail_enabled": "1",
    "interval_minutes": "5",
}

EDITABLE_KEYS = set(DEFAULT_SETTINGS)


def _connect() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    # journal_mode 在 init_db 中一次性设置；timeout 参数已覆盖 busy_timeout
    conn = sqlite3.connect(str(DB_FILE), timeout=15)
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


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript(
            """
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
            CREATE INDEX IF NOT EXISTS idx_logs_ts ON logs(id DESC);
            CREATE TRIGGER IF NOT EXISTS trg_logs_limit AFTER INSERT ON logs
            BEGIN
                DELETE FROM logs WHERE id <= (SELECT MAX(id) - 500 FROM logs);
            END;
            """
        )
        # 仅在首次初始化时加密写入默认值，避免每轮启动重复做 20 次加密
        existing = {row["key"] for row in conn.execute("SELECT key FROM settings")}
        for key, value in DEFAULT_SETTINGS.items():
            if key not in existing:
                conn.execute(
                    "INSERT INTO settings(key, value) VALUES (?, ?)",
                    (key, encrypt_text(value)),
                )


# ---------------- 管理员 ----------------

def has_admin() -> bool:
    with get_conn() as conn:
        return conn.execute("SELECT 1 FROM admin WHERE id = 1").fetchone() is not None


def create_admin(username: str, password: str) -> bool:
    if has_admin():
        return False
    with _write_lock, get_conn() as conn:
        conn.execute(
            "INSERT INTO admin(id, username, password_hash, created_at) VALUES (1, ?, ?, ?)",
            (username.strip(), hash_password(password), datetime.now().isoformat(timespec="seconds")),
        )
    return True


def verify_admin(username: str, password: str) -> bool:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT username, password_hash FROM admin WHERE id = 1"
        ).fetchone()
    if row is None:
        return False
    return row["username"] == username.strip() and verify_password(password, row["password_hash"])


def get_admin_username() -> str:
    with get_conn() as conn:
        row = conn.execute("SELECT username FROM admin WHERE id = 1").fetchone()
    return row["username"] if row else ""


def update_admin_password(password: str) -> None:
    with _write_lock, get_conn() as conn:
        conn.execute("UPDATE admin SET password_hash = ? WHERE id = 1", (hash_password(password),))


# ---------------- 配置 ----------------

def get_setting(key: str, default: str = "") -> str:
    with get_conn() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return decrypt_text(row["value"]) if row else default


def get_all_settings() -> dict[str, str]:
    result = dict(DEFAULT_SETTINGS)
    with get_conn() as conn:
        rows = conn.execute("SELECT key, value FROM settings").fetchall()
    for row in rows:
        if row["key"] in EDITABLE_KEYS:
            result[row["key"]] = decrypt_text(row["value"])
    return result


def set_settings(values: dict[str, Any]) -> None:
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


# ---------------- 运行状态 ----------------

def get_state(key: str, default: str = "") -> str:
    with get_conn() as conn:
        row = conn.execute("SELECT value FROM state WHERE key = ?", (key,)).fetchone()
    return row["value"] if row and row["value"] is not None else default


def set_state(key: str, value: str) -> None:
    with _write_lock, get_conn() as conn:
        conn.execute(
            "INSERT INTO state(key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, str(value)),
        )


# ---------------- 日志 ----------------

def add_log(level: str, message: str) -> None:
    with _write_lock, get_conn() as conn:
        conn.execute(
            "INSERT INTO logs(ts, level, message) VALUES (?, ?, ?)",
            (datetime.now().isoformat(timespec="seconds"), level, message),
        )


def get_logs(limit: int = 100) -> list[dict[str, str]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT ts, level, message FROM logs ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(row) for row in rows]


def clear_logs() -> None:
    with _write_lock, get_conn() as conn:
        conn.execute("DELETE FROM logs")
