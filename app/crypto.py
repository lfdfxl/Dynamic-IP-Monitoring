"""本地敏感数据加密工具：Fernet 对称密钥保存在本地文件。"""
from __future__ import annotations

import os
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
KEY_FILE = DATA_DIR / "secret.key"


def ensure_data_dir() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)


def load_or_create_key() -> bytes:
    """读取本地密钥，不存在则生成。文件权限设为仅属主可读写。"""
    ensure_data_dir()
    if KEY_FILE.exists():
        return KEY_FILE.read_bytes().strip()
    key = Fernet.generate_key()
    KEY_FILE.write_bytes(key)
    try:
        os.chmod(KEY_FILE, 0o600)
    except OSError:
        # Windows 不支持 POSIX 权限，忽略即可
        pass
    return key


_fernet_instance: Fernet | None = None


def get_fernet() -> Fernet:
    """进程内复用 Fernet 实例，避免每次加解密都重读密钥文件。"""
    global _fernet_instance
    if _fernet_instance is None:
        _fernet_instance = Fernet(load_or_create_key())
    return _fernet_instance


def encrypt_text(plain: str | None) -> str:
    if plain is None:
        plain = ""
    return get_fernet().encrypt(plain.encode("utf-8")).decode("ascii")


def decrypt_text(token: str | None) -> str:
    if not token:
        return ""
    try:
        return get_fernet().decrypt(token.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError):
        return ""
