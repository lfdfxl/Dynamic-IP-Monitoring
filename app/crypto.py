"""本地敏感数据加密工具：Fernet 对称密钥保存在本地文件。"""
from __future__ import annotations

import os
import threading
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
KEY_FILE = DATA_DIR / "secret.key"

_local = threading.local()


def use_key_file(path: Path | None) -> None:
    """切换当前线程使用的密钥文件（测试隔离用），传 None 恢复默认。"""
    _local.key_file = path
    _local.fernet = None


def _key_file() -> Path:
    return getattr(_local, "key_file", None) or KEY_FILE


def load_or_create_key() -> bytes:
    """读取密钥，不存在则生成；文件权限设为仅属主可读写。"""
    path = _key_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        return path.read_bytes().strip()
    key = Fernet.generate_key()
    path.write_bytes(key)
    try:
        os.chmod(path, 0o600)
    except OSError:
        # Windows 不支持 POSIX 权限
        pass
    return key


def get_fernet() -> Fernet:
    """线程内复用 Fernet 实例，避免每次加解密都重读密钥文件。"""
    instance = getattr(_local, "fernet", None)
    if instance is None:
        instance = Fernet(load_or_create_key())
        _local.fernet = instance
    return instance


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
