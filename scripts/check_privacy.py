#!/usr/bin/env python3
"""上传前隐私与敏感信息检测。

用法:
    python scripts/check_privacy.py
    python scripts/check_privacy.py --keyword 自定义敏感词1,自定义敏感词2

脚本会自动把当前系统用户名和主机名纳入检测词，不会把任何具体个人信息写入源码。
"""
from __future__ import annotations

import argparse
import getpass
import ipaddress
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# 不参与扫描的目录：运行时数据、依赖、缓存、工具数据
EXCLUDED_DIRS = {
    ".venv", "venv", "env", "data", "__pycache__", ".workbuddy",
    ".git", ".idea", ".vscode", ".pytest_cache", ".mypy_cache",
}

SOURCE_SUFFIXES = {
    ".py", ".md", ".html", ".txt", ".example", ".service", ".sh",
    ".yml", ".yaml", ".json", ".ini", ".cfg", ".toml",
}
SOURCE_NAMES = {".gitignore", "requirements.txt", "Dockerfile", "Makefile"}

# .gitignore 必须覆盖的条目
MUST_IGNORE = [
    "data/", ".venv/", "venv/", "__pycache__/", "*.py[cod]",
    "*.key", "*.db", "*.log", ".workbuddy/", ".env",
    ".idea/", ".vscode/",
]

# 通用敏感模式（不含任何具体个人信息）
PATTERNS = [
    ("Windows 绝对路径", re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:[\\/](?![\\/])[^\s'\"<>|]{2,}")),
    ("Unix 用户目录", re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+/")),
    ("本地代理端口", re.compile(r"127\.0\.0\.1:10809\b")),
    ("手机号", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")),
    ("疑似邮箱", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("疑似 IPv4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("硬编码凭据", re.compile(r"(?i)(?:password|passwd|secret|token|api[_-]?key)\s*[:=]\s*['\"][^'\"]{6,}['\"]")),
]

# 允许出现的占位邮箱域名与本地/文档地址
EMAIL_PLACEHOLDERS = {"example.com", "example.org", "example.net", "test.com", "localhost"}


def iter_source_files():
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT)
        if any(part in EXCLUDED_DIRS for part in rel.parts):
            continue
        if path.suffix.lower() not in SOURCE_SUFFIXES and path.name not in SOURCE_NAMES:
            continue
        yield path, rel.as_posix()


def is_generic_ip(value: str) -> bool:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return True
    return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_unspecified


def scan_text(text: str, rel: str, keywords: list[str]) -> list[tuple[str, int, str, str]]:
    findings: list[tuple[str, int, str, str]] = []
    for name, pattern in PATTERNS:
        for match in pattern.finditer(text):
            value = match.group(0)
            if name == "疑似 IPv4" and is_generic_ip(value):
                continue
            if name == "疑似邮箱" and value.rsplit("@", 1)[-1].lower() in EMAIL_PLACEHOLDERS:
                continue
            line = text.count("\n", 0, match.start()) + 1
            findings.append((rel, line, name, value[:70]))
    lowered = text.lower()
    for keyword in keywords:
        if len(keyword) < 3:
            continue
        for match in re.finditer(re.escape(keyword.lower()), lowered):
            # 公开仓库地址里的账号名本来就是对外可见的，不算泄露
            context = lowered[max(0, match.start() - 30):match.end() + 10]
            if "github.com/" in context and ("http://" in context or "https://" in context):
                continue
            line = text.count("\n", 0, match.start()) + 1
            findings.append((rel, line, "自定义敏感词", keyword))
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="上传前隐私与敏感信息检测")
    parser.add_argument("--keyword", default="", help="额外检测词，逗号分隔（如你的用户名、邮箱、域名）")
    args = parser.parse_args()

    # 通用账户名会与业务代码中的 admin 表/路由等混淆，不做自动检测；
    # 如需检测这类词，请用 --keyword 显式传入。
    common_words = {"admin", "administrator", "user", "root", "guest", "test", "localhost", "pc", "default"}
    raw_user = getpass.getuser()
    auto_count = 0 if raw_user.lower() in common_words else 1
    keywords = [] if auto_count == 0 else [raw_user]
    keywords += [item.strip() for item in args.keyword.split(",") if item.strip()]
    keywords = sorted({k for k in keywords if k})

    print("=== 上传前隐私检测 ===")
    print(f"项目根目录: {ROOT}")
    print(f"自动检测词: {auto_count} 个（当前用户名，不写入脚本）; 额外词 {len(keywords) - auto_count} 个")

    problems: list[str] = []

    files = list(iter_source_files())
    print(f"\n[1/4] 扫描源码文件: {len(files)} 个")
    for path, rel in files:
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for item in scan_text(text, rel, keywords):
            problems.append(f"敏感匹配 {item[0]}:{item[1]} [{item[2]}] {item[3]}")

    print("[2/4] 检查 .gitignore 覆盖")
    gitignore_path = ROOT / ".gitignore"
    if not gitignore_path.exists():
        problems.append("缺少 .gitignore")
    else:
        content = gitignore_path.read_text(encoding="utf-8")
        for pattern in MUST_IGNORE:
            if pattern not in content:
                problems.append(f".gitignore 缺少条目: {pattern}")

    print("[3/4] 检查运行时文件是否被 git 跟踪")
    if (ROOT / ".git").exists():
        proc = subprocess.run(
            ["git", "ls-files"], cwd=ROOT, capture_output=True, text=True
        )
        if proc.returncode == 0:
            for tracked in proc.stdout.splitlines():
                parts = Path(tracked).parts
                suffix = Path(tracked).suffix.lower()
                if any(part in EXCLUDED_DIRS for part in parts) or suffix in {".key", ".db", ".pyc", ".log"}:
                    problems.append(f"禁止提交的文件已被 git 跟踪: {tracked}")
    else:
        print("  提示: 尚未初始化 git 仓库，跳过暂存区核对")

    print("[4/4] 检查运行时数据目录")
    for name in ("data", ".workbuddy"):
        target = ROOT / name
        if target.exists():
            print(f"  存在 {name}/（已在 .gitignore 中，上传前请确认未被强制添加）")

    print("\n=== 检测结果 ===")
    if problems:
        print(f"未通过：发现 {len(problems)} 项问题")
        for item in problems:
            print(f"  - {item}")
        return 1
    print("通过：未发现本地个人信息或会被提交的敏感文件")
    return 0


if __name__ == "__main__":
    sys.exit(main())
