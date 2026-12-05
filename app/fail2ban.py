"""fail2ban 白名单管理：生成 jail.d/*.local 覆盖配置并 reload 使其生效。"""
from __future__ import annotations

import ipaddress
import os
import shutil
import subprocess
import time
import uuid
from pathlib import Path
from typing import Iterable

# 覆盖配置后必须保留的本地回环地址，避免误伤本机连接
BASE_IGNORE = ["127.0.0.1/8", "::1/128"]

# 程序自己生成的旧版配置文件名（已被 zz- 前缀取代），可安全删除
STALE_GENERATED_NAMES = ("dynamic-ip.local",)
STALE_TMP_AGE = 3600

# IPv6 白名单方式：exact = 原地址（/128）；prefix = 监测地址按掩码截断成网段；
# probe = 公网探测到的地址按掩码截断成网段
IPV6_MODES = ("exact", "prefix", "probe")
DEFAULT_IPV6_PREFIX_LEN = 64


def ipv6_settings(settings: dict[str, str]) -> tuple[str, int]:
    """读取并校正 IPv6 白名单设置，返回 (模式, 掩码长度)。"""
    mode = (settings.get("ipv6_mode") or "exact").strip().lower()
    if mode not in IPV6_MODES:
        mode = "exact"
    try:
        prefix_len = int(str(settings.get("ipv6_prefix_len") or DEFAULT_IPV6_PREFIX_LEN).strip())
    except ValueError:
        prefix_len = DEFAULT_IPV6_PREFIX_LEN
    return mode, min(max(prefix_len, 1), 128)


def prefix_ipv6(values: Iterable[str], prefix_len: int) -> list[str]:
    """把 IPv6 地址按掩码截断成网段；IPv4 与已有更短前缀的网段原样保留。"""
    if prefix_len <= 0 or prefix_len >= 128:
        return [str(value) for value in values]
    result: list[str] = []
    for value in values:
        try:
            net = ipaddress.ip_network(str(value).strip(), strict=False)
        except ValueError:
            continue
        if net.version == 6 and prefix_len < net.prefixlen:
            net = ipaddress.ip_network(f"{net.network_address}/{prefix_len}", strict=False)
        result.append(str(net))
    return result


def parse_ip_list(text: str) -> list[str]:
    """解析 IP / CIDR 列表（每行一个，兼容逗号、分号分隔），去重保序。"""
    result: list[str] = []
    seen: set[str] = set()
    for line in text.replace(",", "\n").replace(";", "\n").splitlines():
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        try:
            normalized = str(ipaddress.ip_network(value, strict=False))
        except ValueError:
            continue
        if normalized not in seen:
            seen.add(normalized)
            result.append(normalized)
    return result


def normalize_addresses(values: Iterable[str] | str | None) -> list[str]:
    """把一组地址/网段规范化去重；单个字符串或 None 均可。"""
    if isinstance(values, str) or values is None:
        values = [values] if values else []
    result: list[str] = []
    seen: set[str] = set()
    for value in values:
        if not value:
            continue
        try:
            normalized = str(ipaddress.ip_network(str(value).strip(), strict=False))
        except ValueError:
            continue
        if normalized not in seen:
            seen.add(normalized)
            result.append(normalized)
    return result


def build_ignore_list(
    fixed_ips_text: str, dynamic_ips: Iterable[str] | str | None, ipv6_prefix_len: int = 0
) -> list[str]:
    """固定 IP + 所有动态 IP + 回环地址，去重保序。

    ipv6_prefix_len 只作用于动态 IPv6 地址（0 表示按原地址 /128 放行）：
    非 NAT6 的家庭宽带每台设备一个 IPv6，按 /64 之类的网段放行才能覆盖全家。
    """
    if isinstance(dynamic_ips, str):
        dynamic_ips = [dynamic_ips] if dynamic_ips else []
    dynamic = prefix_ipv6(list(dynamic_ips or []), ipv6_prefix_len)
    return normalize_addresses([*BASE_IGNORE, *parse_ip_list(fixed_ips_text), *dynamic])


def render_jail_config(jail_name: str, ignore_ips: list[str], ssh_port: str = "", write_port: bool = False) -> str:
    lines = [
        "# 由 Dynamic IP Monitor 自动生成，请勿手动编辑。",
        f"[{jail_name}]",
    ]
    if write_port and ssh_port.strip():
        lines.append(f"port = {ssh_port.strip()}")
    lines.append("ignoreip = " + " ".join(ignore_ips))
    return "\n".join(lines) + "\n"


def _remove_stale_files(config_path: Path) -> list[str]:
    """删除程序生成的旧版配置（被排序更靠后的新文件取代）和残留的临时文件。

    只认带「由 Dynamic IP Monitor 自动生成」标记的文件，user 手写的配置不会被动。
    """
    removed: list[str] = []
    try:
        candidates = list(config_path.parent.iterdir())
    except OSError:
        return removed
    now = time.time()
    for path in candidates:
        if not path.is_file() or path == config_path:
            continue
        if path.name in STALE_GENERATED_NAMES:
            try:
                head = path.read_text(encoding="utf-8", errors="replace").lstrip().splitlines()[0]
            except (OSError, IndexError):
                continue
            if "Dynamic IP Monitor" in head:
                try:
                    path.unlink()
                    removed.append(path.name)
                except OSError:
                    pass
        elif path.name.endswith(".tmp") and ".local." in path.name:
            try:
                if now - path.stat().st_mtime > STALE_TMP_AGE:
                    path.unlink()
                    removed.append(path.name)
            except OSError:
                pass
    return removed


def _shadowing_files(config_path: Path, jail_name: str) -> list[str]:
    """同目录下按文件名排序在本文件之后、且配了同一个 jail 的文件——它们会覆盖本文件的 ignoreip。"""
    try:
        candidates = sorted(path for path in config_path.parent.iterdir() if path.is_file())
    except OSError:
        return []
    shadows: list[str] = []
    for path in candidates:
        if path == config_path or path.suffix not in (".conf", ".local") or path.name <= config_path.name:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if f"[{jail_name}]" in text:
            shadows.append(path.name)
    return shadows


def apply_whitelist(
    settings: dict[str, str], dynamic_ips: Iterable[str] | str | None, ipv6_prefix_len: int | None = None
) -> dict[str, object]:
    """将「固定 IP + 所有动态 IP」写入 jail 覆盖配置，并 reload 生效。

    ipv6_prefix_len 为 None 时按设置里的 ipv6_mode / ipv6_prefix_len 决定
    （exact 模式不截断，否则 IPv6 按该掩码截断成网段）。
    返回字典：ok(文件写入成功) / reloaded / simulated / detail / ips / config_path。
    """
    mode, prefix_len = ipv6_settings(settings)
    if ipv6_prefix_len is None:
        ipv6_prefix_len = prefix_len if mode != "exact" else 0
    ignore_ips = build_ignore_list(settings.get("fixed_ips", ""), dynamic_ips, ipv6_prefix_len)
    jail_name = (settings.get("jail_name") or "sshd").strip() or "sshd"
    config_path = Path((settings.get("jail_config_path") or "").strip())
    simulate = settings.get("simulate") == "1"

    result: dict[str, object] = {
        "ok": False,
        "reloaded": False,
        "simulated": simulate,
        "detail": "",
        "ips": ignore_ips,
        "config_path": str(config_path),
    }

    if simulate:
        result["ok"] = True
        result["reloaded"] = True
        result["detail"] = f"模拟模式：白名单共 {len(ignore_ips)} 条，未写文件、未执行命令"
        return result

    if not config_path.is_absolute():
        result["detail"] = "jail 配置路径必须为绝对路径"
        return result

    # 顺手清掉程序自己生成的旧版文件 / 残留临时文件（不碰用户手写的配置）
    removed = _remove_stale_files(config_path)
    stale_note = f"；已清理旧文件：{'、'.join(removed)}" if removed else ""

    def _detail(text: str) -> str:
        return text + stale_note

    content = render_jail_config(
        jail_name,
        ignore_ips,
        settings.get("ssh_port", ""),
        settings.get("write_port") == "1",
    )
    tmp_path = None
    try:
        config_path.parent.mkdir(parents=True, exist_ok=True)
        # 每次写独立临时文件，避免 Web 与守护进程并发时互相覆盖
        tmp_path = config_path.with_name(f"{config_path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
        tmp_path.write_text(content, encoding="utf-8")
        os.replace(tmp_path, config_path)
        try:
            os.chmod(config_path, 0o644)
        except OSError:
            pass
    except Exception as exc:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        result["detail"] = _detail(f"写入 jail 配置失败: {exc}")
        return result
    result["ok"] = True
    shadows = _shadowing_files(config_path, jail_name)
    shadow_note = (
        f"；注意：{'、'.join(shadows)} 按文件名排序在本文件之后，会覆盖这里的 ignoreip，"
        "请把它和本文件合并，或删掉重复的 ignoreip"
        if shadows
        else ""
    )

    client = (settings.get("fail2ban_client") or "fail2ban-client").strip() or "fail2ban-client"
    if shutil.which(client) is None and not Path(client).is_file():
        result["detail"] = _detail(
            f"白名单已写入 {config_path}，但未找到 {client} 未能 reload"
            "（fail2ban 下次启动后生效）" + shadow_note
        )
        return result

    try:
        proc = subprocess.run(
            [client, "reload", jail_name],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if proc.returncode == 0:
            result["reloaded"] = True
            result["detail"] = _detail(
                f"已更新 {len(ignore_ips)} 条白名单并 reload jail [{jail_name}]" + shadow_note
            )
        else:
            message = (proc.stderr or proc.stdout or "").strip()
            result["detail"] = _detail(f"白名单已写入但 reload 失败: {message}" + shadow_note)
    except Exception as exc:
        result["detail"] = _detail(f"白名单已写入但 reload 异常: {exc}" + shadow_note)
    return result
