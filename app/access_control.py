"""访问控制模式：黑名单（仅 fail2ban 封禁）与白名单（nftables 硬放行）二选一。

白名单模式用独立表 inet dim_whitelist 只接管 SSH 端口：
- 两个 set 分别放 IPv4 / IPv6 白名单，数据源复用 fail2ban 的 ignoreip 计算结果
- 回环接口单独放行，避免误伤本机连接
- 其余来源访问 SSH 端口直接 drop；其他端口不受影响
- 整段脚本通过一次 nft -f 加载，内核原子生效，无中间态
"""
from __future__ import annotations

import ipaddress
import os
import re
import shutil
import subprocess
import tempfile
from typing import Iterable

from .port_inspect import detect_sshd_port

MODE_BLACKLIST = "blacklist"
MODE_WHITELIST = "whitelist"
ACCESS_MODES = (MODE_BLACKLIST, MODE_WHITELIST)

TABLE_FAMILY = "inet"
TABLE_NAME = "dim_whitelist"
TABLE_REF = f"{TABLE_FAMILY} {TABLE_NAME}"
SET_V4 = "allowed_v4"
SET_V6 = "allowed_v6"


def normalize_mode(value: object) -> str:
    """校验模式值，非法值一律回退黑名单（更安全的一侧）。"""
    mode = str(value or "").strip().lower()
    return mode if mode in ACCESS_MODES else MODE_BLACKLIST


def split_addresses(values: Iterable[str] | str | None) -> tuple[list[str], list[str]]:
    """把地址拆成 IPv4 / IPv6 两组 CIDR，去重保序；回环地址直接剔除。

    回环不计入白名单 set，改由规则里的 iif lo accept 放行。
    """
    if isinstance(values, str) or values is None:
        values = [values] if values else []
    v4: list[str] = []
    v6: list[str] = []
    seen4: set[str] = set()
    seen6: set[str] = set()
    for value in values:
        if not value:
            continue
        try:
            net = ipaddress.ip_network(str(value).strip(), strict=False)
        except ValueError:
            continue
        if net.is_loopback:
            continue
        normalized = str(net)
        if net.version == 4:
            if normalized not in seen4:
                seen4.add(normalized)
                v4.append(normalized)
        elif normalized not in seen6:
            seen6.add(normalized)
            v6.append(normalized)
    return v4, v6


def render_nft_table(v4: Iterable[str], v6: Iterable[str], port: str) -> str:
    """生成 nftables 脚本文本。纯函数，不碰系统，便于测试。"""
    port = str(port).strip()
    if not port.isdigit() or not (1 <= int(port) <= 65535):
        raise ValueError("SSH 端口必须是 1-65535 的数字")
    v4_list = [str(value) for value in v4]
    v6_list = [str(value) for value in v6]
    lines = [
        f"add table {TABLE_REF}",
        f"flush table {TABLE_REF}",
        f"add set {TABLE_REF} {SET_V4} {{ type ipv4_addr; flags interval; }}",
        f"add set {TABLE_REF} {SET_V6} {{ type ipv6_addr; flags interval; }}",
    ]
    if v4_list:
        lines.append(f"add element {TABLE_REF} {SET_V4} {{ {', '.join(v4_list)} }}")
    if v6_list:
        lines.append(f"add element {TABLE_REF} {SET_V6} {{ {', '.join(v6_list)} }}")
    lines.extend(
        [
            f"add chain {TABLE_REF} input {{ type filter hook input priority -100; policy accept; }}",
            f'add rule {TABLE_REF} input iif "lo" accept',
            f"add rule {TABLE_REF} input tcp dport {port} ip saddr @{SET_V4} accept",
            f"add rule {TABLE_REF} input tcp dport {port} ip6 saddr @{SET_V6} accept",
            f"add rule {TABLE_REF} input tcp dport {port} drop",
        ]
    )
    return "\n".join(lines) + "\n"


def _nft_binary() -> str:
    return shutil.which("nft") or ""


def _run_nft(args: list[str], timeout: int = 15) -> tuple[bool, str]:
    binary = _nft_binary()
    if not binary:
        return False, "未找到 nft 命令"
    try:
        proc = subprocess.run(
            [binary, *args], capture_output=True, text=True, timeout=timeout
        )
    except Exception as exc:  # noqa: BLE001
        return False, f"执行 nft 异常：{exc}"
    if proc.returncode == 0:
        return True, (proc.stdout or "").strip()
    return False, (proc.stderr or proc.stdout or "").strip()


def _load_script(script: str) -> tuple[bool, str]:
    """先 nft -c 校验语法，再 nft -f 一次性加载（内核原子生效）。"""
    with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False, encoding="utf-8") as handle:
        handle.write(script)
        path = handle.name
    try:
        ok, detail = _run_nft(["-c", "-f", path])
        if not ok:
            return False, f"nft 语法校验失败：{detail}"
        return _run_nft(["-f", path], timeout=25)
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def _table_exists() -> bool:
    ok, _ = _run_nft(["list", "table", TABLE_REF], timeout=10)
    return ok


def resolve_port(settings: dict[str, str]) -> tuple[str, str]:
    """端口来源：优先设置项，留空则探测 sshd 实际监听端口。"""
    configured = str(settings.get("ssh_port") or "").strip()
    if configured:
        return configured, "设置项 ssh_port"
    detected, source = detect_sshd_port()
    return detected, source


def apply_mode(
    settings: dict[str, str],
    whitelist_ips: Iterable[str] | str | None,
    port: str = "",
) -> dict[str, object]:
    """按当前模式应用或清理 nftables 规则。

    返回 ok / mode / applied / simulated / port / v4_count / v6_count / detail。
    """
    mode = normalize_mode(settings.get("access_mode"))
    simulate = settings.get("simulate") == "1"
    result: dict[str, object] = {
        "ok": False,
        "mode": mode,
        "applied": False,
        "simulated": simulate,
        "port": "",
        "v4_count": 0,
        "v6_count": 0,
        "detail": "",
    }

    if mode == MODE_BLACKLIST:
        if simulate:
            result["ok"] = True
            result["detail"] = "模拟模式：黑名单模式不使用 nftables 规则，未执行命令"
            return result
        if not _table_exists():
            result["ok"] = True
            result["detail"] = "黑名单模式：当前无白名单表，无需清理"
            return result
        ok, detail = _run_nft(["delete", "table", TABLE_REF])
        result["ok"] = ok
        result["applied"] = ok
        result["detail"] = (
            f"黑名单模式：已删除 nftables 白名单表（{detail}）"
            if ok
            else f"黑名单模式：删除白名单表失败：{detail}"
        )
        return result

    # ---- 白名单模式 ----
    chosen_port = str(port or "").strip() or resolve_port(settings)[0]
    if not chosen_port.isdigit() or not (1 <= int(chosen_port) <= 65535):
        result["detail"] = (
            "白名单模式需要确定 SSH 端口：请在「SSH 端口」填写实际端口，"
            "或确认服务器上能探测到 sshd 监听端口"
        )
        return result
    result["port"] = chosen_port

    v4, v6 = split_addresses(whitelist_ips)
    result["v4_count"] = len(v4)
    result["v6_count"] = len(v6)
    if not v4 and not v6:
        result["detail"] = (
            "白名单为空（除回环外），拒绝启用白名单模式以防锁死；"
            "请先配置监测目标或固定 IP 白名单"
        )
        return result

    script = render_nft_table(v4, v6, chosen_port)
    if simulate:
        result["ok"] = True
        result["detail"] = (
            f"模拟模式：白名单 IPv4 {len(v4)} 条 / IPv6 {len(v6)} 条，"
            f"端口 {chosen_port}，已生成规则但未执行 nft"
        )
        return result

    ok, detail = _load_script(script)
    result["ok"] = ok
    result["applied"] = ok
    result["detail"] = (
        f"白名单模式：已应用 IPv4 {len(v4)} 条 / IPv6 {len(v6)} 条，端口 {chosen_port}（{detail}）"
        if ok
        else f"白名单模式：应用失败：{detail}"
    )
    return result


def current_state() -> dict[str, object]:
    """查询白名单表当前状态，供设置页展示。"""
    state: dict[str, object] = {
        "installed": False,
        "v4_count": 0,
        "v6_count": 0,
        "detail": "",
    }
    if not _nft_binary():
        state["detail"] = "未找到 nft 命令，无法查询规则状态"
        return state
    ok, output = _run_nft(["list", "table", TABLE_REF], timeout=10)
    if not ok:
        state["detail"] = "当前未加载白名单表（黑名单模式，或尚未启用白名单）"
        return state
    state["installed"] = True
    for set_name, key in ((SET_V4, "v4_count"), (SET_V6, "v6_count")):
        pattern = rf"set {re.escape(set_name)}\s*\{{[^}}]*?elements\s*=\s*\{{([^}}]*)\}}"
        match = re.search(pattern, output, re.DOTALL)
        if match:
            state[key] = len([part for part in match.group(1).split(",") if part.strip()])
    state["detail"] = f"白名单表已加载：IPv4 {state['v4_count']} 条 / IPv6 {state['v6_count']} 条"
    return state
