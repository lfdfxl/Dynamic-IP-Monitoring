"""端口探测：对比 sshd 监听端口与 fail2ban jail 端口，给出配置建议。

注意：配置页的「SSH 端口」只影响 fail2ban 的封禁动作端口，
不影响 sshd 自身监听端口（后者由 /etc/ssh/sshd_config 决定）。
"""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

SERVICE_PORTS = {"ssh": "22"}
JAIL_CONF = Path("/etc/fail2ban/jail.conf")
JAIL_LOCAL = Path("/etc/fail2ban/jail.local")
JAIL_D = Path("/etc/fail2ban/jail.d")


def _binary(name: str, fallbacks: tuple[str, ...]) -> str:
    found = shutil.which(name)
    if found:
        return found
    for candidate in fallbacks:
        if Path(candidate).is_file():
            return candidate
    return ""


def _port_via_sshd_config() -> str:
    """用 sshd -T 读取 sshd 的最终生效端口。"""
    binary = _binary("sshd", ("/usr/sbin/sshd", "/sbin/sshd"))
    if not binary:
        return ""
    try:
        out = subprocess.run(
            [binary, "-T"], capture_output=True, text=True, timeout=5
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return ""
    match = re.search(r"^port\s+(\d+)\s*$", out, re.MULTILINE)
    return match.group(1) if match else ""


def _port_via_ss() -> str:
    """从 ss -lntp 中找 sshd 实际监听的端口。"""
    binary = _binary("ss", ("/usr/sbin/ss", "/bin/ss"))
    if not binary:
        return ""
    try:
        out = subprocess.run(
            [binary, "-lntp"], capture_output=True, text=True, timeout=5
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return ""
    ports: set[str] = set()
    for line in out.splitlines():
        if "sshd" not in line:
            continue
        for match in re.finditer(r"[:\]](\d{2,5})\b", line):
            value = match.group(1)
            if 1 <= int(value) <= 65535:
                ports.add(value)
    if not ports:
        return ""
    return ports.pop() if len(ports) == 1 else "/".join(sorted(ports))


def detect_sshd_port() -> tuple[str, str]:
    """返回 (端口, 探测来源)。"""
    port = _port_via_sshd_config()
    if port:
        return port, "sshd -T（sshd 生效配置）"
    port = _port_via_ss()
    if port:
        return port, "ss -lntp（实际监听）"
    return "", "未探测到（当前环境可能未安装 sshd）"


def _parse_jail_port(path: Path, jail: str) -> str:
    """解析单个 jail 配置里 [jail] 段的 port 值。"""
    if not path.is_file():
        return ""
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return ""
    in_section = False
    for line in lines:
        text = line.strip()
        if text.startswith("[") and text.endswith("]"):
            in_section = text[1:-1].strip().lower() == jail.lower()
            continue
        if not in_section or text.startswith("#"):
            continue
        match = re.match(r"^port\s*=\s*(\S+)", text, re.IGNORECASE)
        if match:
            value = match.group(1).strip('"\'')
            return SERVICE_PORTS.get(value.lower(), value)
    return ""


def _jail_candidates() -> list[Path]:
    """按 fail2ban 加载顺序返回配置文件（后者覆盖前者）。"""
    result: list[Path] = []
    if JAIL_CONF.is_file():
        result.append(JAIL_CONF)
    if JAIL_D.is_dir():
        result.extend(sorted(JAIL_D.glob("*.conf")))
    if JAIL_LOCAL.is_file():
        result.append(JAIL_LOCAL)
    if JAIL_D.is_dir():
        result.extend(sorted(JAIL_D.glob("*.local")))
    return result


def detect_fail2ban_ports(jail: str) -> dict[str, object]:
    """返回 fail2ban 默认端口、生效端口、来源与逐文件明细。"""
    default_port = _parse_jail_port(JAIL_CONF, jail)
    effective = ""
    source = ""
    details: list[dict[str, str]] = []
    for path in _jail_candidates():
        port = _parse_jail_port(path, jail)
        if not port:
            continue
        details.append({"file": path.name, "port": port})
        effective = port
        source = str(path)
    return {
        "default": default_port,
        "effective": effective,
        "source": source,
        "details": details,
        "found": bool(effective),
    }


def _is_port_match(sshd_port: str, f2b_port: str) -> bool:
    """判断两者是否一致；fail2ban 的端口范围（如 0:65535）视为覆盖。"""
    if not sshd_port or not f2b_port:
        return False
    if ":" in f2b_port:
        return True
    return sshd_port == f2b_port


def build_advice(
    sshd_port: str,
    f2b_port: str,
    configured_port: str,
    write_port: bool,
) -> dict[str, object]:
    """根据探测结果生成建议。"""
    note = "该字段只决定 fail2ban 封禁哪个端口，不会改变 sshd 自身的监听端口。"

    if not sshd_port and not f2b_port:
        return {
            "level": "muted",
            "need_action": False,
            "text": f"当前环境未探测到 sshd 或 fail2ban，请在服务器上查看。{note}",
        }

    if sshd_port and _is_port_match(sshd_port, f2b_port):
        if write_port and configured_port and configured_port != sshd_port:
            return {
                "level": "warn",
                "need_action": True,
                "text": (
                    f"sshd 监听 {sshd_port}，fail2ban 当前封禁端口也覆盖 {f2b_port}，"
                    f"两者一致。但你已勾选写入且填写的是 {configured_port}，"
                    f"建议改成 {sshd_port} 或取消勾选。{note}"
                ),
            }
        return {
            "level": "ok",
            "need_action": False,
            "text": (
                f"sshd 监听 {sshd_port}，fail2ban 当前封禁端口为 {f2b_port}，两者一致。"
                f"无需修改，建议保持留空且不勾选写入。{note}"
            ),
        }

    if sshd_port and not f2b_port:
        target = configured_port or sshd_port
        return {
            "level": "warn",
            "need_action": True,
            "text": (
                f"检测到 sshd 监听 {sshd_port}，但 fail2ban 配置中未找到明确的 port。"
                f"建议在下方填写 {target} 并勾选「将 SSH 端口写入 jail 配置」。{note}"
            ),
        }

    if not sshd_port and f2b_port:
        return {
            "level": "muted",
            "need_action": False,
            "text": (
                f"fail2ban 当前封禁端口为 {f2b_port}，但未探测到 sshd 监听端口，"
                f"请确认 sshd_config 中的 Port 设置。{note}"
            ),
        }

    return {
        "level": "warn",
        "need_action": True,
        "text": (
            f"sshd 监听 {sshd_port}，但 fail2ban 封禁端口为 {f2b_port}，两者不一致。"
            f"建议在下方填写 {sshd_port} 并勾选「将 SSH 端口写入 jail 配置」。{note}"
        ),
    }


def inspect_ports(settings: dict[str, str]) -> dict[str, object]:
    """汇总端口探测结果与建议，供配置页展示。"""
    jail = (settings.get("jail_name") or "sshd").strip() or "sshd"
    sshd_port, sshd_source = detect_sshd_port()
    f2b = detect_fail2ban_ports(jail)
    configured = (settings.get("ssh_port") or "").strip()
    write_port = settings.get("write_port") == "1"
    advice = build_advice(sshd_port, str(f2b["effective"]), configured, write_port)
    return {
        "jail": jail,
        "sshd_port": sshd_port,
        "sshd_source": sshd_source,
        "f2b_default": f2b["default"],
        "f2b_effective": f2b["effective"],
        "f2b_source": f2b["source"],
        "f2b_details": f2b["details"],
        "configured": configured,
        "write_port": write_port,
        "advice": advice,
    }
