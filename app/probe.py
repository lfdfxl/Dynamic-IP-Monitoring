"""公网 IPv6 探测：向只提供 AAAA 记录的回显服务查询本机出口地址。"""
from __future__ import annotations

import ipaddress
import socket

import requests

from .fail2ban import ipv6_settings

# 这几个域名只有 AAAA 记录，走 IPv6 访问，回显的就是本机公网 IPv6
PROBE_URLS = (
    "https://ipv6.icanhazip.com",
    "https://api6.ipify.org",
    "https://v6.ident.me",
)
PROBE_TIMEOUT = 6
# 只用于判断本机有没有 IPv6 默认路由，UDP connect 不会真的发包
ROUTE_CHECK_TARGET = ("2400:3200::1", 53)


def _has_ipv6_route() -> bool:
    """本机是否有全局 IPv6 出口；只有 fe80:: 链路本地地址时返回 False。"""
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
            sock.settimeout(2)
            sock.connect(ROUTE_CHECK_TARGET)
        return True
    except OSError:
        return False


def _fetch(url: str, timeout: int) -> str:
    resp = requests.get(url, timeout=timeout)
    resp.raise_for_status()
    return resp.text


def _short_error(exc: BaseException) -> str:
    """把网络异常压成一句人话，避免把 urllib3 的整段堆栈甩到页面上。"""
    text = str(exc).lower()
    if "network is unreachable" in text or "errno 101" in text:
        return "本机没有可用的 IPv6 出口"
    if "timed out" in text or "timeout" in text:
        return "连接超时"
    if "getaddrinfo" in text or "name or service not known" in text or "name resolution" in text:
        return "域名解析失败"
    if "certificate" in text or "ssl" in text:
        return "TLS 握手失败"
    return "网络请求失败"


def detect_public_ipv6(urls: tuple[str, ...] | None = None, timeout: int = PROBE_TIMEOUT) -> tuple[str, str]:
    """探测本机公网 IPv6，返回 (地址, '') 或 ('', 失败原因)。"""
    if not _has_ipv6_route():
        return "", "本机没有可用的 IPv6 出口（没有全局 IPv6 地址或默认路由）"
    reasons: list[str] = []
    for url in urls or PROBE_URLS:
        try:
            addr = ipaddress.ip_address(_fetch(url, timeout).strip())
        except Exception as exc:  # noqa: BLE001 单个服务失败继续试下一个
            reasons.append(_short_error(exc))
            continue
        if addr.version != 6:
            reasons.append(f"{url} 返回的不是 IPv6 地址")
            continue
        return str(addr), ""
    unique = list(dict.fromkeys(reasons))
    return "", "；".join(unique) or "没有可用的探测服务"


def resolve_ipv6_source(settings: dict[str, str], monitored_ips: list[str]) -> tuple[list[str], str]:
    """按 ipv6_mode 决定 IPv6 条目的来源，返回 (地址列表, 说明)。

    exact / prefix：直接用监测到的地址；probe：用探测到的出口地址替换 IPv6 条目。
    探测失败时退回监测地址，避免白名单空掉把人锁在外面。
    """
    mode, _ = ipv6_settings(settings)
    ips = [str(ip).strip() for ip in (monitored_ips or []) if str(ip).strip()]
    if mode != "probe":
        return ips, ""
    addr, error = detect_public_ipv6()
    if not addr:
        return ips, f"公网 IPv6 探测失败（{error}），改用监测到的地址"
    return [ip for ip in ips if ":" not in ip] + [addr], f"公网探测 IPv6：{addr}"
