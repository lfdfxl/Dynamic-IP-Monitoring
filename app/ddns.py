"""DNS 解析：支持 A / AAAA / 两者同时，可指定 DNS 服务器。"""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field

import dns.resolver

DEFAULT_TIMEOUT = 6


@dataclass
class ResolveResult:
    ips: list[str] = field(default_factory=list)
    error: str = ""
    note: str = ""

    @property
    def ok(self) -> bool:
        return not self.error


def normalize_ip(value: str, version: int) -> str | None:
    """校验并规范化地址；版本不符或格式错误返回 None。"""
    try:
        addr = ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return None
    return str(addr) if addr.version == version else None


def _query(host: str, rdtype: str, nameservers: list[str] | None) -> list[str]:
    resolver = dns.resolver.Resolver(configure=not nameservers)
    resolver.timeout = DEFAULT_TIMEOUT
    resolver.lifetime = DEFAULT_TIMEOUT
    if nameservers:
        resolver.nameservers = nameservers
    answer = resolver.resolve(host, rdtype, lifetime=DEFAULT_TIMEOUT)
    return [str(record.address) for record in answer]


def _fallback_ipv4(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, socket.AF_INET)
    return [info[4][0] for info in infos]


def resolve_dns(host: str, record_type: str = "A", dns_server: str = "") -> ResolveResult:
    """解析域名。BOTH 模式下只要有一种记录解析成功即视为成功。"""
    host = host.strip().lower().rstrip(".")
    if not host:
        return ResolveResult(error="域名为空")
    record_type = record_type.upper()
    types = ["A", "AAAA"] if record_type == "BOTH" else [record_type]
    server = dns_server.strip()
    nameservers = [server] if server else None

    result = ResolveResult()
    notes: list[str] = []
    for rdtype in types:
        version = 4 if rdtype == "A" else 6
        raw: list[str] = []
        try:
            raw = _query(host, rdtype, nameservers)
        except Exception as exc:
            # 未指定 DNS 服务器时 A 记录可退回系统解析；其余情况记录原因
            if rdtype == "A" and not nameservers:
                try:
                    raw = _fallback_ipv4(host)
                except socket.gaierror:
                    notes.append(f"{rdtype}: {exc}")
            else:
                notes.append(f"{rdtype}: {exc}")
        result.ips.extend(sorted({ip for ip in (normalize_ip(v, version) for v in raw) if ip}))

    if not result.ips:
        result.error = "；".join(notes) or "未解析到地址"
        return result
    result.note = "解析结果: " + ",".join(result.ips)
    if notes:
        result.note += "（" + "；".join(notes) + "）"
    return result
