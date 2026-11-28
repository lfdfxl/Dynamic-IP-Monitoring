"""DDNS 域名解析：系统 DNS 查询 / 腾讯云 DNSPod API 两种来源。"""
from __future__ import annotations

import ipaddress
import socket

import requests

DNSPOD_ENDPOINT = "https://dnsapi.cn/Record.List"
USER_AGENT = "DynamicIPMonitor/1.0"


def normalize_ipv4(value: str) -> str | None:
    try:
        addr = ipaddress.ip_address(value.strip())
        return str(addr) if addr.version == 4 else None
    except ValueError:
        return None


def resolve_by_dns(host: str) -> tuple[str | None, str]:
    """优先使用 dnspython 查询 A 记录，失败时回退 socket。"""
    host = host.strip()
    if not host:
        return None, "DDNS 域名为空"
    ips: list[str] = []
    note = ""
    try:
        import dns.resolver

        answer = dns.resolver.resolve(host, "A", lifetime=6)
        ips = sorted({str(record.address) for record in answer})
    except Exception as exc:  # dnspython 不可用或查询失败，回退系统解析
        note = f"dnspython 查询失败({exc})，已回退系统解析"
        try:
            infos = socket.getaddrinfo(host, None, socket.AF_INET)
            ips = sorted({info[4][0] for info in infos})
        except socket.gaierror as exc2:
            return None, f"DNS 解析失败: {exc2}"
    if not ips:
        return None, "未解析到 IPv4 地址"
    return ips[0], ((note + " | ") if note else "") + "解析结果: " + ",".join(ips)


def resolve_by_dnspod(domain_id: str, token: str, domain: str, subdomain: str) -> tuple[str | None, str]:
    """通过 DNSPod API 直接读取 A 记录，绕开本地 DNS 缓存。"""
    if not all([domain_id.strip(), token.strip(), domain.strip(), subdomain.strip()]):
        return None, "DNSPod 参数不完整（需要 ID、Token、主域名、子域名）"
    payload = {
        "login_token": f"{domain_id.strip()},{token.strip()}",
        "domain": domain.strip(),
        "sub_domain": subdomain.strip(),
        "record_type": "A",
        "format": "json",
    }
    try:
        resp = requests.post(
            DNSPOD_ENDPOINT,
            data=payload,
            headers={"User-Agent": USER_AGENT},
            timeout=10,
        )
        resp.raise_for_status()
        body = resp.json()
    except Exception as exc:
        return None, f"DNSPod API 请求失败: {exc}"
    if str(body.get("status", {}).get("code", "")) != "1":
        return None, f"DNSPod API 返回错误: {body.get('status', {}).get('message', '未知错误')}"
    ips = []
    for record in body.get("records", []):
        if str(record.get("type", "")).upper() == "A":
            normalized = normalize_ipv4(str(record.get("value", "")))
            if normalized:
                ips.append(normalized)
    if not ips:
        return None, "DNSPod 中未找到有效的 A 记录"
    ips = sorted(set(ips))
    return ips[0], "DNSPod 记录: " + ",".join(ips)


def resolve_current_ip(settings: dict[str, str]) -> tuple[str | None, str]:
    """按配置来源解析当前公网 IP。"""
    if settings.get("ip_source") == "dnspod":
        return resolve_by_dnspod(
            settings.get("dnspod_id", ""),
            settings.get("dnspod_token", ""),
            settings.get("dnspod_domain", ""),
            settings.get("dnspod_subdomain", ""),
        )
    return resolve_by_dns(settings.get("ddns_host", ""))
