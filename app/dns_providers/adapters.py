"""各 DNS 托管平台的记录读取实现。

每个函数签名统一为 fetch(auth, host, zone, zone_name, record_type) -> list[str]，
返回原始记录值（由上层校验 IP）。端点与认证方式均依据各平台官方文档实现。
"""
from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from typing import Any

import requests

from . import signing

USER_AGENT = "DynamicIPMonitor/2.0"
TIMEOUT = 10
ROUTE53_NS = {"r53": "https://route53.amazonaws.com/doc/2013-04-01/"}


class ProviderError(Exception):
    """平台返回业务错误或配置缺失。"""


def _need(auth: dict[str, Any], *keys: str) -> None:
    missing = [key for key in keys if not auth.get(key)]
    if missing:
        raise ProviderError(f"缺少凭据: {', '.join(missing)}")


def relative_name(host: str, zone: str) -> str | None:
    """host 相对于主域名的记录名；根记录为 @。host 不在该主域名下时返回 None。"""
    zone = zone.lower().rstrip(".")
    if host == zone:
        return "@"
    if host.endswith("." + zone):
        return host[: -len(zone) - 1]
    return None


def _get(url: str, **kwargs: Any) -> requests.Response:
    headers = {"User-Agent": USER_AGENT}
    headers.update(kwargs.pop("headers", None) or {})
    response = requests.get(url, headers=headers, timeout=TIMEOUT, **kwargs)
    response.raise_for_status()
    return response


def _http_error(exc: requests.RequestException) -> str:
    status = getattr(getattr(exc, "response", None), "status_code", None)
    return f"请求失败（HTTP {status}）" if status else f"请求失败（{exc.__class__.__name__}）"


def _values(records: list[dict[str, Any]], record_type: str, value_key: str) -> list[str]:
    return [
        str(record.get(value_key) or "")
        for record in records
        if str(record.get("type", "")).upper() == record_type and record.get(value_key)
    ]


# ---------------- DNSPod（腾讯云） ----------------

def _dnspod(auth, host, zone, zone_name, record_type):
    _need(auth, "id", "token")
    sub = relative_name(host, zone)
    if sub is None:
        raise ProviderError("域名不在该主域名下")
    response = requests.post(
        "https://dnsapi.cn/Record.List",
        data={
            "login_token": f"{auth['id']},{auth['token']}",
            "format": "json",
            "domain": zone.rstrip("."),
            "sub_domain": sub,
            "record_type": record_type,
        },
        headers={"User-Agent": USER_AGENT},
        timeout=TIMEOUT,
    )
    response.raise_for_status()
    try:
        body = response.json()
    except ValueError as exc:
        raise ProviderError("DNSPod 返回了无法解析的内容") from exc
    status = body.get("status") or {}
    if str(status.get("code")) != "1":
        raise ProviderError(f"DNSPod: {status.get('message', '未知错误')}")
    return _values(body.get("records") or [], record_type, "value")


# ---------------- 阿里云云解析 ----------------

def _aliyun(auth, host, zone, zone_name, record_type):
    _need(auth, "access_key_id", "access_key_secret")
    sub = relative_name(host, zone)
    if sub is None:
        raise ProviderError("域名不在该主域名下")
    url = signing.aliyun_signed_url(
        {
            "Action": "DescribeDomainRecords",
            "DomainName": zone.rstrip("."),
            "RRKeyWord": sub,
            "TypeKeyWord": record_type,
            "PageSize": "500",
        },
        auth["access_key_id"],
        auth["access_key_secret"],
    )
    body = _get(url).json()
    records = (body.get("DomainRecords") or {}).get("Record") or []
    # RRKeyWord 是模糊匹配，这里再按主机记录精确过滤
    return [
        str(record.get("Value") or "")
        for record in records
        if record.get("RR") == sub
        and str(record.get("Type", "")).upper() == record_type
        and record.get("Value")
    ]


# ---------------- 华为云云解析 ----------------

def _huawei(auth, host, zone, zone_name, record_type):
    _need(auth, "access_key_id", "secret_access_key")
    api_host = "dns.myhuaweicloud.com"
    path = f"/v2.1/zones/{zone}/recordsets"
    query = {"name": host + ".", "type": record_type, "limit": "500"}
    headers = signing.huawei_signed_headers(
        "GET", api_host, path, query, auth["access_key_id"], auth["secret_access_key"]
    )
    body = _get(f"https://{api_host}{path}", params=query, headers=headers).json()
    values: list[str] = []
    for record_set in body.get("recordsets") or []:
        if str(record_set.get("type", "")).upper() == record_type:
            values.extend(str(v) for v in record_set.get("records") or [])
    return values


# ---------------- Cloudflare ----------------

def _cloudflare(auth, host, zone, zone_name, record_type):
    _need(auth, "api_token")
    body = _get(
        f"https://api.cloudflare.com/client/v4/zones/{zone}/dns_records",
        params={"name": host, "type": record_type, "per_page": "100"},
        headers={"Authorization": f"Bearer {auth['api_token']}"},
    ).json()
    if not body.get("success"):
        raise ProviderError(f"Cloudflare: {body.get('errors') or '未知错误'}")
    return _values(body.get("result") or [], record_type, "content")


# ---------------- AWS Route 53 ----------------

def _route53(auth, host, zone, zone_name, record_type):
    _need(auth, "access_key_id", "secret_access_key")
    api_host = "route53.amazonaws.com"
    path = f"/2013-04-01/hostedzone/{zone}/rrset"
    query = {"name": host + ".", "type": record_type, "maxitems": "1"}
    headers = signing.aws_sigv4_headers(
        "GET", api_host, path, query, auth["access_key_id"], auth["secret_access_key"]
    )
    root = ET.fromstring(_get(f"https://{api_host}{path}", params=query, headers=headers).text)
    values: list[str] = []
    for record_set in root.findall("r53:ResourceRecordSet", ROUTE53_NS):
        name = (record_set.findtext("r53:Name", default="", namespaces=ROUTE53_NS) or "").rstrip(".").lower()
        if name == host and (record_set.findtext("r53:Type", default="", namespaces=ROUTE53_NS) or "").upper() == record_type:
            values.extend(
                node.text for node in record_set.findall("r53:ResourceRecords/r53:ResourceRecord/r53:Value", ROUTE53_NS) if node.text
            )
    return values


# ---------------- Google Cloud DNS ----------------

def _gcloud(auth, host, zone, zone_name, record_type):
    raw = auth.get("service_account")
    if not raw:
        raise ProviderError("缺少凭据: service_account")
    try:
        service_account = json.loads(raw)
    except ValueError as exc:
        raise ProviderError("服务账号 JSON 无法解析") from exc
    for key in ("client_email", "private_key"):
        if not service_account.get(key):
            raise ProviderError(f"服务账号 JSON 缺少 {key}")
    project = auth.get("project") or service_account.get("project_id")
    if not project:
        raise ProviderError("无法确定 Google Cloud 项目，请在账号里填写 project")
    token = signing.cached_token(
        ("gcloud", service_account["client_email"]), lambda: signing.google_access_token(service_account)
    )
    body = _get(
        f"https://dns.googleapis.com/dns/v1/projects/{project}/managedZones/{zone}/rrsets",
        params={"name": host + ".", "type": record_type, "maxResults": "100"},
        headers={"Authorization": f"Bearer {token}"},
    ).json()
    values = []
    for record_set in body.get("rrsets") or []:
        if str(record_set.get("type", "")).upper() == record_type:
            values.extend(str(v) for v in record_set.get("rrdatas") or [])
    return values


# ---------------- Microsoft Azure DNS ----------------

def _azure(auth, host, zone, zone_name, record_type):
    _need(auth, "tenant_id", "client_id", "client_secret", "subscription_id")
    if not zone or not zone_name:
        raise ProviderError("Azure 需要填写资源组和区域名")
    sub = relative_name(host, zone_name)
    if sub is None:
        raise ProviderError("域名不在该区域下")
    token = signing.cached_token(
        ("azure", auth["tenant_id"], auth["client_id"]),
        lambda: signing.azure_access_token(auth["tenant_id"], auth["client_id"], auth["client_secret"]),
    )
    url = (
        f"https://management.azure.com/subscriptions/{auth['subscription_id']}/resourceGroups/{zone}"
        f"/providers/Microsoft.Network/dnsZones/{zone_name}/{record_type}"
    )
    body = _get(url, params={"api-version": "2018-05-01", "$top": "1000"}, headers={"Authorization": f"Bearer {token}"}).json()
    collection = "ARecords" if record_type == "A" else "AAAARecords"
    field = "ipv4Address" if record_type == "A" else "ipv6Address"
    values: list[str] = []
    for record_set in body.get("value") or []:
        if record_set.get("name") == sub:
            values.extend(str(item.get(field) or "") for item in (record_set.get("properties") or {}).get(collection) or [])
    return [v for v in values if v]


# ---------------- GoDaddy ----------------

def _godaddy(auth, host, zone, zone_name, record_type):
    _need(auth, "api_key", "api_secret")
    sub = relative_name(host, zone)
    if sub is None:
        raise ProviderError("域名不在该主域名下")
    body = _get(
        f"https://api.godaddy.com/v1/domains/{zone.rstrip('.')}/records/{record_type}/{sub}",
        headers={"Authorization": f"sso-key {auth['api_key']}:{auth['api_secret']}"},
    ).json()
    if not isinstance(body, list):
        raise ProviderError(f"GoDaddy: {body}")
    return _values(body, record_type, "data")


# ---------------- Linode（Akamai） ----------------

def _linode_name_matches(name: str, sub: str) -> bool:
    name = name.strip().rstrip(".")
    if sub == "@":
        return name in ("", "@")
    return name == sub


def _linode(auth, host, zone, zone_name, record_type):
    _need(auth, "api_token")
    if not zone.isdigit():
        raise ProviderError("Linode 需要填写数字形式的域名 ID")
    if not zone_name:
        raise ProviderError("Linode 需要同时填写区域名（主域名）")
    sub = relative_name(host, zone_name)
    if sub is None:
        raise ProviderError("域名不在该主域名下")
    headers = {"Authorization": f"Bearer {auth['api_token']}"}
    values: list[str] = []
    page = 1
    while True:
        body = _get(
            f"https://api.linode.com/v4/domains/{zone}/records",
            params={"page": page, "page_size": "500"},
            headers=headers,
        ).json()
        for record in body.get("data") or []:
            if str(record.get("type", "")).upper() == record_type and _linode_name_matches(str(record.get("name") or ""), sub):
                values.append(str(record.get("target") or ""))
        if page >= int(body.get("pages") or 1):
            break
        page += 1
    return [v for v in values if v]


# ---------------- DigitalOcean ----------------

def _digitalocean(auth, host, zone, zone_name, record_type):
    _need(auth, "api_token")
    body = _get(
        f"https://api.digitalocean.com/v2/domains/{zone.rstrip('.')}/records",
        params={"name": host, "type": record_type, "per_page": "200"},
        headers={"Authorization": f"Bearer {auth['api_token']}"},
    ).json()
    return _values(body.get("domain_records") or [], record_type, "data")
