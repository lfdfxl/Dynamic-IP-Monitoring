"""DNS 托管平台适配：平台注册表与统一的记录读取入口。

与「域名监测」（直接做 DNS 查询）相互独立：这里通过各平台的 API 读取解析记录，
绕开本地 DNS 缓存。平台清单、字段与文档地址见 PROVIDERS。
"""
from __future__ import annotations

from typing import Any

import requests

from ..ddns import ResolveResult, normalize_ip
from .adapters import ProviderError, relative_name  # noqa: F401  (对外复用)
from . import adapters

# fields: (字段键, 显示名, 是否密文)
PROVIDERS: dict[str, dict[str, Any]] = {
    "dnspod": {
        "label": "DNSPod（腾讯云）",
        "zone_label": "主域名，如 example.com",
        "fields": [("id", "Token ID", False), ("token", "Token", True)],
        "doc": "https://docs.dnspod.cn/api/",
    },
    "aliyun": {
        "label": "阿里云云解析",
        "zone_label": "主域名，如 example.com",
        "fields": [("access_key_id", "AccessKey ID", False), ("access_key_secret", "AccessKey Secret", True)],
        "doc": "https://help.aliyun.com/zh/dns/api-alidns-2015-01-09-describedomainrecords",
    },
    "huawei": {
        "label": "华为云云解析",
        "zone_label": "公网域名的 Zone ID",
        "fields": [("access_key_id", "Access Key ID（AK）", False), ("secret_access_key", "Secret Access Key（SK）", True)],
        "doc": "https://support.huaweicloud.com/api-dns/dns_api_64004.html",
    },
    "cloudflare": {
        "label": "Cloudflare",
        "zone_label": "Zone ID",
        "fields": [("api_token", "API Token（Zone:DNS:Read）", True)],
        "doc": "https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/list",
    },
    "route53": {
        "label": "AWS Route 53",
        "zone_label": "Hosted Zone ID",
        "fields": [("access_key_id", "Access Key ID", False), ("secret_access_key", "Secret Access Key", True)],
        "doc": "https://docs.aws.amazon.com/Route53/latest/APIReference/API_ListResourceRecordSets.html",
    },
    "gcloud": {
        "label": "Google Cloud DNS",
        "zone_label": "Managed Zone 名称",
        "fields": [("service_account", "服务账号 JSON 文件内容", True), ("project", "项目 ID（留空则取 JSON 里的）", False)],
        "doc": "https://cloud.google.com/dns/docs/reference/rest/v1/resourceRecordSets/list",
    },
    "azure": {
        "label": "Microsoft Azure DNS",
        "zone_label": "资源组名称",
        "zone_name_required": True,
        "fields": [
            ("tenant_id", "Tenant ID", False),
            ("client_id", "Client ID（应用注册）", False),
            ("client_secret", "Client Secret", True),
            ("subscription_id", "Subscription ID", False),
        ],
        "doc": "https://learn.microsoft.com/rest/api/dns/record-sets/list-by-type",
    },
    "godaddy": {
        "label": "GoDaddy",
        "zone_label": "主域名，如 example.com",
        "fields": [("api_key", "API Key", False), ("api_secret", "API Secret", True)],
        "doc": "https://developer.godaddy.com/doc/endpoint/domains",
    },
    "linode": {
        "label": "Linode（Akamai）",
        "zone_label": "域名 ID（数字，见 Linode Cloud Manager 的 Domain ID）",
        "zone_name_required": True,
        "fields": [("api_token", "Personal Access Token（Domains: Read）", True)],
        "doc": "https://techdocs.akamai.com/linode-api/reference/get-domain-records",
    },
    "digitalocean": {
        "label": "DigitalOcean",
        "zone_label": "主域名，如 example.com",
        "fields": [("api_token", "Personal Access Token（domain:read）", True)],
        "doc": "https://docs.digitalocean.com/reference/api/reference/domain-records/",
    },
}

RECORD_TYPES = ("A", "AAAA")


def resolve_provider(account: dict[str, Any], target: dict[str, Any]) -> ResolveResult:
    """通过托管平台 API 读取目标域名当前的 A / AAAA 记录。"""
    provider = account.get("provider") or ""
    spec = PROVIDERS.get(provider)
    fetch = getattr(adapters, f"_{provider}", None)
    if spec is None or fetch is None:
        return ResolveResult(error=f"不支持的平台: {provider}")

    record_type = (target.get("record_type") or "A").upper()
    types = list(RECORD_TYPES) if record_type == "BOTH" else [record_type]
    args = (target.get("host") or "", target.get("zone") or "", target.get("zone_name") or "")
    auth = account.get("auth") or {}

    ips: list[str] = []
    errors: list[str] = []
    for rtype in types:
        version = 4 if rtype == "A" else 6
        try:
            found = fetch(auth, *args, rtype)
        except ProviderError as exc:
            errors.append(f"{rtype}: {exc}")
            continue
        except requests.RequestException as exc:
            errors.append(f"{rtype}: {adapters._http_error(exc)}")
            continue
        except Exception as exc:  # noqa: BLE001  平台返回异常结构时不能拖垮整轮监测
            errors.append(f"{rtype}: {exc.__class__.__name__}")
            continue
        valid = [ip for ip in (normalize_ip(value, version) for value in found) if ip]
        if not valid:
            errors.append(f"{rtype}: 平台上没有对应的记录")
        ips.extend(valid)

    if not ips:
        return ResolveResult(error="；".join(errors) or "未找到记录")
    unique = sorted(set(ips))
    return ResolveResult(ips=unique, note=f"{spec['label']} 记录: " + ",".join(unique))
