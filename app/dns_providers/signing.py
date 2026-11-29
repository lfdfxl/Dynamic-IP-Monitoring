"""DNS 托管平台的鉴权工具：请求签名与 OAuth 令牌获取。"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import uuid
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

AZURE_TOKEN_URL = "https://login.microsoftonline.com/{tenant}/oauth2/token"
AZURE_RESOURCE = "https://management.azure.com/"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_DNS_SCOPE = "https://www.googleapis.com/auth/ndev.clouddns.readonly"
HTTP_TIMEOUT = 10

_token_cache: dict[tuple[str, ...], tuple[str, float]] = {}


def cached_token(key: tuple[str, ...], loader, ttl: float = 2400) -> str:
    """OAuth 平台令牌缓存：有效期约一小时，这里提前失效以便续取。"""
    hit = _token_cache.get(key)
    now = time.time()
    if hit and hit[1] > now:
        return hit[0]
    token = loader()
    _token_cache[key] = (token, now + ttl)
    return token


def _uri(value: str) -> str:
    return quote(str(value), safe="-_.~")


def _sha256(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def _hmac_sha256(key: bytes, data: str) -> bytes:
    return hmac.new(key, data.encode("utf-8"), hashlib.sha256).digest()


def canonical_query(params: dict[str, Any]) -> str:
    return "&".join(f"{_uri(k)}={_uri(v)}" for k, v in sorted(params.items()))


# ---------------- AWS Signature Version 4 ----------------

def aws_sigv4_headers(
    method: str,
    host: str,
    path: str,
    query: dict[str, Any],
    access_key: str,
    secret_key: str,
    region: str = "us-east-1",
    service: str = "route53",
    amz_date: str | None = None,
) -> dict[str, str]:
    amz_date = amz_date or datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    datestamp = amz_date[:8]
    payload_hash = hashlib.sha256(b"").hexdigest()
    canonical_headers = (
        f"host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
    )
    signed_headers = "host;x-amz-content-sha256;x-amz-date"
    canonical_request = "\n".join(
        [method, path, canonical_query(query), canonical_headers, signed_headers, payload_hash]
    )
    scope = f"{datestamp}/{region}/{service}/aws4_request"
    string_to_sign = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{_sha256(canonical_request)}"
    signing_key = ("AWS4" + secret_key).encode("utf-8")
    for part in (datestamp, region, service, "aws4_request"):
        signing_key = _hmac_sha256(signing_key, part)
    signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    return {
        "x-amz-date": amz_date,
        "x-amz-content-sha256": payload_hash,
        "Authorization": (
            f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        ),
    }


# ---------------- 阿里云 ----------------

def aliyun_signed_url(
    params: dict[str, Any],
    access_key_id: str,
    access_key_secret: str,
    endpoint: str = "https://alidns.aliyuncs.com/",
    timestamp: str | None = None,
    nonce: str | None = None,
) -> str:
    common = {
        "Format": "JSON",
        "Version": "2015-01-09",
        "AccessKeyId": access_key_id,
        "SignatureMethod": "HMAC-SHA1",
        "SignatureVersion": "1.0",
        "Timestamp": timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "SignatureNonce": nonce or uuid.uuid4().hex,
    }
    canonical = canonical_query({**params, **common})
    string_to_sign = "GET&%2F&" + _uri(canonical)
    digest = hmac.new((access_key_secret + "&").encode("utf-8"), string_to_sign.encode("utf-8"), hashlib.sha1).digest()
    signature = base64.b64encode(digest).decode("ascii")
    return f"{endpoint}?{canonical}&Signature={_uri(signature)}"


# ---------------- 华为云 SDK-HMAC-SHA256 ----------------

def huawei_signed_headers(
    method: str,
    host: str,
    path: str,
    query: dict[str, Any],
    access_key: str,
    secret_key: str,
    sdk_date: str | None = None,
) -> dict[str, str]:
    sdk_date = sdk_date or datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    # 签名时 URI 必须以 / 结尾
    canonical_uri = path if path.endswith("/") else path + "/"
    headers = {"host": host, "x-sdk-date": sdk_date}
    canonical_headers = "".join(f"{name}:{value}\n" for name, value in sorted(headers.items()))
    signed_headers = ";".join(sorted(headers))
    payload_hash = hashlib.sha256(b"").hexdigest()
    canonical_request = "\n".join(
        [method, canonical_uri, canonical_query(query), canonical_headers, signed_headers, payload_hash]
    )
    string_to_sign = f"SDK-HMAC-SHA256\n{sdk_date}\n{_sha256(canonical_request)}"
    signature = _hmac_sha256(secret_key.encode("utf-8"), string_to_sign).hex()
    return {
        "X-Sdk-Date": sdk_date,
        "Authorization": (
            f"SDK-HMAC-SHA256 Access={access_key}, SignedHeaders={signed_headers}, Signature={signature}"
        ),
    }


# ---------------- Google 服务账号 JWT ----------------

def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def google_jwt_assertion(service_account: dict[str, Any], scope: str, now: int | None = None) -> str:
    now = int(time.time()) if now is None else now
    header = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    claims = {
        "iss": service_account["client_email"],
        "scope": scope,
        "aud": GOOGLE_TOKEN_URL,
        "iat": now,
        "exp": now + 3600,
    }
    payload = _b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header}.{payload}".encode("ascii")
    key = serialization.load_pem_private_key(service_account["private_key"].encode("utf-8"), password=None)
    signature = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{header}.{payload}.{_b64url(signature)}"


def google_access_token(service_account: dict[str, Any], scope: str = GOOGLE_DNS_SCOPE) -> str:
    assertion = google_jwt_assertion(service_account, scope)
    response = requests.post(
        GOOGLE_TOKEN_URL,
        data={"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": assertion},
        timeout=HTTP_TIMEOUT,
    )
    response.raise_for_status()
    try:
        return response.json()["access_token"]
    except (ValueError, KeyError) as exc:
        raise RuntimeError(f"Google 令牌响应异常: {exc}") from exc


# ---------------- Microsoft Entra ID 客户端凭据 ----------------

def azure_access_token(tenant_id: str, client_id: str, client_secret: str) -> str:
    response = requests.post(
        AZURE_TOKEN_URL.format(tenant=tenant_id),
        data={
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
            "resource": AZURE_RESOURCE,
        },
        timeout=HTTP_TIMEOUT,
    )
    response.raise_for_status()
    try:
        return response.json()["access_token"]
    except (ValueError, KeyError) as exc:
        raise RuntimeError(f"Azure 令牌响应异常: {exc}") from exc
