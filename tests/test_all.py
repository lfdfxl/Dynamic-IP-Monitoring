#!/usr/bin/env python3
"""全量回归测试：多线程并发执行，各用例用线程局部数据库隔离。

线程上限取 CPU 逻辑线程数的 2/3。运行：python tests/test_all.py
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import db, monitor  # noqa: E402
from app import crypto  # noqa: E402
from app.dns_providers import PROVIDERS, adapters, signing  # noqa: E402
from app.dns_providers import resolve_provider  # noqa: E402
from app.ddns import ResolveResult, normalize_ip, resolve_dns  # noqa: E402
from app.fail2ban import (  # noqa: E402
    apply_whitelist,
    build_ignore_list,
    parse_ip_list,
)
from app.mail_presets import MAIL_PRESETS, preset_by_host  # noqa: E402
from app import mailer as mailer_mod  # noqa: E402
from app.settings_schema import (  # noqa: E402
    CHECKBOX_KEYS as SCHEMA_CHECKBOX_KEYS,
    SECTION_META,
    SETTINGS_SCHEMA,
    normalize_settings,
)
from app.mailer import (  # noqa: E402
    IP_CHECK_SERVICES,
    build_body,
    build_subject,
    host_identity_preview,
    parse_recipients,
    public_ip,
    render_host_name,
    resolve_ip_check_url,
    send_test_mail,
    sender_info,
    test_body,
)

MAX_WORKERS = max(1, (os.cpu_count() or 2) * 2 // 3)


# ---------------- 各测试用例 ----------------

def case_crypto(root: Path) -> None:
    assert crypto.get_fernet() is crypto.get_fernet()
    token = crypto.encrypt_text("secret-code")
    assert token != "secret-code" and crypto.decrypt_text(token) == "secret-code"
    assert crypto.decrypt_text("bad-token") == ""
    assert crypto.encrypt_text(None)
    key = (root / "extra.key")
    crypto.use_key_file(key)
    try:
        assert crypto.encrypt_text("x") != "x"
        assert key.exists()
    finally:
        crypto.use_key_file(None)


def case_db_targets(root: Path) -> None:
    tid, err = db.save_target(
        {"source": "dns", "host": "Home.Example.COM.", "record_type": "AAAA",
         "dns_server": "192.0.2.53", "label": "家里"}
    )
    assert tid and not err, err
    target = db.get_target(tid)
    assert target["host"] == "home.example.com" and target["record_type"] == "AAAA"
    assert target["dns_server"] == "192.0.2.53"
    tid2, err = db.save_target({"source": "dns", "host": "b.example.com", "record_type": "A"})
    assert tid2 and tid2 != tid
    assert len(db.list_targets()) == 2
    # DNS 服务器支持 IP:port 写法，但存储时必须去掉端口，否则 dnspython 无法使用
    tid3, err = db.save_target(
        {"source": "dns", "host": "c.example.com", "dns_server": "198.51.100.53:5353"}
    )
    assert tid3 and db.get_target(tid3)["dns_server"] == "198.51.100.53", err
    tid4, err = db.save_target(
        {"source": "dns", "host": "d.example.com", "dns_server": "[2001:db8::53]:53"}
    )
    assert tid4 and db.get_target(tid4)["dns_server"] == "2001:db8::53", err
    db.delete_target(tid3)
    db.delete_target(tid4)
    db.set_target_enabled(tid2, False)
    assert len(db.list_targets(enabled_only=True)) == 1
    db.update_target_state(tid, ips=["2001:db8::1"], changed_at="t", checked_at="t")
    assert db.get_target(tid)["ips"] == ["2001:db8::1"]
    db.delete_target(tid)
    assert len(db.list_targets()) == 1
    for bad in (
        {"source": "x", "host": "a.example.com"},
        {"source": "dns", "host": "not a host"},
        {"source": "dns", "host": "a.example.com", "record_type": "CNAME"},
        {"source": "dns", "host": "a.example.com", "dns_server": "example.com"},
    ):
        _, err = db.save_target(bad)
        assert err, bad


def case_db_accounts(root: Path) -> None:
    aid, err = db.save_account("cloudflare", "CF", {"api_token": "tok-1"})
    assert aid and not err
    assert db.get_account(aid)["auth"] == {"api_token": "tok-1"}
    db.save_account("cloudflare", "CF2", {"api_token": ""}, aid)
    acc = db.get_account(aid)
    assert acc["label"] == "CF2" and acc["auth"]["api_token"] == "tok-1"
    aid2, _ = db.save_account("dnspod", "DP", {"id": "1", "token": "2"})
    assert aid2 and aid2 != aid
    db.delete_account(aid2)
    assert len(db.list_accounts()) == 1
    db.set_settings({"fixed_ips": "10.0.0.1", "smtp_host": "smtp.qq.com"})
    db.set_settings({"fixed_ips": "10.0.0.2"})
    assert db.get_setting("fixed_ips") == "10.0.0.2"
    assert db.get_setting("smtp_host") == "smtp.qq.com"


def case_db_migration(root: Path) -> None:
    with db.get_conn() as conn:
        conn.execute("DELETE FROM targets")
        for key, value in {
            "ddns_host": "legacy.example.com",
            "ip_source": "dns",
        }.items():
            conn.execute(
                "INSERT OR REPLACE INTO settings(key, value) VALUES (?, ?)",
                (key, crypto.encrypt_text(value)),
            )
        conn.execute("INSERT OR REPLACE INTO state(key, value) VALUES ('last_ip', '192.0.2.4')")
        for key in ("last_ip_change", "last_check"):
            conn.execute("INSERT OR REPLACE INTO state(key, value) VALUES (?, '2026-01-01 00:00:00')", (key,))
    db.init_db()
    targets = db.list_targets()
    assert len(targets) == 1 and targets[0]["host"] == "legacy.example.com"
    assert targets[0]["ips"] == ["192.0.2.4"]
    assert db.get_setting("ddns_host") == ""
    # 旧版单目标时代的全局状态键迁移后必须清掉，不能留成僵尸数据
    with db.get_conn() as conn:
        left = [row["key"] for row in conn.execute("SELECT key FROM state") if row["key"] in db.LEGACY_STATE_KEYS]
    assert not left, left
    # 旧默认的 jail 文件名会被 sshd.local 覆盖，迁移到 zz- 前缀；自定义路径不动
    db.set_settings({"jail_config_path": "/etc/fail2ban/jail.d/dynamic-ip.local"})
    db.init_db()
    assert db.get_setting("jail_config_path") == "/etc/fail2ban/jail.d/zz-dynamic-ip.local"
    db.set_settings({"jail_config_path": "/etc/fail2ban/jail.d/custom.local"})
    db.init_db()
    assert db.get_setting("jail_config_path") == "/etc/fail2ban/jail.d/custom.local"
    db.init_db()
    assert len(db.list_targets()) == 1
    # 公网 IP 检测地址：旧版默认存的是 URL，迁移为内置键；自定义 URL 归入 custom；非法值回落 ipify
    assert db.DEFAULT_SETTINGS["host_ip_check_url"] == "ipify"
    db.set_settings({"host_ip_check_url": "https://api.ipify.org", "host_ip_check_url_custom": ""})
    db.init_db()
    assert db.get_setting("host_ip_check_url") == "ipify"
    db.set_settings({"host_ip_check_url": "https://example.com/myip", "host_ip_check_url_custom": ""})
    db.init_db()
    assert db.get_setting("host_ip_check_url") == "custom"
    assert db.get_setting("host_ip_check_url_custom") == "https://example.com/myip"
    db.set_settings({"host_ip_check_url": "3322"})
    db.init_db()
    assert db.get_setting("host_ip_check_url") == "3322"
    db.set_settings({"host_ip_check_url": "not-a-valid-source"})
    db.init_db()
    assert db.get_setting("host_ip_check_url") == "ipify"


def case_ddns(root: Path) -> None:
    assert normalize_ip("192.0.2.4", 4) == "192.0.2.4"
    assert normalize_ip("2001:db8::1", 4) is None
    assert normalize_ip("[2001:db8::1]", 6) == "2001:db8::1"
    assert normalize_ip("bad", 4) is None

    class Answer:
        def __init__(self, values):
            self.values = values

        def __iter__(self):
            return (SimpleNamespace(address=v) for v in self.values)

    def fake_resolve(host, rdtype, lifetime=None):
        table = {
            ("a.example.com", "A"): ["198.51.100.1", "198.51.100.2"],
            ("a.example.com", "AAAA"): ["2001:db8::1"],
        }
        return Answer(table.get((host, rdtype), []))

    resolver = mock.MagicMock()
    resolver.resolve.side_effect = fake_resolve
    with mock.patch("dns.resolver.Resolver", return_value=resolver):
        r = resolve_dns("a.example.com", "A")
        assert r.ok and r.ips == ["198.51.100.1", "198.51.100.2"]
        r = resolve_dns("a.example.com", "AAAA", "192.0.2.53")
        assert r.ok and r.ips == ["2001:db8::1"]
        assert resolver.nameservers == ["192.0.2.53"]
        r = resolve_dns("a.example.com", "BOTH")
        assert r.ok and r.ips == ["198.51.100.1", "198.51.100.2", "2001:db8::1"]
        r = resolve_dns("none.example.com", "A")
        assert not r.ok and r.error


def _check_signing(pem: str) -> None:
    """纯函数签名校验，不 patch 全局 requests（与适配器用例共用同一进程）。"""
    h1 = signing.aws_sigv4_headers(
        "GET", "route53.amazonaws.com", "/2013-04-01/hostedzone/Z/rrset",
        {"name": "a.example.com."}, "AK", "SK", amz_date="20260101T000000Z",
    )
    h2 = signing.aws_sigv4_headers(
        "GET", "route53.amazonaws.com", "/2013-04-01/hostedzone/Z/rrset",
        {"name": "a.example.com."}, "AK", "SK", amz_date="20260101T000000Z",
    )
    assert h1 == h2 and h1["Authorization"].startswith("AWS4-HMAC-SHA256 Credential=AK/")
    url = signing.aliyun_signed_url(
        {"Action": "DescribeDomainRecords"}, "AK", "SK",
        timestamp="2026-01-01T00:00:00Z", nonce="fixed",
    )
    assert "Signature=" in url and "AccessKeyId=AK" in url
    hw = signing.huawei_signed_headers(
        "GET", "dns.myhuaweicloud.com", "/v2/zones/z/recordsets", {}, "AK", "SK",
        sdk_date="20260101T000000Z",
    )
    assert hw["Authorization"].startswith("SDK-HMAC-SHA256 Access=AK")
    jwt = signing.google_jwt_assertion(
        {"client_email": "svc@example.com", "private_key": pem},
        signing.GOOGLE_DNS_SCOPE, now=1767225600,
    )
    assert len(jwt.split(".")) == 3


def _fake_response(payload, text=""):
    return SimpleNamespace(
        json=lambda: payload,
        text=text,
        raise_for_status=lambda: None,
    )


def case_adapters(root: Path) -> None:
    """用假响应验证 10 个平台的解析映射，不联网。"""
    host, zone, zone_name = "home.example.com", "example.com", "example.com"

    def fake_get(url, **kwargs):
        if "dnsapi.cn" in url:
            return _fake_response({"status": {"code": "1"}, "records": [{"type": "A", "value": "192.0.2.4"}]})
        if "alidns" in url:
            return _fake_response({"DomainRecords": {"Record": [{"RR": "home", "Type": "A", "Value": "192.0.2.5"}]}})
        if "myhuaweicloud" in url:
            return _fake_response({"recordsets": [{"type": "A", "records": ["192.0.2.6"]}]})
        if "cloudflare" in url:
            return _fake_response({"success": True, "result": [{"type": "A", "content": "192.0.2.7"}]})
        if "route53" in url:
            xml = (
                '<r53:ListResourceRecordSetsResponse xmlns:r53="https://route53.amazonaws.com/doc/2013-04-01/">'
                '<r53:ResourceRecordSet><r53:Name>home.example.com.</r53:Name><r53:Type>A</r53:Type>'
                '<r53:ResourceRecords><r53:ResourceRecord><r53:Value>192.0.2.8</r53:Value>'
                '</r53:ResourceRecord></r53:ResourceRecords></r53:ResourceRecordSet>'
                '</r53:ListResourceRecordSetsResponse>'
            )
            return _fake_response({}, xml)
        if "dns.googleapis.com" in url:
            return _fake_response({"rrsets": [{"type": "A", "rrdatas": ["192.0.2.9"]}]})
        if "management.azure.com" in url:
            return _fake_response({"value": [{"name": "home", "properties": {"ARecords": [{"ipv4Address": "192.0.2.10"}]}}]})
        if "godaddy" in url:
            return _fake_response([{"type": "A", "data": "192.0.2.11"}])
        if "linode" in url:
            return _fake_response({"data": [{"type": "A", "name": "home", "target": "192.0.2.12"}], "pages": 1})
        if "digitalocean" in url:
            return _fake_response({"domain_records": [{"type": "A", "name": host, "data": "192.0.2.13"}]})
        raise AssertionError(f"unexpected url {url}")

    creds = {
        "dnspod": {"id": "1", "token": "2"},
        "aliyun": {"access_key_id": "1", "access_key_secret": "2"},
        "huawei": {"access_key_id": "1", "secret_access_key": "2"},
        "cloudflare": {"api_token": "1"},
        "route53": {"access_key_id": "1", "secret_access_key": "2"},
        "gcloud": {"service_account": '{"client_email":"x","private_key":"y","project_id":"p"}'},
        "azure": {"tenant_id": "1", "client_id": "2", "client_secret": "3", "subscription_id": "4"},
        "godaddy": {"api_key": "1", "api_secret": "2"},
        "linode": {"api_token": "1"},
        "digitalocean": {"api_token": "1"},
    }
    expected = {
        "dnspod": "192.0.2.4", "aliyun": "192.0.2.5", "huawei": "192.0.2.6",
        "cloudflare": "192.0.2.7", "route53": "192.0.2.8", "gcloud": "192.0.2.9",
        "azure": "192.0.2.10", "godaddy": "192.0.2.11", "linode": "192.0.2.12",
        "digitalocean": "192.0.2.13",
    }
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    creds["gcloud"]["service_account"] = __import__("json").dumps(
        {"client_email": "x", "private_key": pem, "project_id": "p"}
    )
    _check_signing(pem)  # 签名纯函数校验，与适配器共用私钥

    token_response = SimpleNamespace(raise_for_status=lambda: None, json=lambda: {"access_token": "t"})

    def fake_post(url, **kwargs):
        if "dnsapi.cn" in url:
            return _fake_response({"status": {"code": "1"}, "records": [{"type": "A", "value": "192.0.2.4"}]})
        return token_response

    with mock.patch.object(adapters, "_get", side_effect=fake_get), \
         mock.patch.object(adapters.requests, "post", side_effect=fake_post), \
         mock.patch.object(signing.requests, "post", side_effect=fake_post):
        for provider, want in expected.items():
            zone_arg = "12345" if provider == "linode" else ("rg" if provider == "azure" else zone)
            zone_name_arg = zone_name if provider in ("azure", "linode") else ""
            result = resolve_provider(
                {"provider": provider, "auth": creds[provider]},
                {"host": host, "record_type": "A", "zone": zone_arg, "zone_name": zone_name_arg},
            )
            assert result.ok and result.ips == [want], (provider, result.error, result.ips)
        assert signing.azure_access_token("t", "c", "s") == "t"
        assert signing.google_access_token({"client_email": "x", "private_key": pem}) == "t"
    assert len(PROVIDERS) == 10


def case_mailer(root: Path) -> None:
    assert 5 <= len([k for k in MAIL_PRESETS if k != "custom"]) <= 9
    assert preset_by_host("smtp.qq.com") == "qq"
    assert preset_by_host("smtp.unknown.com") == "custom"
    assert parse_recipients("a@example.com, c@example.com;\ne@example.com") == [
        "a@example.com", "c@example.com", "e@example.com"
    ]
    changes = [{
        "label": "<script>x</script>", "old": [], "new": ["192.0.2.4"], "source": "dns",
    }]
    body = build_body(changes, "t", "ok", ["127.0.0.1/8"], "203.0.113.77")
    assert "<script>" not in body and "&lt;script&gt;" in body
    assert "192.0.2.4" in body
    assert "脚本" not in body
    assert "203.0.113.77" in body
    assert "<img" not in build_body(changes, "t", "ok", [], "<img src=x>")
    subject = build_subject([{"label": "a", "old": [], "new": ["198.51.100.1"]}], "203.0.113.77")
    assert "203.0.113.77" in subject
    assert "个域名" in build_subject(
        [{"label": "a", "old": [], "new": ["198.51.100.1"]}] * 2, "203.0.113.77"
    )
    assert "203.0.113.77" in test_body("203.0.113.77")
    assert sender_info().strip()
    # 发信主机标识：接口 IP / 公网探测 / 本机名称
    assert 3 <= len(IP_CHECK_SERVICES) <= 5
    assert resolve_ip_check_url({}) == IP_CHECK_SERVICES["ipify"]
    assert resolve_ip_check_url({"host_ip_check_url": "custom", "host_ip_check_url_custom": "https://x/ip"}) == "https://x/ip"
    assert resolve_ip_check_url({"host_ip_check_url": "3322"}) == IP_CHECK_SERVICES["3322"]
    # 兼容旧版直接存 URL 的配置与无法识别的历史值
    assert resolve_ip_check_url({"host_ip_check_url": "https://api.ipify.org"}) == IP_CHECK_SERVICES["ipify"]
    assert resolve_ip_check_url({"host_ip_check_url": "not-a-key"}) == IP_CHECK_SERVICES["ipify"]
    # 命名模板渲染
    assert render_host_name({"host_name_mode": "fixed", "host_name_fixed": "S1"}, "", "") == "S1"
    tpl = {"host_name_mode": "template", "host_name_template": "{hostname}-{interface_ip}-{public_ip}"}
    with mock.patch.object(mailer_mod.socket, "gethostname", return_value="host1"):
        assert render_host_name(tpl, "10.0.0.1", "1.2.3.4") == "host1-10.0.0.1-1.2.3.4"
    # 标识来源：固定名称优先，探测失败回退
    with mock.patch.object(mailer_mod, "interface_ip", return_value="10.0.0.1"), \
         mock.patch.object(mailer_mod, "public_ip", return_value=("1.2.3.4", "")):
        assert sender_info({"host_identity_source": "host_name", "host_name_mode": "fixed", "host_name_fixed": "MYHOST"}) == "MYHOST"
        assert sender_info({"host_identity_source": "public_ip"}) == "1.2.3.4"
        assert sender_info({"host_identity_source": "interface_ip"}) == "10.0.0.1"
    # 配置页预览只探测一次公网 IP，且展示与生效值一致
    with mock.patch.object(mailer_mod, "interface_ip", return_value="10.0.0.1"), \
         mock.patch.object(mailer_mod, "public_ip", return_value=("1.2.3.4", "")) as pub_probe:
        preview = host_identity_preview({"host_identity_source": "public_ip"})
        assert preview["public_ip"] == "1.2.3.4" and preview["effective"] == "1.2.3.4"
        assert pub_probe.call_count == 1, "预览只应探测一次公网 IP"
    with mock.patch.object(mailer_mod, "interface_ip", return_value="10.0.0.1"), \
         mock.patch.object(mailer_mod, "public_ip", return_value=("1.2.3.4", "")) as pub_probe:
        preview2 = host_identity_preview({
            "host_identity_source": "host_name", "host_name_mode": "template",
            "host_name_template": "{public_ip}",
        })
        assert preview2["public_ip"] == "1.2.3.4" and "1.2.3.4" in preview2["effective"]
        assert pub_probe.call_count == 1
    with mock.patch.object(mailer_mod, "interface_ip", return_value="10.0.0.1"), \
         mock.patch.object(mailer_mod, "public_ip", return_value=("", "探测失败")):
        assert sender_info({"host_identity_source": "public_ip"}) == "10.0.0.1"
    # 默认（老配置）行为：接口 IP
    with mock.patch.object(mailer_mod, "interface_ip", return_value="10.0.0.1"):
        assert sender_info({}) == "10.0.0.1"
    # 探测地址非法协议直接报错
    assert public_ip({"host_ip_check_url": "custom", "host_ip_check_url_custom": "ftp://x"})[0] == ""
    # 无效 IP 给出可读错误，而不是异常类名
    with mock.patch.object(mailer_mod.requests, "get") as fake_get:
        fake_get.return_value.text = "999.999.999.999"
        fake_get.return_value.raise_for_status = lambda: None
        ip, err = public_ip({})
        assert not ip and "无效" in err and "ValueError" not in err
    # 模板只用白名单占位符替换，不执行 !r / :格式符
    with mock.patch.object(mailer_mod.socket, "gethostname", return_value="host1"):
        weird = render_host_name(
            {"host_name_mode": "template", "host_name_template": "{hostname!r}-{interface_ip:>8}"},
            "10.0.0.1", "",
        )
        assert "!" not in weird and ">" not in weird
    cfg = dict(db.get_all_settings())
    assert cfg["host_identity_source"] == "interface_ip"
    assert cfg["host_ip_check_url"] == "ipify"
    ok, msg = send_test_mail(cfg)
    assert not ok and "配置不完整" in msg


def case_settings_schema(root: Path) -> None:
    """SETTINGS_SCHEMA 作为元数据单一来源：键覆盖完整、分组/选项合法，规范化规则正确。"""
    assert set(SETTINGS_SCHEMA) == set(db.DEFAULT_SETTINGS), "schema 与默认设置键必须一一对应"
    valid_types = {"text", "textarea", "number", "select", "checkbox", "password"}
    sections = {spec["section"] for spec in SETTINGS_SCHEMA.values()}
    assert sections <= set(SECTION_META)
    assert {key for key, spec in SETTINGS_SCHEMA.items() if spec["type"] == "checkbox"} == set(SCHEMA_CHECKBOX_KEYS)
    assert SCHEMA_CHECKBOX_KEYS == {
        "write_port", "simulate", "mail_enabled", "security_enabled", "security_alert_mail",
    }
    for key, spec in SETTINGS_SCHEMA.items():
        assert spec["label"].strip(), key
        assert spec["type"] in valid_types, key
        if spec["type"] == "number":
            assert spec["min"] <= spec["max"], key
        if spec["type"] == "select" and key != "host_ip_check_url":
            values = [item[0] for item in spec["choices"]]
            assert values and len(values) == len(set(values)), key
        if key == "host_ip_check_url":
            assert "choices" not in spec, "检测地址选项来自 IP_CHECK_SERVICES，避免两处重复维护"
        if spec["type"] == "checkbox":
            assert "help" in spec, key
    assert "fail2ban 白名单" in SECTION_META["whitelist"]["desc"]
    # 只有监测间隔属于迁出的 monitor 分区
    assert {key for key, spec in SETTINGS_SCHEMA.items() if spec["section"] == "monitor"} == {"interval_minutes"}

    warnings: list[str] = []
    defaults = db.DEFAULT_SETTINGS
    services = IP_CHECK_SERVICES
    cleaned = normalize_settings(
        {
            "fixed_ips": "  10.0.0.1\r\n10.0.0.2  ",
            "ipv6_mode": "bogus",
            "ipv6_prefix_len": " 999 ",
            "simulate": "yes",
            "write_port": "1",
            "smtp_port": "not-a-number",
            "mail_preset": "unknown",
            "smtp_password": "   ",
            "host_ip_check_url": "https://api.ipify.org",
            "unknown_key": "ignored",
        },
        defaults,
        services,
        warnings.append,
    )
    assert "unknown_key" not in cleaned
    assert cleaned["fixed_ips"] == "10.0.0.1\n10.0.0.2"
    assert cleaned["ipv6_mode"] == "exact" and cleaned["ipv6_prefix_len"] == "128"
    assert cleaned["simulate"] == "0" and cleaned["write_port"] == "1"
    assert cleaned["smtp_port"] == defaults["smtp_port"]  # 非法数字回退默认
    assert cleaned["mail_preset"] == defaults["mail_preset"]
    assert "smtp_password" not in cleaned, "空授权码不应覆盖旧值"
    assert cleaned["host_ip_check_url"] == "ipify"
    assert not warnings
    # 非法数字回退到调用方给的当前值（保持已保存配置，而非重置默认）
    kept = normalize_settings({"interval_minutes": "abc"}, {**defaults, "interval_minutes": "15"}, services)
    assert kept["interval_minutes"] == "15"
    assert normalize_settings({"interval_minutes": "99999"}, defaults, services)["interval_minutes"] == "1440"
    # 自定义 URL：合法保留，未知 URL 自动归入 custom，非法协议清空并告警
    custom = normalize_settings(
        {"host_ip_check_url": "https://example.com/ip", "host_ip_check_url_custom": ""}, defaults, services
    )
    assert custom["host_ip_check_url"] == "custom"
    assert custom["host_ip_check_url_custom"] == "https://example.com/ip"
    warnings.clear()
    bad = normalize_settings(
        {"host_ip_check_url": "custom", "host_ip_check_url_custom": "ftp://bad"}, defaults, services, warnings.append
    )
    assert bad["host_ip_check_url_custom"] == "" and len(warnings) == 1
    assert "http://" in warnings[0] and "https://" in warnings[0]
    keep_secret = normalize_settings({"smtp_password": "secret-code"}, defaults, services)
    assert keep_secret["smtp_password"] == "secret-code"
    prefix = normalize_settings({"ipv6_mode": "prefix", "ipv6_prefix_len": "64"}, defaults, services)
    assert prefix["ipv6_mode"] == "prefix" and prefix["ipv6_prefix_len"] == "64"


def case_fail2ban(root: Path) -> None:
    assert parse_ip_list("10.0.0.1\n10.0.0.1, 192.168.0.0/16") == ["10.0.0.1/32", "192.168.0.0/16"]
    ips = build_ignore_list("10.0.0.1", ["198.51.100.1", "198.51.100.1", "bad"])
    assert "127.0.0.0/8" in ips and "::1/128" in ips and "10.0.0.1/32" in ips and "198.51.100.1/32" in ips
    assert "bad" not in ips
    # IPv6 掩码模式：非 NAT6 家庭宽带需要放行整个网段，IPv4 与回环地址不受影响
    fixed = build_ignore_list("", ["198.51.100.9", "2001:db8:1:2::5"], 64)
    assert "2001:db8:1:2::/64" in fixed and "198.51.100.9/32" in fixed and "::1/128" in fixed
    assert build_ignore_list("", ["2001:db8:1:2::5"]) == ["127.0.0.0/8", "::1/128", "2001:db8:1:2::5/128"]
    assert "2001:db8:1::/56" in build_ignore_list("", ["2001:db8:1::/56"], 64)  # 不把已有网段收窄
    assert build_ignore_list("", ["2001:db8:1:2::5"], 128)[-1] == "2001:db8:1:2::5/128"
    cfg = dict(db.get_all_settings())
    cfg.update({"simulate": "1"})
    r = apply_whitelist(cfg, ["198.51.100.1", "2001:db8::1"])
    assert r["ok"] and r["reloaded"] and "2001:db8::1/128" in r["ips"]
    cfg.update({"ipv6_mode": "prefix", "ipv6_prefix_len": "64"})
    r = apply_whitelist(cfg, ["198.51.100.1", "2001:db8::1"])
    assert "2001:db8::/64" in r["ips"] and "198.51.100.1/32" in r["ips"]
    cfg["ipv6_mode"] = "exact"
    cfg["simulate"] = "0"
    cfg["jail_config_path"] = str(root / "jail.d" / "test.local")
    r = apply_whitelist(cfg, ["198.51.100.1"])
    assert r["ok"] and Path(cfg["jail_config_path"]).exists()
    # 并发写同一路径，临时文件名应互不冲突
    errors = []

    def writer(i):
        try:
            apply_whitelist(cfg, [f"10.0.{i}.1"])
        except Exception as exc:  # noqa: BLE001
            errors.append(str(exc))

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors, errors
    leftovers = list((root / "jail.d").glob("*.tmp"))
    assert not leftovers, leftovers
    # 同目录有字母序在后的同名 jail 文件时，要提示它会把 ignoreip 盖掉
    jail_dir = root / "shadow"
    jail_dir.mkdir()
    (jail_dir / "sshd.local").write_text("[sshd]\nignoreip = 198.51.100.7\n", encoding="utf-8")
    shadow_cfg = dict(cfg)
    shadow_cfg["jail_config_path"] = str(jail_dir / "dynamic-ip.local")
    r = apply_whitelist(shadow_cfg, ["198.51.100.1"])
    assert r["ok"] and "注意" in str(r["detail"]) and "sshd.local" in str(r["detail"])
    # 默认路径排在 sshd.local 之后，不会被覆盖
    shadow_cfg["jail_config_path"] = str(jail_dir / "zz-dynamic-ip.local")
    r = apply_whitelist(shadow_cfg, ["198.51.100.1"])
    assert r["ok"] and "注意" not in str(r["detail"])
    # 程序生成的旧版配置自动清理；用户手写的同名文件不能动
    assert not (jail_dir / "dynamic-ip.local").exists()
    assert (jail_dir / "sshd.local").exists()
    assert "已清理旧文件" in str(r["detail"])
    hand_dir = root / "hand"
    hand_dir.mkdir()
    (hand_dir / "dynamic-ip.local").write_text("[sshd]\nignoreip = 198.51.100.7\n", encoding="utf-8")
    hand_cfg = dict(cfg)
    hand_cfg["jail_config_path"] = str(hand_dir / "zz-dynamic-ip.local")
    r = apply_whitelist(hand_cfg, ["198.51.100.1"])
    assert r["ok"] and (hand_dir / "dynamic-ip.local").exists()
    assert db.DEFAULT_SETTINGS["jail_config_path"].endswith("zz-dynamic-ip.local")


def case_access_control(root: Path) -> None:
    """访问控制模式：模式校验、nft 规则渲染、空名单拒绝、simulate 与 Web 切换校验。"""
    from app import access_control as ac
    from app.access_control import (
        MODE_BLACKLIST,
        MODE_WHITELIST,
        apply_mode,
        current_state,
        normalize_mode,
        render_nft_table,
        split_addresses,
    )

    # 模式校验：未知值一律回退黑名单（安全侧）
    assert normalize_mode("whitelist") == MODE_WHITELIST
    assert normalize_mode(" BLACKLIST ") == MODE_BLACKLIST
    assert normalize_mode("bogus") == MODE_BLACKLIST
    assert normalize_mode(None) == MODE_BLACKLIST

    # 地址拆分：IPv4 / IPv6 分组，回环剔除，去重保序，非法值忽略
    v4, v6 = split_addresses(
        ["127.0.0.0/8", "::1/128", "198.51.100.1", "198.51.100.1", "2001:db8::/64", "bad", "10.0.0.0/8"]
    )
    assert v4 == ["198.51.100.1/32", "10.0.0.0/8"], v4
    assert v6 == ["2001:db8::/64"], v6
    assert split_addresses("") == ([], [])
    assert split_addresses(["127.0.0.1"]) == ([], [])  # 只有回环视为空

    # 规则渲染：iif lo 放行、v4/v6 set、dport drop、优先级 -100，纯函数不碰系统
    script = render_nft_table(["198.51.100.1/32"], ["2001:db8::/64"], "12200")
    assert "add table inet dim_whitelist" in script
    assert "flush table inet dim_whitelist" in script
    assert "type filter hook input priority -100; policy accept" in script
    assert 'iif "lo" accept' in script
    assert "198.51.100.1/32" in script and "2001:db8::/64" in script
    assert "tcp dport 12200 ip saddr @allowed_v4 accept" in script
    assert "tcp dport 12200 ip6 saddr @allowed_v6 accept" in script
    assert "tcp dport 12200 drop" in script
    assert "add element" in script
    # 空 set 不渲染 add element，但 drop 规则仍在
    script_empty = render_nft_table([], [], "22")
    assert "add element" not in script_empty and "tcp dport 22 drop" in script_empty
    for bad_port in ("", "abc", "0", "70000"):
        try:
            render_nft_table([], [], bad_port)
            raise AssertionError(f"非法端口应报错: {bad_port}")
        except ValueError:
            pass

    # 端口解析：优先设置项，留空走探测（mock 掉避免依赖本机 sshd）
    assert ac.resolve_port({"ssh_port": "12200"}) == ("12200", "设置项 ssh_port")
    with mock.patch.object(ac, "detect_sshd_port", return_value=("2222", "mock")):
        assert ac.resolve_port({"ssh_port": ""})[0] == "2222"

    # 黑名单模式：simulate 不执行任何命令
    with mock.patch.object(ac, "_run_nft", return_value=(True, "")) as run:
        r = apply_mode({"access_mode": MODE_BLACKLIST, "simulate": "1"}, ["198.51.100.1"])
        assert r["ok"] and r["mode"] == MODE_BLACKLIST
        run.assert_not_called()
    # 黑名单模式：表不存在时视为成功，不删表
    with mock.patch.object(ac, "_table_exists", return_value=False), mock.patch.object(
        ac, "_run_nft", return_value=(True, "")
    ) as run:
        r = apply_mode({"access_mode": MODE_BLACKLIST, "simulate": "0"}, ["198.51.100.1"])
        assert r["ok"] and not r["applied"]
        run.assert_not_called()
    # 黑名单模式：表存在则删除
    with mock.patch.object(ac, "_table_exists", return_value=True), mock.patch.object(
        ac, "_run_nft", return_value=(True, "ok")
    ) as run:
        r = apply_mode({"access_mode": MODE_BLACKLIST, "simulate": "0"}, ["198.51.100.1"])
        assert r["ok"] and r["applied"] and "删除" in str(r["detail"])
        assert run.call_args[0][0][:2] == ["delete", "table"]

    # 白名单模式：simulate 生成规则但不执行 nft
    with mock.patch.object(ac, "_run_nft", return_value=(True, "")) as run:
        r = apply_mode(
            {"access_mode": MODE_WHITELIST, "simulate": "1", "ssh_port": "12200"},
            ["198.51.100.1", "2001:db8::1"],
        )
        assert r["ok"] and r["simulated"] and not r["applied"]
        assert r["v4_count"] == 1 and r["v6_count"] == 1 and r["port"] == "12200"
        run.assert_not_called()
    # 白名单模式：只有回环（视为空名单）必须拒绝，防止锁死
    with mock.patch.object(ac, "_run_nft", return_value=(True, "")):
        r = apply_mode(
            {"access_mode": MODE_WHITELIST, "simulate": "0", "ssh_port": "12200"},
            ["127.0.0.1", "::1"],
        )
        assert not r["ok"] and "拒绝" in str(r["detail"])
        r = apply_mode(
            {"access_mode": MODE_WHITELIST, "simulate": "0", "ssh_port": "12200"},
            [],
        )
        assert not r["ok"] and "空" in str(r["detail"])
    # 白名单模式：端口无法确定时拒绝
    with mock.patch.object(ac, "resolve_port", return_value=("", "")):
        r = apply_mode(
            {"access_mode": MODE_WHITELIST, "simulate": "0"}, ["198.51.100.1"]
        )
        assert not r["ok"] and "端口" in str(r["detail"])
    # 白名单模式：真实应用走 nft -c 校验后 nft -f 加载
    with mock.patch.object(ac, "_nft_binary", return_value="/usr/sbin/nft"), mock.patch.object(
        ac, "_run_nft", side_effect=[(True, "check ok"), (True, "load ok")]
    ) as run:
        r = apply_mode(
            {"access_mode": MODE_WHITELIST, "simulate": "0", "ssh_port": "12200"},
            ["198.51.100.1"],
        )
        assert r["ok"] and r["applied"]
        assert run.call_count == 2
        assert run.call_args_list[0][0][0][:2] == ["-c", "-f"]
        assert run.call_args_list[1][0][0][:1] == ["-f"]

    # current_state：表存在时解析 set 元素数量
    listing = """table inet dim_whitelist {
    set allowed_v4 {
        type ipv4_addr
        elements = { 198.51.100.1, 10.0.0.0/8 }
    }
    set allowed_v6 {
        type ipv6_addr
        elements = { 2001:db8::/64 }
    }
}
"""
    with mock.patch.object(ac, "_nft_binary", return_value="/usr/sbin/nft"), mock.patch.object(
        ac, "_run_nft", return_value=(True, listing)
    ):
        state = current_state()
        assert state["installed"] and state["v4_count"] == 2 and state["v6_count"] == 1
    with mock.patch.object(ac, "_nft_binary", return_value=""), mock.patch.object(
        ac, "_run_nft", return_value=(False, "no table")
    ):
        state = current_state()
        assert not state["installed"]

    # schema 与默认值：access_mode 在白名单分区、默认黑名单、选项合法
    assert db.DEFAULT_SETTINGS["access_mode"] == MODE_BLACKLIST
    assert SETTINGS_SCHEMA["access_mode"]["section"] == "whitelist"
    assert [c[0] for c in SETTINGS_SCHEMA["access_mode"]["choices"]] == [MODE_BLACKLIST, MODE_WHITELIST]
    assert db.get_setting("access_mode") == MODE_BLACKLIST  # init_db 已补齐新键


def case_ipv6_probe(root: Path) -> None:
    from app import probe

    has_route = mock.patch.object(probe, "_has_ipv6_route", return_value=True)
    with has_route, mock.patch.object(probe, "_fetch", return_value="2001:db8:9:8::7\n"):
        assert probe.detect_public_ipv6() == ("2001:db8:9:8::7", "")
        ips, note = probe.resolve_ipv6_source({"ipv6_mode": "probe"}, ["198.51.100.1", "2001:db8:1:2::5"])
        assert ips == ["198.51.100.1", "2001:db8:9:8::7"] and "公网探测" in note
        ips, note = probe.resolve_ipv6_source({"ipv6_mode": "exact"}, ["2001:db8:1:2::5"])
        assert ips == ["2001:db8:1:2::5"] and not note
    with mock.patch.object(probe, "_has_ipv6_route", return_value=True), \
         mock.patch.object(probe, "_fetch", side_effect=OSError("no ipv6")):
        assert probe.detect_public_ipv6()[0] == ""
        ips, note = probe.resolve_ipv6_source({"ipv6_mode": "probe"}, ["2001:db8:1:2::5"])
        assert ips == ["2001:db8:1:2::5"] and "失败" in note
    with mock.patch.object(probe, "_has_ipv6_route", return_value=True), \
         mock.patch.object(probe, "_fetch", return_value="198.51.100.7"):
        addr, error = probe.detect_public_ipv6()
        assert not addr and "不是 IPv6" in error
    # 服务器只有链路本地地址时不发请求，直接给一句明确的原因
    with mock.patch.object(probe, "_has_ipv6_route", return_value=False), \
         mock.patch.object(probe, "_fetch", side_effect=AssertionError("不该发请求")):
        addr, error = probe.detect_public_ipv6()
        assert not addr and "没有可用的 IPv6 出口" in error
        ips, note = probe.resolve_ipv6_source({"ipv6_mode": "probe"}, ["2001:db8:1:2::5"])
        assert ips == ["2001:db8:1:2::5"] and "没有可用的 IPv6 出口" in note
    # 异常要压成短句，不能把 urllib3 的整段报错甩到页面上
    assert probe._short_error(OSError("[Errno 101] Network is unreachable")) == "本机没有可用的 IPv6 出口"
    assert probe._short_error(OSError("HTTPSConnectionPool: Read timed out")) == "连接超时"
    assert "urllib3" not in probe._short_error(OSError("x"))


def case_web_flow(root: Path) -> None:
    """页面流程回归：登录落总览、导航与抽屉、就近校验、筛选、设置规范化、密码与日志。"""
    from app.web import app

    jail_path = str(root / "jail.d" / "zz-dynamic-ip.local")
    db.set_settings({"simulate": "1", "jail_config_path": jail_path})
    app.config["TESTING"] = True
    client = app.test_client()

    def csrf():
        with client.session_transaction() as session:
            return session.get("csrf_token", "")

    assert client.get("/").headers["Location"].endswith("/setup")
    client.get("/setup")
    assert client.post(
        "/setup",
        data={"csrf_token": csrf(), "username": "admin", "password": "Pass12345", "confirm": "Pass12345"},
    ).status_code == 302
    client.get("/login")
    r = client.post(
        "/login", data={"csrf_token": csrf(), "username": "admin", "password": "Pass12345"}
    )
    assert r.headers["Location"].endswith("/overview")
    assert client.get("/").headers["Location"].endswith("/overview")

    # 空状态的总览与引导
    overview = client.get("/overview").get_data(as_text=True)
    assert "开始配置你的第一个监测目标" in overview and "当前生效白名单" in overview
    for path, keyword in (
        ("/overview", "运行状态"),
        ("/targets", "监测目标"),
        ("/accounts", "托管平台账号"),
        ("/settings", "fail2ban 白名单"),
        ("/logs", "运行日志"),
        ("/account/password", "修改管理员密码"),
    ):
        r = client.get(path)
        assert r.status_code == 200 and keyword in r.get_data(as_text=True), path
    assert "还没有监测目标" in client.get("/targets").get_data(as_text=True)
    assert "还没有平台账号" in client.get("/accounts").get_data(as_text=True)
    targets_html = client.get("/targets").get_data(as_text=True)
    assert 'class="nav-item active" href="/targets"' in targets_html
    assert 'href="/accounts"' in targets_html and "托管平台账号" in targets_html

    # 添加目标、账号与托管平台目标
    client.post(
        "/target/save",
        data={"csrf_token": csrf(), "label": "家", "source": "dns", "host": "h.example.com", "record_type": "A"},
    )
    assert len(db.list_targets()) == 1
    client.post(
        "/account/save",
        data={"csrf_token": csrf(), "provider": "cloudflare", "label": "CF", "api_token": "tok"},
    )
    aid = db.list_accounts()[0]["id"]
    client.post(
        "/target/save",
        data={"csrf_token": csrf(), "label": "平台目标", "source": "provider", "host": "p.example.com",
              "record_type": "A", "account_id": aid, "zone": "z"},
    )
    assert len(db.list_targets()) == 2
    overview = client.get("/overview").get_data(as_text=True)
    assert "家" in overview and "平台目标" in overview and "CF" in overview

    # 列表筛选与空结果状态
    filtered = client.get("/targets?q=not-exist").get_data(as_text=True)
    assert "没有匹配的监测目标" in filtered and "重置筛选" in filtered
    dns_only = client.get("/targets?source=dns&status=enabled").get_data(as_text=True)
    assert "家" in dns_only and "平台目标" not in dns_only
    disabled = client.get("/targets?status=disabled").get_data(as_text=True)
    assert "没有匹配的监测目标" in disabled
    acc_filtered = client.get("/accounts?provider=dnspod").get_data(as_text=True)
    assert "没有匹配的平台账号" in acc_filtered
    # 已停用目标的旧错误不应让总览顶部显示异常
    db.update_target_state(2, checked_at="2026-12-17 00:00:00", error="停用目标旧错误")
    db.set_target_enabled(2, False)
    overview = client.get("/overview").get_data(as_text=True)
    assert "监测运行正常" in overview and "最近解析失败" not in overview
    db.set_target_enabled(2, True)
    db.update_target_state(2, error="")

    # 右侧抽屉：打开时带表单、单一保存按钮与未保存提醒；关闭时不渲染
    edit_html = client.get("/targets?edit=1").get_data(as_text=True)
    assert '<aside class="drawer"' in edit_html and 'value="h.example.com"' in edit_html
    for path, form_id, needle in (
        ("/settings", "settings-form", None),
        ("/targets?new=1", "target-form", "添加监测目标"),
        ("/accounts?new=1", "account-form", "添加平台账号"),
    ):
        html = client.get(path).get_data(as_text=True)
        assert html.count(f'<button type="submit" form="{form_id}"') == 1, path
        assert "save-bar" in html and 'id="save-state"' in html, path
        assert "unsaved-dialog" in html and "data-unsaved" in html, path
        if needle:
            assert needle in html, path
    assert '<aside class="drawer"' not in client.get("/targets").get_data(as_text=True)
    assert '<aside class="drawer"' not in client.get("/accounts").get_data(as_text=True)
    acc_new_html = client.get("/accounts?new=1").get_data(as_text=True)
    assert acc_new_html.count('class="provider-fields"') == len(PROVIDERS)
    assert 'id="f-cloudflare-api_token"' in acc_new_html
    assert 'name="provider"' in acc_new_html

    # 校验失败时就近提示并保留抽屉与草稿，不落库
    bad = client.post("/target/save", data={"csrf_token": csrf(), "source": "dns", "host": "bad host", "record_type": "A"})
    assert bad.status_code == 200
    bad_html = bad.get_data(as_text=True)
    assert '<aside class="drawer"' in bad_html and 'class="alert err"' in bad_html and 'value="bad host"' in bad_html
    assert len(db.list_targets()) == 2
    bad_acc = client.post(
        "/account/save", data={"csrf_token": csrf(), "provider": "cloudflare", "label": "空账号", "api_token": ""}
    )
    assert bad_acc.status_code == 200
    assert "至少填写一项凭据" in bad_acc.get_data(as_text=True) and '<aside class="drawer"' in bad_acc.get_data(as_text=True)
    assert len(db.list_accounts()) == 1

    # 只提交部分设置时，未提交项保留
    db.set_settings({"smtp_host": "smtp.qq.com", "fixed_ips": "10.0.0.9"})
    client.post("/settings", data={"csrf_token": csrf(), "fixed_ips": "10.0.0.8"})
    assert db.get_setting("fixed_ips") == "10.0.0.8"
    assert db.get_setting("smtp_host") == "smtp.qq.com"
    assert client.post("/target/save", data={"label": "no-csrf"}).status_code == 400

    # IPv6 白名单方式：非法值回落到 exact，掩码长度收敛到 1..128
    client.post(
        "/settings",
        data={"csrf_token": csrf(), "ipv6_mode": "bogus", "ipv6_prefix_len": "999"},
    )
    assert db.get_setting("ipv6_mode") == "exact" and db.get_setting("ipv6_prefix_len") == "128"
    from app import web as web_module

    with mock.patch.object(web_module, "detect_public_ipv6", return_value=("2001:db8::9", "")):
        assert client.get("/probe/ipv6").status_code == 302  # 独立请求，不提交设置
    assert db.get_setting("ipv6_mode") == "exact"

    # 设置页：访问控制卡在顶部 + 两个功能分区；监测间隔迁至监测页、密码迁至用户菜单
    html = client.get("/settings").get_data(as_text=True)
    assert 'id="sec-access"' in html and 'id="sec-whitelist"' in html and 'id="sec-mail"' in html
    assert html.count('class="section-num"') == 3
    assert 'name="access_mode"' in html and "nftables 白名单表" in html
    assert 'name="interval_minutes"' not in html and 'name="current_password"' not in html
    assert "监测间隔在「监测」页工具条调整" in html
    assert "高级设置（jail 名称、配置文件路径与模拟模式）" in html
    assert 'name="smtp_password" value=""' in html and 'id="mail-test-form"' in html
    assert "formaction" not in html  # 回车只提交设置表单，不会误发测试邮件
    settings_html = client.get("/targets").get_data(as_text=True)
    assert "监测间隔" in settings_html and 'name="interval_minutes"' in settings_html

    # 授权码不回显，留空表示保留原值
    db.set_settings({"smtp_password": "keep-me"})
    client.post("/settings", data={"csrf_token": csrf(), "smtp_password": ""})
    assert db.get_setting("smtp_password") == "keep-me"
    client.post("/settings", data={"csrf_token": csrf(), "smtp_password": "new-code"})
    assert db.get_setting("smtp_password") == "new-code"

    # 检测地址兼容：URL 自动归一为内置键；自定义地址非法协议清空并提示
    client.post("/settings", data={"csrf_token": csrf(), "host_ip_check_url": "https://api.ipify.org"})
    assert db.get_setting("host_ip_check_url") == "ipify"
    warn_resp = client.post(
        "/settings",
        data={"csrf_token": csrf(), "host_ip_check_url": "custom", "host_ip_check_url_custom": "ftp://bad"},
        follow_redirects=True,
    )
    assert "自定义检测地址需以 http:// 或 https:// 开头" in warn_resp.get_data(as_text=True)
    assert db.get_setting("host_ip_check_url_custom") == "" and db.get_setting("host_ip_check_url") == "custom"
    client.post(
        "/settings",
        data={"csrf_token": csrf(), "host_ip_check_url": "ipify", "host_ip_check_url_custom": ""},
    )
    assert db.get_setting("host_ip_check_url") == "ipify"

    # 完整设置表单：未勾选复选框显式置 0；按临时绝对路径写入 jail 配置并带 port
    full = {
        "csrf_token": csrf(), "_settings_form": "1",
        "fixed_ips": "10.0.0.8", "ipv6_mode": "prefix", "ipv6_prefix_len": "64",
        "ssh_port": "12200", "write_port": "1",
        "jail_name": "sshd", "fail2ban_client": "fail2ban-client", "jail_config_path": jail_path,
        "mail_enabled": "1", "mail_preset": "qq", "smtp_host": "smtp.qq.com", "smtp_port": "465",
        "smtp_ssl": "1", "smtp_user": "sender@example.com",
        "mail_to": "recv@example.com",
        "host_identity_source": "host_name", "host_ip_check_url": "ipify",
        "host_ip_check_url_custom": "", "host_name_mode": "fixed", "host_name_fixed": "S1",
        "host_name_template": "{hostname} ({interface_ip})",
        # 故意不提交 simulate，验证完整表单会把未勾选复选框置 0
    }
    r = client.post("/settings", data=full)
    assert r.status_code == 302
    assert db.get_setting("simulate") == "0" and db.get_setting("write_port") == "1"
    assert db.get_setting("ssh_port") == "12200" and Path(jail_path).exists()
    jail_text = Path(jail_path).read_text(encoding="utf-8")
    assert "port = 12200" in jail_text and "ignoreip = " in jail_text
    assert db.get_setting("smtp_password") == "new-code"

    # 顶栏立即监测：模拟执行并按 _next 返回原页
    with mock.patch.object(
        web_module, "run_once",
        return_value={"status": "changed", "changes": [], "message": "2 个地址", "whitelist": {"detail": "模拟模式"}},
    ):
        r = client.post("/check", data={"csrf_token": csrf(), "_next": "/overview"})
    assert r.headers["Location"].endswith("/overview")

    # 监测间隔从监测页工具条更新；非法值保持当前值，越界收敛
    r = client.post("/monitor/interval", data={"csrf_token": csrf(), "interval_minutes": "15", "_next": "/targets"})
    assert r.status_code == 302 and db.get_setting("interval_minutes") == "15"
    client.post("/monitor/interval", data={"csrf_token": csrf(), "interval_minutes": "not-a-number"})
    assert db.get_setting("interval_minutes") == "15"
    client.post("/monitor/interval", data={"csrf_token": csrf(), "interval_minutes": "99999"})
    assert db.get_setting("interval_minutes") == "1440"

    # 弹窗点「立即保存」后按原目标地址跳转，站外地址一律忽略
    r = client.post("/settings", data={"csrf_token": csrf(), "_next": "/logs"})
    assert r.headers["Location"].endswith("/logs")
    r = client.post("/settings", data={"csrf_token": csrf(), "_next": "//evil.example"})
    assert r.headers["Location"].endswith("/settings")

    # 访问控制：切白名单但白名单为空时拒绝切换并回退，防止锁死 SSH
    db.set_settings({"fixed_ips": "", "access_mode": "blacklist", "simulate": "1"})
    from app import web as web_module

    with mock.patch.object(web_module, "apply_mode", return_value={"ok": True, "detail": "mock"}) as am:
        r = client.post(
            "/settings",
            data={"csrf_token": csrf(), "access_mode": "whitelist"},
            follow_redirects=True,
        )
        assert "拒绝切换到白名单模式" in r.get_data(as_text=True)
        assert db.get_setting("access_mode") == "blacklist"
        assert am.called
    # 白名单非空时允许切换（模拟模式下不碰系统）
    db.set_settings({"fixed_ips": "198.51.100.8", "access_mode": "blacklist"})
    with mock.patch.object(web_module, "apply_mode", return_value={"ok": True, "detail": "mock"}) as am:
        client.post("/settings", data={"csrf_token": csrf(), "access_mode": "whitelist"})
        assert db.get_setting("access_mode") == "whitelist"
        assert am.called
    db.set_settings({"access_mode": "blacklist", "fixed_ips": ""})

    # 用户菜单里的修改密码页面
    overview = client.get("/overview").get_data(as_text=True)
    assert "修改密码" in overview and url_for_password_ok(overview)
    phtml = client.get("/account/password").get_data(as_text=True)
    assert "修改管理员密码" in phtml and 'name="current_password"' in phtml
    r = client.post(
        "/password",
        data={"csrf_token": csrf(), "current_password": "wrong", "new_password": "NewPass1234", "confirm": "NewPass1234"},
        follow_redirects=True,
    )
    assert "当前密码错误" in r.get_data(as_text=True)
    r = client.post(
        "/password",
        data={"csrf_token": csrf(), "current_password": "Pass12345", "new_password": "NewPass1234", "confirm": "NewPass1234"},
        follow_redirects=True,
    )
    assert "管理员密码已更新" in r.get_data(as_text=True)
    assert db.verify_admin("admin", "NewPass1234")

    # 日志页：保留原内容与导出/危险操作菜单，清空走后端 POST 并保留 _next
    logs_html = client.get("/logs").get_data(as_text=True)
    assert "上限 10000" in logs_html and "清空全部日志" in logs_html
    assert 'class="dropdown danger-menu"' in logs_html
    assert "事件分析" in logs_html and "每日趋势" in logs_html
    r = client.post("/logs/clear", data={"csrf_token": csrf(), "action": "clear", "_next": "/logs?days=30"})
    assert r.headers["Location"].endswith("/logs?days=30")


def url_for_password_ok(html: str) -> bool:
    """用户菜单中确实有修改密码入口链接。"""
    return 'href="/account/password"' in html


def case_monitor(root: Path) -> None:
    db.set_settings({"simulate": "1", "mail_enabled": "0", "fixed_ips": "192.0.2.1", "security_enabled": "0"})
    db.save_target({"source": "dns", "host": "a.example.com", "record_type": "A", "label": "A"})
    db.save_target({"source": "dns", "host": "b.example.com", "record_type": "AAAA", "label": "AAAA"})
    aid, _ = db.save_account("cloudflare", "CF", {"api_token": "x"})
    db.save_target(
        {"source": "provider", "host": "c.example.com", "record_type": "A", "account_id": aid, "zone": "z", "label": "P"}
    )

    def fake_resolve(host, record_type="A", dns_server=""):
        return {
            "a.example.com": ResolveResult(ips=["203.0.113.1"]),
            "b.example.com": ResolveResult(ips=["2001:db8::1"]),
        }.get(host, ResolveResult(error="unknown"))

    def fake_provider(account, target):
        return ResolveResult(ips=["198.51.100.1"])

    with mock.patch.object(monitor, "resolve_dns", side_effect=fake_resolve), \
         mock.patch.object(monitor.dns_providers, "resolve_provider", side_effect=fake_provider):
        r = monitor.run_once()
        assert r["status"] == "changed" and len(r["changes"]) == 3
        assert set(r["ips"]) == {"203.0.113.1", "2001:db8::1", "198.51.100.1"}
        assert db.get_state("last_run_at"), "监测心跳 last_run_at 必须写入"
        before = len(db.get_logs(1000))
        r2 = monitor.run_once()
        assert r2["status"] == "unchanged" and len(db.get_logs(1000)) == before
        assert db.get_state("last_run_at"), "未变化路径也应刷新心跳"
    # 白名单失败不推进状态
    with mock.patch.object(monitor, "resolve_dns", return_value=ResolveResult(ips=["203.0.113.2"])), \
         mock.patch.object(monitor, "apply_whitelist",
                           return_value={"ok": False, "reloaded": False, "detail": "fail", "ips": []}):
        assert monitor.run_once()["status"] == "error"
    assert db.get_target(1)["ips"] == ["203.0.113.1"]
    # IPv6 掩码模式：白名单里写入的是网段
    db.set_settings({"ipv6_mode": "prefix", "ipv6_prefix_len": "64"})
    with mock.patch.object(monitor, "resolve_dns", return_value=ResolveResult(ips=["2001:db8:1:2::5"])):
        r = monitor.run_once(force=True)
    assert any(str(ip).endswith("/64") for ip in r["whitelist"]["ips"]), r["whitelist"]
    # 模拟模式记下的白名单不能当成已生效：关掉模拟后即使 IP 没变也要真正写文件
    jail = root / "jail.d" / "zz-dynamic-ip.local"
    db.set_settings({"simulate": "1", "ipv6_mode": "exact", "jail_config_path": str(jail)})
    with mock.patch.object(monitor, "resolve_dns", side_effect=fake_resolve), \
         mock.patch.object(monitor.dns_providers, "resolve_provider", side_effect=fake_provider):
        monitor.run_once()
        assert not jail.exists()
        db.set_settings({"simulate": "0"})
        r = monitor.run_once()
    assert jail.exists() and "模拟模式" not in str(r["whitelist"]["detail"]), r["whitelist"]


def case_log_limit(root: Path) -> None:
    """日志上限 10000：旧触发器要能被升级，超量历史要能被裁掉。"""
    assert db.LOG_KEEP == 10000
    with db.get_conn() as conn:
        conn.execute("DROP TRIGGER IF EXISTS trg_logs_limit")
        conn.executemany(
            "INSERT INTO logs(ts, level, message) VALUES (?, ?, ?)",
            [("2026-01-01 00:00:00", "INFO", "bulk")] * (db.LOG_KEEP + 50),
        )
    assert len(db.get_logs(db.LOG_KEEP * 2)) == db.LOG_KEEP + 50
    db.init_db()  # 重建触发器并把超量部分裁掉
    assert len(db.get_logs(db.LOG_KEEP * 2)) == db.LOG_KEEP
    db.add_log("INFO", "after")
    assert len(db.get_logs(db.LOG_KEEP * 2)) == db.LOG_KEEP


def case_log_analysis(root: Path) -> None:
    """日志查询、筛选、分页、统计聚类与 CSV 导出。"""
    from app import web as web_module

    db.clear_logs()
    for i in range(60):
        db.add_log("INFO", f"监测目标 wifi-{i} IP 变化：203.0.113.{i} → 203.0.113.{i + 1}")
    db.add_log("ERROR", "[wifi] 解析失败：DNS server 超时")
    db.add_log("ERROR", "[home] 解析失败：DNS server 超时")
    db.add_log("WARNING", "fail2ban 白名单：reload 失败")

    stats = db.log_stats(7)
    assert stats["scope_total"] == 63, stats["scope_total"]
    assert stats["by_level"] == {"ERROR": 2, "WARNING": 1, "INFO": 60}, stats["by_level"]
    assert stats["ip_count"] == 60 and len(stats["ip_events"]) == 20
    # 同一条错误归到一类：目标名与 IP 都被抹平
    parse_event = [e for e in stats["events"] if e["category"] == "解析失败"]
    assert parse_event and parse_event[0]["count"] == 2, stats["events"]
    assert "<ip>" not in parse_event[0]["pattern"] or "解析失败" in parse_event[0]["pattern"]
    assert "wifi" not in parse_event[0]["pattern"] and "[*]" in parse_event[0]["pattern"]
    assert stats["max_daily"] >= 63

    # 归一化细节：量纲数字要抹平，词内数字（fail2ban）不能被拆开
    assert db.normalize_log_message("[a] 解析失败：timeout 5s") == db.normalize_log_message(
        "[b] 解析失败：timeout 3s"
    )
    assert "fail2ban" in db.normalize_log_message("fail2ban 白名单：reload 失败")
    assert "<ip>" in db.normalize_log_message("DNS server 192.0.2.53 超时")
    assert "sha256" in db.normalize_log_message("sha256 校验失败")

    # 级别 / 关键字筛选与分页
    assert db.query_logs(level="ERROR")["total"] == 2
    assert db.query_logs(keyword="wifi-7 IP")["total"] == 1
    assert db.query_logs(keyword="%")["total"] == 0, "LIKE 通配符必须转义"
    paged = db.query_logs(per_page=20, page=2)
    assert paged["total"] == 63 and paged["pages"] == 4 and len(paged["rows"]) == 20

    # CSV：带 BOM、表头正确、公式型内容被中和
    db.add_log("INFO", "=HYPERLINK(1)")
    csv_text = db.logs_csv(level="INFO")
    assert csv_text.startswith("\ufeff") and "时间,级别,内容" in csv_text
    assert "'=HYPERLINK(1)" in csv_text

    client = web_module.app.test_client()
    db.create_admin("admin", "log-test-123")
    with client.session_transaction() as sess:
        sess["logged_in"] = True
        sess["csrf_token"] = "t"
    html = client.get("/logs?level=ERROR&days=7&page=1").get_data(as_text=True)
    assert "事件分析" in html and "每日趋势" in html and "<svg" in html
    assert 'value="ERROR" selected' in html
    assert "导出 CSV" in html
    resp = client.get("/logs/export?level=ERROR&days=7")
    assert resp.status_code == 200 and "attachment" in resp.headers["Content-Disposition"]
    # 清空走独立 POST 路由，GET /logs 只读
    assert client.get("/logs").status_code == 200
    assert client.post("/logs/clear", data={"csrf_token": "t", "action": "clear"}).status_code == 302
    assert db.get_logs(10) == [] or db.get_logs(10)[0]["message"] == "运行日志已被手动清空"


def case_security(root: Path) -> None:
    """登录安全监测：日志解析、分类规则、增量采集、统计查询、告警邮件与页面路由。"""
    from datetime import datetime

    from app import security as sec
    from app import web as web_module

    now = datetime(2026, 12, 19, 15, 0, 0)

    # ---- 日志解析 ----
    ev = sec.parse_auth_line(
        "Dec 19 14:00:00 srv sshd[123]: Accepted publickey for root from 203.0.113.10 port 51234 ssh2: RSA SHA256:x",
        now,
    )
    assert ev and ev["ts"] == "2026-12-19 14:00:00" and ev["source"] == "ssh"
    assert ev["event_type"] == "success" and ev["username"] == "root" and ev["ip"] == "203.0.113.10" and ev["port"] == 51234
    ev = sec.parse_auth_line(
        "2026-12-19T14:01:02.123456+08:00 srv sshd[9]: Failed password for invalid user admin from 2001:db8::5 port 2222 ssh2",
        now,
    )
    assert ev["ts"] == "2026-12-19 14:01:02" and ev["event_type"] == "failure"
    assert ev["is_invalid"] == 1 and ev["username"] == "admin" and ev["ip"] == "2001:db8::5"
    ev = sec.parse_auth_line("Dec 19 14:03:00 srv sshd[9]: Failed password for root from 198.51.100.8 port 22 ssh2", now)
    assert ev["is_invalid"] == 0 and ev["username"] == "root" and ev["event_type"] == "failure"
    assert sec.parse_auth_line("Dec 19 14:03:00 srv sshd[9]: Connection closed by 198.51.100.8 port 22", now) is None
    assert sec.parse_auth_line("garbage line", now) is None
    # 无年份 syslog 跨年：1 月 1 日看到 12 月 31 日应归到上一年
    ev = sec.parse_auth_line(
        "Dec 31 23:59:00 srv sshd[9]: Accepted password for root from 203.0.113.1 port 22 ssh2",
        datetime(2027, 1, 1, 0, 5, 0),
    )
    assert ev["ts"] == "2026-12-31 23:59:00"
    # fail2ban：只收 Ban，忽略 Unban/Found
    f2b = sec.parse_fail2ban_line(
        "2026-12-19 14:05:00,123 fail2ban.actions        [1234]: NOTICE  [sshd] Ban 198.51.100.9", now
    )
    assert f2b and f2b["ts"] == "2026-12-19 14:05:00" and f2b["event_type"] == "ban"
    assert f2b["ip"] == "198.51.100.9" and f2b["detail"] == "fail2ban 封禁（sshd）"
    assert sec.parse_fail2ban_line(
        "2026-12-19 14:06:00,123 fail2ban.actions [1]: NOTICE  [sshd] Unban 198.51.100.9", now
    ) is None
    assert sec.parse_fail2ban_line(
        "2026-12-19 14:07:00,123 fail2ban.actions [1]: NOTICE  [sshd] Restore Ban 198.51.100.9", now
    ) is None

    # ---- 分类规则 ----
    db.set_settings({"security_trusted_ips": "203.0.113.0/24", "security_alert_mail": "0"})

    def add(ts, source, etype, username="", ip="", detail="", invalid=0):
        nets = sec.trusted_networks(db.get_all_settings())
        with db.get_conn() as conn:
            return sec._ingest_one(
                conn,
                {"ts": ts, "source": source, "event_type": etype, "username": username, "ip": ip,
                 "port": 0, "is_invalid": invalid, "detail": detail},
                nets, ts,
            )

    first = add("2026-12-19 10:00:00", "ssh", "failure", "root", "198.51.100.20", "SSH password 失败")
    assert first["severity"] == "abnormal" and first["reason"] == "登录认证失败"
    assert add("2026-12-19 10:00:00", "ssh", "failure", "root", "198.51.100.20", "SSH password 失败") is None  # 去重
    last = first
    for minute in range(1, 5):
        last = add(f"2026-12-19 10:0{minute}:00", "ssh", "failure", "root", "198.51.100.20", "SSH password 失败")
    # 窗口内第 5 次失败达到暴力破解阈值，前面事件保持原分类（入库时判定）
    assert last["severity"] == "malicious" and "暴力破解" in last["reason"]

    # 无效用户名枚举：3 次触发恶意
    third = None
    for index in range(3):
        third = add(f"2026-12-19 10:2{index}:00", "ssh", "failure", f"baduser{index}", "198.51.100.21",
                    "SSH 无效用户失败", invalid=1)
    assert third["severity"] == "malicious" and "账号枚举" in third["reason"]

    # 密码喷洒：同一 IP 3 个不同用户名
    spray = None
    for index in range(3):
        spray = add(f"2026-12-19 10:3{index}:00", "ssh", "failure", f"user{index}", "198.51.100.22", "SSH password 失败")
    assert spray["severity"] == "malicious" and ("密码喷洒" in spray["reason"] or "暴力破解" in spray["reason"])

    trusted = add("2026-12-19 11:00:00", "ssh", "success", "root", "203.0.113.5", "SSH publickey 成功")
    assert trusted["severity"] == "normal" and "可信来源" in trusted["reason"]
    untrusted = add("2026-12-19 11:01:00", "ssh", "success", "root", "192.0.2.77", "SSH password 成功")
    assert untrusted["severity"] == "abnormal" and "非可信来源" in untrusted["reason"]
    # fail2ban 当前白名单地址也算可信来源
    db.set_state("current_ignore", "127.0.0.1/8 192.0.2.0/24")
    trusted2 = add("2026-12-19 11:02:00", "ssh", "success", "root", "192.0.2.80", "SSH publickey 成功")
    assert trusted2["severity"] == "normal"
    db.set_state("current_ignore", "")
    # 失败 3 次后登录成功 → 恶意
    for minute in range(3):
        add(f"2026-12-19 11:1{minute}:00", "ssh", "failure", "root", "198.51.100.30", "SSH password 失败")
    hijack = add("2026-12-19 11:14:00", "ssh", "success", "root", "198.51.100.30", "SSH password 成功")
    assert hijack["severity"] == "malicious" and "爆破成功" in hijack["reason"]
    ban = add("2026-12-19 11:20:00", "fail2ban", "ban", "", "198.51.100.31", "fail2ban 封禁（sshd）")
    assert ban["severity"] == "malicious" and "封禁" in ban["reason"]

    # ---- 增量采集 ----
    auth_file = root / "auth.log"
    f2b_file = root / "fail2ban.log"
    auth_file.write_text(
        "Dec 19 14:10:00 srv sshd[1]: Accepted publickey for root from 203.0.113.5 port 50000 ssh2: RSA x\n"
        "Dec 19 14:11:00 srv sshd[1]: Failed password for root from 198.51.100.50 port 40000 ssh2\n"
        "Dec 19 14:12:00 srv sshd[1]: Connection closed by 198.51.100.50 port 40000\n",
        encoding="utf-8",
    )
    f2b_file.write_text(
        "2026-12-19 14:13:00,123 fail2ban.actions        [99]: NOTICE  [sshd] Ban 198.51.100.51\n",
        encoding="utf-8",
    )
    db.set_settings({
        "security_auth_log": str(auth_file),
        "security_fail2ban_log": str(f2b_file),
        "security_trusted_ips": "203.0.113.0/24",
        "security_alert_mail": "0",
    })
    settings = db.get_all_settings()
    first_collect = sec.collect(settings, now=now)
    assert first_collect["new"] == 3 and len(first_collect["files"]) == 2
    assert sec.collect(settings, now=now)["new"] == 0, "游标生效，重复采集不应产生新事件"
    with auth_file.open("a", encoding="utf-8") as handle:
        handle.write("Dec 19 14:59:00 srv sshd[1]: Accepted password for root from 192.0.2.99 port 22 ssh2\n")
    # 文件末尾未写完的半行要留到下一轮；写完换行后才会入库
    with auth_file.open("a", encoding="utf-8") as handle:
        handle.write("Dec 19 14:58:00 srv sshd[1]: Failed password for root from 192.0.2.98 port 22 ssh2")
    third_collect = sec.collect(settings, now=now)
    assert third_collect["new"] == 1 and third_collect["abnormal_success"] == 1
    with auth_file.open("a", encoding="utf-8") as handle:
        handle.write("\n")
    fourth = sec.collect(settings, now=now)
    assert fourth["new"] == 1

    # ---- 统计与筛选 ----
    st = sec.stats("2026-12-19 00:00:00", "2026-12-19 23:59:59")
    assert st["total"] >= 12 and len(st["daily"]) == 1
    assert st["normal_success"] >= 2 and st["abnormal_success"] >= 2
    assert st["ban"] >= 2 and st["attack_ips"] >= 2 and st["malicious_count"] >= 4
    assert st["max_daily"] == st["total"] and sum(st["hours"]) == st["total"]
    assert st["login_total"] == st["success"] + st["failure"]
    if st["login_total"]:
        assert st["success_pct"] == round(st["success"] / st["login_total"] * 100, 1)
    breakdown = {row["severity"]: row for row in st["breakdown"]}
    assert set(breakdown) == {"normal", "abnormal", "malicious"}
    assert sum(row["login_total"] for row in breakdown.values()) == st["login_total"]
    assert sum(row["success"] for row in breakdown.values()) == st["success"]
    assert sum(row["failure"] for row in breakdown.values()) == st["failure"]
    assert sum(row["ban"] for row in breakdown.values()) == st["ban"]
    for row in breakdown.values():
        if row["login_total"]:
            assert abs(row["success_pct"] + row["failure_pct"] - 100.0) <= 0.2
            assert row["success_pct"] == round(row["success"] / row["login_total"] * 100, 1)
    empty_st = sec.stats("2020-01-01 00:00:00", "2020-01-01 23:59:59")
    assert empty_st["login_total"] == 0 and empty_st["success_pct"] == 0.0
    assert all(row["login_pct"] == 0.0 and row["success_pct"] == 0.0 for row in empty_st["breakdown"])
    assert any(item["ip"] == "198.51.100.20" for item in st["top_ips"])
    assert st["top_ips"] == sorted(
        st["top_ips"],
        key=lambda x: (x["malicious"], x["failures"], x["successes"], x["last_seen"]),
        reverse=True,
    )
    query = sec.query_events(severity="malicious", start="2026-12-19 00:00:00", end="2026-12-19 23:59:59")
    assert query["total"] >= 4 and all(row["severity"] == "malicious" for row in query["rows"])
    assert sec.query_events(keyword="192.0.2.77")["total"] == 1
    assert sec.query_events(keyword="%")["total"] == 0
    assert sec.query_events(source="web")["total"] == 0
    csv_text = sec.events_csv(start="2026-12-19 00:00:00", end="2026-12-19 23:59:59")
    assert csv_text.startswith("\ufeff") and "时间,来源,类型,用户名,IP,端口,风险级别,判定原因,详情" in csv_text
    # 范围跨天：缺口日期补零，按天连续
    span = sec.stats("2026-12-17 00:00:00", "2026-12-19 23:59:59")
    assert len(span["daily"]) == 3 and span["daily"][0]["total"] == 0 and span["daily"][-1]["total"] == st["total"]
    # 告警汇总
    alerts = sec.recent_alerts("2026-12-19 00:00:00", "2026-12-19 23:59:59")
    assert alerts["count"] == st["abnormal_success"] and alerts["events"]

    # ---- 告警邮件与频率 ----
    # 关闭期间游标已推进，重新开启后只通知开启之后新产生的异常成功登录
    db.set_settings({"security_alert_mail": "1", "security_alert_frequency": "immediate"})
    add("2026-12-19 15:01:00", "ssh", "success", "root", "192.0.2.77", "SSH password 成功")
    add("2026-12-19 15:01:10", "ssh", "success", "ubuntu", "198.51.100.60", "SSH publickey 成功")
    with mock.patch.object(mailer_mod, "_deliver", return_value=(True, "已发送至 ops@example.com")) as sent:
        out = sec.maybe_send_alerts(db.get_all_settings(), now=now)
    assert out["sent"] and sent.called and out["count"] == 2
    subject = sent.call_args[0][1]
    body = sent.call_args[0][2]
    assert "异常登录成功告警" in subject and "192.0.2.77" in body and "非可信来源" in body
    with mock.patch.object(mailer_mod, "_deliver", return_value=(True, "ok")) as sent_again:
        assert not sec.maybe_send_alerts(db.get_all_settings(), now=now)["sent"]
        assert not sent_again.called, "已通知的事件不应重复发送"
    # 30 分钟合并：窗口内暂不发送，窗口过后合并成 1 封
    add("2026-12-19 15:02:00", "web", "success", "admin", "192.0.2.100", "管理后台登录成功")
    db.set_settings({"security_alert_frequency": "30m"})
    with mock.patch.object(mailer_mod, "_deliver", return_value=(True, "ok")) as throttled:
        pending = sec.maybe_send_alerts(db.get_all_settings(), now=datetime(2026, 12, 19, 15, 5, 0))
    assert not pending["sent"] and "合并窗口" in pending["message"] and not throttled.called
    with mock.patch.object(mailer_mod, "_deliver", return_value=(True, "ok")) as merged:
        delivered = sec.maybe_send_alerts(db.get_all_settings(), now=datetime(2026, 12, 19, 15, 40, 0))
    assert delivered["sent"] and merged.called and delivered["count"] == 1
    # 邮件发送失败不推进游标，下次会重试
    add("2026-12-19 15:50:00", "ssh", "success", "root", "192.0.2.101", "SSH password 成功")
    db.set_settings({"security_alert_frequency": "immediate"})
    with mock.patch.object(mailer_mod, "_deliver", return_value=(False, "SMTP 连接失败")):
        failed = sec.maybe_send_alerts(db.get_all_settings(), now=datetime(2026, 12, 19, 15, 50, 10))
    assert not failed["sent"] and "SMTP 连接失败" in failed["message"]
    with mock.patch.object(mailer_mod, "_deliver", return_value=(True, "ok")) as retry:
        assert sec.maybe_send_alerts(db.get_all_settings(), now=datetime(2026, 12, 19, 15, 51, 0))["sent"]
        assert retry.called
    # 关闭告警邮件：不发送，游标推进
    add("2026-12-19 15:52:00", "ssh", "success", "root", "192.0.2.102", "SSH password 成功")
    db.set_settings({"security_alert_mail": "0"})
    with mock.patch.object(mailer_mod, "_deliver", side_effect=AssertionError("开关关闭不应发信")):
        off = sec.maybe_send_alerts(db.get_all_settings(), now=datetime(2026, 12, 19, 15, 52, 5))
    assert not off["sent"] and "未开启" in off["message"]

    # ---- 管理后台登录记录 ----
    db.set_settings({"security_enabled": "1", "security_alert_mail": "0", "security_trusted_ips": "127.0.0.1/8"})
    ok_event = sec.record_web_login("admin", True, "127.0.0.1")
    assert ok_event and ok_event["source"] == "web" and ok_event["severity"] == "normal"
    bad_event = sec.record_web_login("admin", False, "127.0.0.1")
    assert bad_event and bad_event["event_type"] == "failure" and bad_event["severity"] == "abnormal"

    # ---- 页面路由 ----
    db.create_admin("admin", "sec-test-123")
    web_module.app.config["TESTING"] = True
    client = web_module.app.test_client()
    with client.session_transaction() as sess:
        sess["logged_in"] = True
        sess["csrf_token"] = "sec-csrf"
    html = client.get("/security").get_data(as_text=True)
    assert "安全监测" in html and "time-range" not in html
    assert "近 1 天" in html and "近 90 天" in html and 'type="date"' in html
    assert "sec-alert" in html and "异常成功登录" in html
    assert "登录行为构成" in html and "占全部登录" in html and "封禁（不计入）" in html
    assert 'action="/security#sec-detail"' in html and "#sec-detail" in html
    assert "判定标准与数据来源说明" not in html and 'id="sec-rules"' not in html
    assert 'action="/security/collect"' in html and 'id="security-settings-form"' in html
    assert html.count('form="security-settings-form"') == 1 and "save-bar" in html
    for path in (
        "/security?range=1d", "/security?range=1w", "/security?range=1m", "/security?range=1q",
        "/security?range=custom&start=2026-12-01&end=2026-12-19", "/security?range=custom&start=bad&end=2026-12-19",
        "/security?range=bad&sev=weird&src=weird&typ=weird&page=-3",
    ):
        response = client.get(path)
        assert response.status_code == 200, path
    export = client.get("/security/export?range=1q&sev=malicious")
    assert export.status_code == 200 and export.data.startswith(b"\xef\xbb\xbf")
    assert "attachment" in export.headers.get("Content-Disposition", "")
    # 设置保存：复选框缺省显式置 0；非法频率回落默认值
    response = client.post(
        "/security/settings",
        data={"csrf_token": "sec-csrf", "security_alert_frequency": "hourly",
              "security_trusted_ips": "203.0.113.0/24\n198.51.100.0/24", "security_enabled": "1", "_next": "/security?range=1w"},
    )
    assert response.status_code == 302 and response.headers["Location"].endswith("/security?range=1w")
    assert db.get_setting("security_alert_mail") == "0"
    assert db.get_setting("security_alert_frequency") == "hourly"
    assert "198.51.100.0/24" in db.get_setting("security_trusted_ips")
    client.post("/security/settings", data={"csrf_token": "sec-csrf", "security_alert_frequency": "bogus"})
    assert db.get_setting("security_alert_frequency") == "immediate"
    # 立即采集路由：汇总提示并回到原页
    with mock.patch.object(
        web_module.secmon, "collect",
        return_value={"enabled": True, "files": ["auth.log"], "new": 2, "abnormal_success": 1,
                      "malicious": 0, "alert_message": ""},
    ):
        response = client.post("/security/collect", data={"csrf_token": "sec-csrf", "_next": "/security?range=1w"})
    assert response.status_code == 302 and response.headers["Location"].endswith("/security?range=1w")
    with mock.patch.object(
        web_module.secmon, "collect",
        return_value={"enabled": False, "files": [], "new": 0, "abnormal_success": 0, "malicious": 0, "alert_message": ""},
    ):
        response = client.post("/security/collect", data={"csrf_token": "sec-csrf"}, follow_redirects=True)
    assert "安全监测采集已关闭" in response.get_data(as_text=True)
    # 越权访问与 CSRF
    anon = web_module.app.test_client()
    assert anon.get("/security").status_code == 302 and anon.get("/security").headers["Location"].endswith("/login")
    assert anon.post("/security/collect", data={"csrf_token": "x"}).status_code in (302, 400)

    # 安全监测修复回归与上面共用同一线程，避免邮件模块打桩互相干扰
    case_security_fixes(root)


def case_security_fixes(root: Path) -> None:
    """安全监测修复回归：设置隔离、并发告警、失败重试、回环信任、轮转重读、保存跳转、采集警告。"""
    import html as html_module
    import json
    import re
    import time
    from datetime import datetime

    from app import security as sec
    from app import web as web_module

    path = root / "monitor.db"

    def clear_events() -> None:
        with db.get_conn() as conn:
            conn.execute("DELETE FROM login_events")
        db.set_state("security_alert_cursor", "0")
        db.set_state("security_alert_baseline", "")
        db.set_state("security_alert_last_at", "")
        db.set_state("security_cursors", "")

    def add_event(ts: str, ip: str, username: str = "root") -> dict:
        with db.get_conn() as conn:
            return sec._ingest_one(
                conn,
                {
                    "ts": ts, "source": "ssh", "event_type": "success", "username": username,
                    "ip": ip, "port": 22, "is_invalid": 0, "detail": "SSH password 成功",
                },
                [], ts,
            )

    empty_f2b = root / "empty-fail2ban.log"
    empty_f2b.write_text("", encoding="utf-8")

    # ---- 1) 保存「系统设置」不应清掉安全监测开关 ----
    if not db.has_admin():
        db.create_admin("admin", "SecFix12345")
    db.set_settings({
        "simulate": "1",
        "mail_enabled": "1",
        "write_port": "1",
        "security_enabled": "1",
        "security_alert_mail": "1",
        "jail_config_path": str(root / "jail.d" / "zz-dynamic-ip.local"),
    })
    web_module.app.config["TESTING"] = True
    client = web_module.app.test_client()
    with client.session_transaction() as sess:
        sess["logged_in"] = True
        sess["csrf_token"] = "fix-csrf"
    resp = client.post(
        "/settings",
        data={
            "csrf_token": "fix-csrf", "_settings_form": "1",
            "simulate": "1", "write_port": "1", "mail_enabled": "1", "fixed_ips": "",
        },
    )
    assert resp.status_code == 302
    assert db.get_setting("security_enabled") == "1" and db.get_setting("security_alert_mail") == "1"
    # 系统设置页自己的复选框仍随完整表单归零
    client.post("/settings", data={"csrf_token": "fix-csrf", "_settings_form": "1", "simulate": "1"})
    assert db.get_setting("write_port") == "0" and db.get_setting("mail_enabled") == "0"
    assert db.get_setting("security_enabled") == "1" and db.get_setting("security_alert_mail") == "1"

    # ---- 2) 并发触发只发送一封告警邮件 ----
    clear_events()
    db.set_settings({
        "security_enabled": "1", "security_alert_mail": "1", "security_alert_frequency": "immediate",
    })
    now = datetime(2026, 12, 19, 12, 0, 0)
    add_event("2026-12-19 11:59:00", "192.0.2.61")
    delivered_events: list[list[dict]] = []

    def slow_send(settings, events):
        time.sleep(0.25)
        delivered_events.append(list(events))
        return True, "ok"

    barrier = threading.Barrier(2)
    results: list[dict] = []
    errors: list[Exception] = []

    def worker() -> None:
        db.use_database(path)
        try:
            barrier.wait(timeout=5)
            results.append(sec.maybe_send_alerts(db.get_all_settings(), now=now))
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)
        finally:
            db.use_database(None)

    with mock.patch.object(mailer_mod, "send_security_alert_mail", side_effect=slow_send):
        threads = [threading.Thread(target=worker) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=15)
    assert not errors, errors
    assert len(delivered_events) == 1, "并发触发时只应发送一封告警邮件"
    assert sum(1 for item in results if item.get("sent")) == 1

    # ---- 3) 首次评估仍过滤 24h 前历史；失败重试超过 24h 不被丢弃 ----
    clear_events()
    add_event("2026-12-16 10:00:00", "192.0.2.62")  # 历史日志（超过 24 小时）
    add_event("2026-12-19 10:00:00", "192.0.2.63")  # 近期异常成功登录
    sent_batches: list[list[dict]] = []

    def capture_send(settings, events):
        sent_batches.append(list(events))
        return True, "ok"

    with mock.patch.object(mailer_mod, "send_security_alert_mail", side_effect=capture_send):
        out = sec.maybe_send_alerts(db.get_all_settings(), now=datetime(2026, 12, 19, 10, 0, 5))
    assert out["sent"] and out["count"] == 1
    assert [item["ip"] for item in sent_batches[0]] == ["192.0.2.63"], "首次评估只通知 24 小时内的异常成功"

    clear_events()
    add_event("2026-12-19 10:00:00", "192.0.2.64")
    with mock.patch.object(mailer_mod, "send_security_alert_mail", return_value=(False, "SMTP 超时")):
        failed = sec.maybe_send_alerts(db.get_all_settings(), now=datetime(2026, 12, 19, 10, 0, 5))
    assert not failed["sent"] and "SMTP 超时" in failed["message"]
    assert db.get_state("security_alert_baseline") == "1"
    with mock.patch.object(mailer_mod, "send_security_alert_mail", return_value=(True, "ok")) as retry_send:
        retried = sec.maybe_send_alerts(db.get_all_settings(), now=datetime(2026, 12, 21, 10, 0, 5))
    assert retried["sent"] and retried["count"] == 1 and retry_send.called, "超过 24 小时仍应重试待发告警"

    # ---- 4) 回环地址始终可信，不依赖配置或白名单 ----
    clear_events()
    db.set_settings({"security_enabled": "1", "security_alert_mail": "0", "security_trusted_ips": ""})
    db.set_state("current_ignore", "")
    nets = sec.trusted_networks(db.get_all_settings())
    assert sec.ip_trusted("127.0.0.1", nets) and sec.ip_trusted("::1", nets)
    assert not sec.ip_trusted("192.0.2.1", nets)
    assert len(sec.parse_networks("192.0.2.0/24 198.51.100.0/24\n# 注释\n10.0.0.0/8,172.16.0.0/12")) == 4
    loop_ok = sec.record_web_login("admin", True, "127.0.0.1")
    assert loop_ok and loop_ok["severity"] == "normal"

    # ---- 5) copytruncate：inode 不变但文件头变化且新文件更长时从头重读 ----
    clear_events()
    rotate_file = root / "rotate-auth.log"
    rotate_file.write_text(
        "Dec 19 09:00:00 srv sshd[1]: Failed password for root from 192.0.2.41 port 1001 ssh2\n"
        "Dec 19 09:01:00 srv sshd[1]: Accepted password for root from 203.0.113.41 port 1002 ssh2\n",
        encoding="utf-8",
    )
    db.set_settings({
        "security_enabled": "1", "security_alert_mail": "0",
        "security_auth_log": str(rotate_file), "security_fail2ban_log": str(empty_f2b),
        "security_trusted_ips": "203.0.113.0/24",
    })
    now_conf = datetime(2026, 12, 19, 12, 30, 0)
    first = sec.collect(db.get_all_settings(), now=now_conf)
    assert first["new"] == 2 and not first["warnings"]
    old_state = json.loads(db.get_state("security_cursors"))
    old_entry = dict(old_state[str(rotate_file)])
    old_offset = int(old_entry["offset"])
    rotate_file.write_text(
        "Dec 19 10:00:00 srv sshd[1]: Failed password for root from 198.51.100.71 port 2001 ssh2\n"
        "Dec 19 10:00:05 srv sshd[1]: Failed password for root from 198.51.100.71 port 2002 ssh2\n"
        "Dec 19 10:00:10 srv sshd[1]: Failed password for root from 198.51.100.71 port 2003 ssh2\n",
        encoding="utf-8",
    )
    new_stat = os.stat(rotate_file)
    assert new_stat.st_size > old_offset
    # 强制游标 inode 与当前文件一致，模拟 inode 不变的 copytruncate 轮转
    old_entry["id"] = f"{new_stat.st_dev}:{new_stat.st_ino}"
    old_state[str(rotate_file)] = old_entry
    db.set_state("security_cursors", json.dumps(old_state))
    second = sec.collect(db.get_all_settings(), now=now_conf)
    assert second["new"] == 3, "copytruncate 后文件头变化应从文件开头重读"
    assert {item["port"] for item in second["events"]} == {2001, 2002, 2003}
    # 正常追加仍然只读新增行
    with rotate_file.open("a", encoding="utf-8") as handle:
        handle.write("Dec 19 10:01:00 srv sshd[1]: Failed password for root from 198.51.100.72 port 2004 ssh2\n")
    third = sec.collect(db.get_all_settings(), now=now_conf)
    assert third["new"] == 1 and third["events"][0]["port"] == 2004

    # ---- 6) 保存安全监测设置后保留当前时间范围与筛选条件 ----
    query = "range=custom&start=2026-12-01&end=2026-12-10&sev=malicious&src=ssh&typ=failure&q=abc"
    html = client.get(f"/security?{query}").get_data(as_text=True)
    match = re.search(r'id="security-settings-form".*?name="_next" value="([^"]*)"', html, re.S)
    assert match, "设置表单应携带当前页面地址"
    escaped_next = match.group(1)
    assert "range=custom" in escaped_next and "sev=malicious" in escaped_next
    assert "src=ssh" in escaped_next and "typ=failure" in escaped_next and "q=abc" in escaped_next
    next_url = html_module.unescape(escaped_next)
    resp = client.post(
        "/security/settings",
        data={
            "csrf_token": "fix-csrf", "security_enabled": "1", "security_alert_mail": "0",
            "security_alert_frequency": "hourly", "security_trusted_ips": "",
            "security_auth_log": "", "security_fail2ban_log": "", "_next": next_url,
        },
    )
    assert resp.status_code == 302 and resp.headers["Location"].endswith(next_url)

    # ---- 7) 日志路径错误或权限不足时给出警告，不再静默漏采 ----
    clear_events()
    bad_auth = root / "missing-auth.log"
    f2b_ok = root / "ok-fail2ban.log"
    f2b_ok.write_text(
        "2026-12-19 12:10:00,123 fail2ban.actions [1]: NOTICE  [sshd] Ban 198.51.100.88\n",
        encoding="utf-8",
    )
    db.set_settings({
        "security_enabled": "1", "security_alert_mail": "0",
        "security_auth_log": str(bad_auth), "security_fail2ban_log": str(f2b_ok),
    })
    out = sec.collect(db.get_all_settings(), now=now_conf)
    assert out["new"] == 1 and out["files"] == [str(f2b_ok)]
    assert any("不存在或不可读" in item and str(bad_auth) in item for item in out["warnings"])
    # 配置了不存在的 fail2ban 日志同样告警
    db.set_settings({"security_auth_log": str(rotate_file), "security_fail2ban_log": str(root / "missing-f2b.log")})
    out_f2b = sec.collect(db.get_all_settings(), now=now_conf)
    assert any("fail2ban 日志不存在或不可读" in item for item in out_f2b["warnings"])
    # 文件存在但无读取权限
    perm_file = root / "locked-auth.log"
    perm_file.write_text(
        "Dec 19 12:20:00 srv sshd[1]: Failed password for root from 198.51.100.89 port 2222 ssh2\n",
        encoding="utf-8",
    )
    db.set_settings({"security_auth_log": str(perm_file), "security_fail2ban_log": str(empty_f2b)})
    with mock.patch.object(sec, "_open_log", side_effect=PermissionError(13, "Permission denied")):
        denied = sec.collect(db.get_all_settings(), now=now_conf)
    assert denied["new"] == 0
    assert any("无法读取日志文件" in item and str(perm_file) in item for item in denied["warnings"])
    # 页面提示包含警告信息（有文件但读取失败 / 无任何日志文件）
    with mock.patch.object(
        web_module.secmon,
        "collect",
        return_value={
            "enabled": True, "files": [str(perm_file)], "new": 0, "abnormal_success": 0,
            "malicious": 0, "alert_message": "", "warnings": ["无法读取日志文件：权限不足"],
        },
    ):
        page = client.post(
            "/security/collect", data={"csrf_token": "fix-csrf", "_next": "/security?range=1w"},
            follow_redirects=True,
        ).get_data(as_text=True)
    assert "警告" in page and "无法读取日志文件：权限不足" in page
    with mock.patch.object(
        web_module.secmon,
        "collect",
        return_value={
            "enabled": True, "files": [], "new": 0, "abnormal_success": 0, "malicious": 0,
            "alert_message": "未找到 SSH 登录日志或 fail2ban 日志",
            "warnings": ["系统登录日志不存在或不可读：/bad/example.log"],
        },
    ):
        page = client.post(
            "/security/collect", data={"csrf_token": "fix-csrf"}, follow_redirects=True
        ).get_data(as_text=True)
    assert "未找到 SSH 登录日志" in page and "系统登录日志不存在或不可读" in page

    case_security_low_fixes(root)


def case_security_low_fixes(root: Path) -> None:
    """低风险边界回归：非法网段警告、IPv4-mapped、CSV 注入、跨度/未来日期、
    web 同秒去重隔离、无日志仍补发告警、Web 采集异步检查告警。"""
    import ipaddress
    from datetime import datetime
    from typing import Any

    from app import security as sec
    from app import web as web_module

    # 告警邮件默认关闭，需用户主动开启
    assert db.DEFAULT_SETTINGS["security_alert_mail"] == "0"

    # 非法可信网段给出警告，合法项仍生效
    warnings: list[str] = []
    nets = sec.parse_networks("192.0.2.0/24 bad-net 198.51.100.0/24", warnings)
    assert len(nets) == 2 and any("bad-net" in item for item in warnings)

    # IPv4-mapped IPv6 归一化成 IPv4，并能命中 IPv4 可信网段
    ev = sec.parse_auth_line(
        "Dec 19 14:20:00 srv sshd[1]: Accepted password for root from ::ffff:192.0.2.5 port 22 ssh2",
        datetime(2026, 12, 19, 15, 0, 0),
    )
    assert ev and ev["ip"] == "192.0.2.5"
    assert sec.ip_trusted("::ffff:192.0.2.5", [ipaddress.ip_network("192.0.2.0/24")])
    assert sec._clean_ip("[::ffff:198.51.100.7]") == "198.51.100.7"

    # CSV 公式注入：制表符/回车/换行开头同样加前缀
    assert sec._csv_safe("\t=cmd") == "'\t=cmd"
    assert sec._csv_safe("\rcmd") == "'\rcmd"
    assert sec._csv_safe("\ncmd") == "'\ncmd"
    assert sec._csv_safe("=1+1") == "'=1+1"
    assert sec._csv_safe("normal") == "normal"

    # 日期跨度含首尾最多 366 天，未来日期夹到当天
    period = web_module._security_range(
        {"range": "custom", "start": "2024-12-01", "end": "2026-12-01"}
    )
    assert period["days"] == 366
    start_d = datetime.strptime(period["start"], "%Y-%m-%d").date()
    end_d = datetime.strptime(period["end"], "%Y-%m-%d").date()
    assert (end_d - start_d).days == 365
    today = datetime.now().date()
    future = web_module._security_range(
        {"range": "custom", "start": "2099-01-01", "end": "2099-12-31"}
    )
    assert future["end"] == today.isoformat() and future["start"] == today.isoformat()
    assert future["days"] == 1
    mixed = web_module._security_range(
        {"range": "custom", "start": "2026-01-01", "end": "2099-12-31"}
    )
    assert mixed["end"] == today.isoformat()
    st = sec.stats("2024-12-01 00:00:00", "2026-12-01 23:59:59")
    assert len(st["daily"]) == 366

    # 同秒多条管理后台登录事件不被唯一索引吞掉；SSH 仍保持去重
    with db.get_conn() as conn:
        conn.execute("DELETE FROM login_events")
    db.set_state("security_alert_cursor", "0")
    db.set_state("security_alert_baseline", "")
    db.set_state("security_alert_last_at", "")
    nets = sec.trusted_networks(db.get_all_settings())
    same = {
        "ts": "2026-12-19 16:00:00", "source": "web", "event_type": "failure",
        "username": "admin", "ip": "192.0.2.200", "port": 0, "is_invalid": 0,
        "detail": "管理后台登录失败",
    }
    # 旧库不带 WHERE 的唯一索引在 init_db 时迁移为排除 web 的部分索引
    with db.get_conn() as conn:
        conn.execute("DROP INDEX idx_login_events_uniq")
        conn.execute(
            "CREATE UNIQUE INDEX idx_login_events_uniq ON login_events"
            "(source, ts, event_type, username, ip, port, detail)"
        )
    db.init_db()
    with db.get_conn() as conn:
        sql_row = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_login_events_uniq'"
        ).fetchone()
        assert "WHERE source != 'web'" in (sql_row["sql"] or "")
        first_web = sec._ingest_one(conn, dict(same), nets, same["ts"])
        second_web = sec._ingest_one(conn, dict(same), nets, same["ts"])
    assert first_web and second_web and first_web["id"] != second_web["id"], "同秒 Web 登录事件应各自入库"
    ssh_same = dict(same, source="ssh", detail="SSH password 失败")
    with db.get_conn() as conn:
        ssh_first = sec._ingest_one(conn, dict(ssh_same), nets, ssh_same["ts"])
        ssh_second = sec._ingest_one(conn, dict(ssh_same), nets, ssh_same["ts"])
    assert ssh_first and ssh_second is None, "SSH 日志重读仍应按唯一索引去重"

    # 采集提示：非法可信网段进入 warnings，IPv4-mapped 来源按可信处理
    ok_auth = root / "lowfix-auth.log"
    ok_f2b = root / "lowfix-f2b.log"
    ok_auth.write_text(
        "Dec 19 16:10:00 srv sshd[1]: Accepted password for root from ::ffff:192.0.2.5 port 22 ssh2\n",
        encoding="utf-8",
    )
    ok_f2b.write_text("", encoding="utf-8")
    db.set_settings({
        "security_enabled": "1", "security_alert_mail": "0",
        "security_trusted_ips": "192.0.2.0/24 not-a-cidr",
        "security_auth_log": str(ok_auth), "security_fail2ban_log": str(ok_f2b),
    })
    collected = sec.collect(db.get_all_settings(), now=datetime(2026, 12, 19, 16, 30, 0))
    assert any("not-a-cidr" in item for item in collected["warnings"])
    assert collected["new"] == 1 and collected["events"][0]["ip"] == "192.0.2.5"
    assert collected["events"][0]["severity"] == "normal"

    # 没有任何日志文件时也检查并补发待通知告警
    with db.get_conn() as conn:
        conn.execute("DELETE FROM login_events")
    db.set_state("security_alert_cursor", "0")
    db.set_state("security_alert_baseline", "")
    db.set_state("security_alert_last_at", "")
    abnormal = {
        "ts": "2026-12-19 16:40:00", "source": "ssh", "event_type": "success",
        "username": "root", "ip": "192.0.2.210", "port": 22, "is_invalid": 0,
        "detail": "SSH password 成功",
    }
    with db.get_conn() as conn:
        sec._ingest_one(conn, abnormal, [], abnormal["ts"])
    db.set_settings({
        "security_enabled": "1", "security_alert_mail": "1",
        "security_alert_frequency": "immediate",
        "security_auth_log": str(root / "no-such-auth.log"),
        "security_fail2ban_log": str(root / "no-such-f2b.log"),
    })
    with mock.patch.object(mailer_mod, "send_security_alert_mail", return_value=(True, "ok")) as no_files_send:
        no_sources = sec.collect(db.get_all_settings(), now=datetime(2026, 12, 19, 16, 45, 0))
    assert no_sources["files"] == [] and no_sources["source_message"]
    assert no_files_send.called and no_sources["alert_sent"], "无日志文件时也应补发待通知告警"

    # Web「立即采集」异步检查告警，不在请求线程里同步发信
    web_module.app.config["TESTING"] = True
    client = web_module.app.test_client()
    with client.session_transaction() as sess:
        sess["logged_in"] = True
        sess["csrf_token"] = "fix-csrf"
    captured: dict[str, Any] = {}
    real_collect = web_module.secmon.collect

    def spy_collect(settings, **kwargs):
        captured.update(kwargs)
        return real_collect(settings, **kwargs)

    db.set_settings({"security_alert_mail": "1"})
    with mock.patch.object(web_module.secmon, "collect", side_effect=spy_collect), \
         mock.patch.object(web_module.secmon, "notify_async") as async_spy, \
         mock.patch.object(mailer_mod, "send_security_alert_mail", side_effect=AssertionError("不应同步发信")):
        resp = client.post(
            "/security/collect",
            data={"csrf_token": "fix-csrf", "_next": "/security?range=1w"},
        )
    assert resp.status_code == 302
    assert captured.get("send_alerts") is False
    assert async_spy.called


def case_ip_history(root: Path) -> None:
    """IP 生效历史：日志回填、区间维护、按时间点判定与历史误判重算修正。"""
    from unittest import mock

    from app import monitor as monitor_module
    from app import security as sec
    from app import web as web_module

    # ---- 1) 迁移：从历史「IP 变化」日志回填目标区间 ----
    with db.get_conn() as conn:
        for table in ("targets", "target_state", "logs", "login_events", "ip_history", "state"):
            conn.execute(f"DELETE FROM {table}")
    tid, err = db.save_target(
        {"source": "dns", "host": "home.example.com", "record_type": "A", "label": "wifi"}
    )
    assert tid and not err
    t1, t2, t3 = "2026-12-01 08:00:00", "2026-12-02 08:00:00", "2026-12-03 08:00:00"
    # 旧日志可能用 ISO 的 T 分隔，回填时须统一成空格格式才能正确做时间比较
    t1_iso, t2_iso = "2026-12-01T08:00:00", "2026-12-02T08:00:00"
    with db.get_conn() as conn:
        conn.executemany(
            "INSERT INTO logs(ts, level, message) VALUES (?, 'INFO', ?)",
            [
                ("2026-12-01 07:00:00", "监测守护启动"),
                (t1_iso, "[wifi] IP 变化：192.0.2.10 → 192.0.2.20；解析"),
                (t2_iso, "[wifi] IP 变化：192.0.2.20 → 192.0.2.30；解析"),
            ],
        )
        conn.execute(
            "INSERT OR REPLACE INTO target_state(target_id, ips, last_change, last_check, last_error) "
            "VALUES (?, ?, ?, ?, '')",
            (tid, '["192.0.2.30"]', t2_iso, t2_iso),
        )
    db.init_db()
    by_ip = {row["ip"]: row for row in db.list_ip_history(scope="target")}
    assert set(by_ip) == {"192.0.2.10", "192.0.2.20", "192.0.2.30"}, by_ip
    assert by_ip["192.0.2.10"]["effective_from"] == "2026-12-01 07:00:00"
    assert by_ip["192.0.2.10"]["effective_to"] == t1
    assert by_ip["192.0.2.20"]["effective_from"] == t1 and by_ip["192.0.2.20"]["effective_to"] == t2
    assert by_ip["192.0.2.30"]["effective_from"] == t2 and by_ip["192.0.2.30"]["effective_to"] is None
    assert by_ip["192.0.2.20"]["target_id"] == tid and by_ip["192.0.2.20"]["label"] == "wifi"

    # 已入库的旧格式区间在 init_db 时被归一化，并清掉重算标记让事件重新研判
    with db.get_conn() as conn:
        conn.execute(
            "UPDATE ip_history SET effective_from = ? WHERE ip = ?", (t1_iso, "192.0.2.20")
        )
        conn.execute(
            "INSERT OR REPLACE INTO state(key, value) VALUES (?, '1')", (db.RECLASS_STATE_KEY,)
        )
    db.init_db()
    normalized = [row for row in db.list_ip_history(scope="target") if row["ip"] == "192.0.2.20"][0]
    assert normalized["effective_from"] == t1
    assert db.get_state(db.RECLASS_STATE_KEY, "") == "", "边界修正后应触发历史事件重算"

    # 区间左闭右开：生效时刻算在区间内，失效时刻不算
    with db.get_conn() as conn:
        assert db.ip_history_covers(conn, "192.0.2.20", t1)
        assert db.ip_history_covers(conn, "192.0.2.20", "2026-12-02 07:59:59")
        assert not db.ip_history_covers(conn, "192.0.2.20", t2)
        assert not db.ip_history_covers(conn, "192.0.2.20", "2026-12-01 07:59:59")
        assert db.ip_history_covers(conn, "192.0.2.30", t2)

    # ---- 2) 按事件时间点判定：旧 IP 在生效期内失败+成功不再误判恶意 ----
    db.set_settings({
        "security_enabled": "1", "security_alert_mail": "0", "security_trusted_ips": "",
        "fixed_ips": "", "simulate": "1", "mail_enabled": "0",
        "jail_config_path": str(root / "jail" / "zz-dynamic-ip.local"),
    })
    db.set_state("current_ignore", "")
    nets = sec.trusted_networks(db.get_all_settings())

    def add(ts: str, etype: str, ip: str, username: str = "root") -> dict:
        event = {
            "ts": ts, "source": "ssh", "event_type": etype, "username": username,
            "ip": ip, "port": 22, "is_invalid": 0,
            "detail": "SSH password 成功" if etype == "success" else "SSH password 失败",
        }
        with db.get_conn() as conn:
            return sec._ingest_one(conn, event, nets, ts)

    inside = [add(f"2026-12-01 10:0{i}:00", "failure", "192.0.2.20") for i in range(5)]
    assert all(item["severity"] == "abnormal" and "可信来源" in item["reason"] for item in inside), inside
    old_ok = add("2026-12-01 10:06:00", "success", "192.0.2.20")
    assert old_ok["severity"] == "normal" and "可信来源" in old_ok["reason"], old_ok

    # 区间外（IP 已失效）：仍按原规则，10 分钟内失败 3 次后成功判恶意
    for minute in range(3):
        add(f"2026-12-02 09:0{minute}:00", "failure", "192.0.2.20")
    outside_ok = add("2026-12-02 09:04:00", "success", "192.0.2.20")
    assert outside_ok["severity"] == "malicious" and "爆破成功" in outside_ok["reason"], outside_ok

    # 历史误判修正：把旧 IP 区间内成功记录改成恶意后重算，应恢复为正常
    with db.get_conn() as conn:
        conn.execute(
            "UPDATE login_events SET severity = 'malicious', reason = '10 分钟内失败 3 次后登录成功（疑似爆破成功）' "
            "WHERE id = ?",
            (old_ok["id"],),
        )
    changed = sec.reclassify_events(ips=["192.0.2.20"])
    assert changed >= 1
    with db.get_conn() as conn:
        fixed = conn.execute(
            "SELECT severity, reason FROM login_events WHERE id = ?", (old_ok["id"],)
        ).fetchone()
    assert fixed["severity"] == "normal" and "可信来源" in fixed["reason"], dict(fixed)
    # 区间外的事件仍保持恶意，不被一并“洗白”
    with db.get_conn() as conn:
        outside_row = conn.execute(
            "SELECT severity FROM login_events WHERE id = ?", (outside_ok["id"],)
        ).fetchone()
    assert outside_row["severity"] == "malicious"

    # ---- 3) 运行时维护目标区间：变更、关闭、空解析保护 ----
    change = db.apply_ip_history(
        "target", ["192.0.2.40"], t3, target_id=tid, label="wifi", note="测试变更"
    )
    assert change["closed"] == ["192.0.2.30"] and change["added"] == ["192.0.2.40"], change
    current_rows = {row["ip"]: row for row in db.list_ip_history(scope="target")}
    assert current_rows["192.0.2.30"]["effective_to"] == t3
    assert current_rows["192.0.2.40"]["effective_from"] == t3
    assert current_rows["192.0.2.40"]["effective_to"] is None
    # 空地址集合不得清空历史（解析/探测异常时防止误解封）
    assert db.apply_ip_history("target", [], t3, target_id=tid, label="wifi") == {"added": [], "closed": []}
    assert {row["ip"]: row for row in db.list_ip_history(scope="target")}["192.0.2.40"]["effective_to"] is None

    # ---- 4) 服务器公网 IP：外网探测写入区间并修正历史误判 ----
    server_ip = "203.0.113.57"
    for minute in range(3):
        add(f"2026-12-01 12:0{minute}:00", "failure", server_ip)
    misjudged = add("2026-12-01 12:04:00", "success", server_ip)
    assert misjudged["severity"] == "malicious" and "爆破成功" in misjudged["reason"]

    with mock.patch.object(monitor_module, "public_ip", return_value=(server_ip, "")):
        detected = monitor_module.sync_server_ip(db.get_all_settings(), "2026-12-19 12:00:00")
    assert detected["ok"] and detected["ip"] == server_ip and detected["added"] == [server_ip], detected
    assert db.get_state("server_public_ip") == server_ip
    server_row = [row for row in db.list_ip_history(scope="server") if row["ip"] == server_ip][0]
    assert server_row["effective_to"] is None and "外网探测" in server_row["note"]
    assert server_row["effective_from"] <= "2026-12-01 12:04:00", "首次生效起点应回溯覆盖既有历史事件"
    with db.get_conn() as conn:
        fixed_server = conn.execute(
            "SELECT severity, reason FROM login_events WHERE id = ?", (misjudged["id"],)
        ).fetchone()
    assert fixed_server["severity"] == "normal" and "可信来源" in fixed_server["reason"], dict(fixed_server)

    # 服务器公网 IP 变更：旧区间关闭、新区间生效
    new_server = "203.0.113.58"
    with mock.patch.object(monitor_module, "public_ip", return_value=(new_server, "")):
        changed_server = monitor_module.sync_server_ip(db.get_all_settings(), "2026-12-20 00:00:00")
    assert changed_server["closed"] == [server_ip] and changed_server["added"] == [new_server], changed_server
    server_rows = {row["ip"]: row for row in db.list_ip_history(scope="server")}
    assert server_rows[server_ip]["effective_to"] == "2026-12-20 00:00:00"
    assert server_rows[new_server]["effective_from"] == "2026-12-20 00:00:00"
    assert server_rows[new_server]["effective_to"] is None

    # 配置的检测地址不可达时自动回退到其它内置回显服务（如海外源被墙的服务器）
    def fake_probe(cfg: dict) -> tuple[str, str]:
        source = cfg.get("host_ip_check_url")
        if source == "ipify":
            return "", "ConnectionError"
        if source == "3322":
            return "203.0.113.59", ""
        return "", "failed"

    db.set_settings({"host_ip_check_url": "ipify"})
    with mock.patch.object(monitor_module, "public_ip", side_effect=fake_probe):
        assert monitor_module.detect_server_ip(db.get_all_settings()) == ("203.0.113.59", "")

    # 探测全部失败不改变既有记录、不中断监测
    with mock.patch.object(monitor_module, "public_ip", return_value=("", "超时")):
        failed = monitor_module.sync_server_ip(db.get_all_settings(), "2026-12-20 01:00:00")
    assert not failed["ok"] and db.get_state("server_public_ip") == new_server
    assert len(db.list_ip_history(scope="server")) == 2

    # ---- 5) 停用目标关闭区间；run_once 自动探测服务器 IP ----
    db.set_target_enabled(tid, False)
    target_rows = {row["ip"]: row for row in db.list_ip_history(scope="target")}
    assert target_rows["192.0.2.40"]["effective_to"] is not None
    with mock.patch.object(monitor_module, "sync_server_ip") as server_spy, \
         mock.patch.object(monitor_module.security, "collect", return_value={}):
        result = monitor_module.run_once()
    assert server_spy.called and result["status"] == "error"  # 无启用目标时也会记录服务器 IP

    # ---- 6) 页面展示 IP 生效记录 ----
    if not db.has_admin():
        db.create_admin("admin", "History12345")
    web_module.app.config["TESTING"] = True
    client = web_module.app.test_client()
    with client.session_transaction() as sess:
        sess["logged_in"] = True
        sess["csrf_token"] = "hist-csrf"
    html = client.get("/security").get_data(as_text=True)
    assert "sec-ip-history" in html and "IP 生效记录" in html
    assert "192.0.2.20" in html and server_ip in html and "已失效" in html and "生效中" in html


def case_stress(root: Path) -> None:
    """多线程写同一个数据库文件，验证锁与日志限额。"""
    path = root / "shared.db"
    db.use_database(path)
    db.init_db()

    def worker(i):
        db.use_database(path)
        try:
            for j in range(20):
                db.add_log("INFO", f"w{i}-{j}")
        finally:
            db.use_database(None)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    db.use_database(path)
    assert len(db.get_logs(1000)) == 80
    db.use_database(None)


CASES = {
    "crypto": case_crypto,
    "db_targets": case_db_targets,
    "db_accounts": case_db_accounts,
    "db_migration": case_db_migration,
    "ddns": case_ddns,
    "adapters_signing": case_adapters,
    "mailer": case_mailer,
    "settings_schema": case_settings_schema,
    "fail2ban": case_fail2ban,
    "access_control": case_access_control,
    "ipv6_probe": case_ipv6_probe,
    "web_flow": case_web_flow,
    "monitor": case_monitor,
    "log_limit": case_log_limit,
    "log_analysis": case_log_analysis,
    "security": case_security,
    "ip_history": case_ip_history,
    "stress": case_stress,
}


def _execute(name: str, func) -> tuple[str, bool, str]:
    root = Path(tempfile.mkdtemp(prefix="dim_test_"))
    try:
        db.use_database(root / "monitor.db")
        db.init_db()
        func(root)
        return name, True, ""
    except Exception as exc:  # noqa: BLE001  汇总所有用例失败
        import traceback
        return name, False, f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}"
    finally:
        db.use_database(None)
        crypto.use_key_file(None)
        shutil.rmtree(root, ignore_errors=True)


def main() -> int:
    print(f"CPU 逻辑线程: {os.cpu_count()} | 测试并发上限: {MAX_WORKERS}")
    print(f"用例数: {len(CASES)}\n")
    results: list[tuple[str, bool, str]] = []
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        futures = {pool.submit(_execute, name, func): name for name, func in CASES.items()}
        for future in as_completed(futures):
            results.append(future.result())
    results.sort()
    failed = 0
    for name, ok, detail in results:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}")
        if not ok:
            failed += 1
            print(detail)
    print(f"\n结果: {len(results) - failed}/{len(results)} 通过，{failed} 失败")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
