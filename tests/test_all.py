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
    assert cfg["host_ip_check_url"] == "https://api.ipify.org"
    ok, msg = send_test_mail(cfg)
    assert not ok and "配置不完整" in msg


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
    from app.web import app

    db.set_settings({"simulate": "1"})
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
    assert r.headers["Location"].endswith("/targets")
    for path, keyword in (
        ("/targets", "监测目标"),
        ("/accounts", "托管平台账号"),
        ("/settings", "fail2ban 白名单"),
        ("/logs", "运行日志"),
    ):
        r = client.get(path)
        assert r.status_code == 200 and keyword in r.get_data(as_text=True), path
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
        data={"csrf_token": csrf(), "source": "provider", "host": "p.example.com",
              "record_type": "A", "account_id": aid, "zone": "z"},
    )
    assert len(db.list_targets()) == 2
    # 只提交部分设置，未提交项应保留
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
        assert client.get("/probe/ipv6").status_code == 302  # 独立链接，不提交设置表单
    assert db.get_setting("ipv6_mode") == "exact"
    # 三个配置页都只在页面底部放一个保存按钮，并带未保存离开提醒
    for path, form_id in (("/settings", "settings-form"), ("/targets", "target-form"), ("/accounts", "account-form")):
        html = client.get(path).get_data(as_text=True)
        assert html.count(f'<button type="submit" form="{form_id}"') == 1, path
        assert "save-bar" in html and 'id="save-state"' in html, path
        assert "unsaved-dialog" in html and "data-unsaved" in html, path
    # 弹窗点「立即保存」后按原目标地址跳转，站外地址一律忽略
    r = client.post("/settings", data={"csrf_token": csrf(), "_next": "/logs"})
    assert r.headers["Location"].endswith("/logs")
    r = client.post("/settings", data={"csrf_token": csrf(), "_next": "//evil.example"})
    assert r.headers["Location"].endswith("/settings")
    # 授权码不回显到页面，留空表示保留原值
    html = client.get("/settings").get_data(as_text=True)
    assert 'name="smtp_password" value=""' in html and 'id="mail-test-form"' in html
    assert "formaction" not in html  # 回车只提交设置表单，不会误发测试邮件
    db.set_settings({"smtp_password": "keep-me"})
    client.post("/settings", data={"csrf_token": csrf(), "smtp_password": ""})
    assert db.get_setting("smtp_password") == "keep-me"
    client.post("/settings", data={"csrf_token": csrf(), "smtp_password": "new-code"})
    assert db.get_setting("smtp_password") == "new-code"
    assert "上限 10000" in client.get("/logs").get_data(as_text=True)


def case_monitor(root: Path) -> None:
    db.set_settings({"simulate": "1", "mail_enabled": "0", "fixed_ips": "192.0.2.1"})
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
        before = len(db.get_logs(1000))
        r2 = monitor.run_once()
        assert r2["status"] == "unchanged" and len(db.get_logs(1000)) == before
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
    "fail2ban": case_fail2ban,
    "ipv6_probe": case_ipv6_probe,
    "web_flow": case_web_flow,
    "monitor": case_monitor,
    "log_limit": case_log_limit,
    "log_analysis": case_log_analysis,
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
