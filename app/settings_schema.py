"""设置项元数据与规范化：页面标签、分组、校验规则的单一来源。"""
from __future__ import annotations

from typing import Any, Callable

from .mail_presets import MAIL_PRESETS

# 设置页只展示 whitelist / mail 两个分区；monitor 分区的字段迁到监测页工具条
SECTION_ORDER = ("whitelist", "mail", "monitor")
SECTION_META: dict[str, dict[str, str]] = {
    "whitelist": {
        "title": "白名单与封禁",
        "desc": "维护 fail2ban 白名单：固定 IP 会与所有监测目标的当前 IP 合并写入 jail 覆盖配置。",
    },
    "mail": {
        "title": "邮件通知",
        "desc": "配置 SMTP 发信与通知内容。授权码等敏感信息加密保存，页面不会回显。",
    },
    "monitor": {
        "title": "监测参数",
        "desc": "守护模式下的检查间隔。",
    },
    "security": {
        "title": "安全监测",
        "desc": "登录安全监测与异常成功登录告警设置。",
    },
}

SETTINGS_SCHEMA: dict[str, dict[str, Any]] = {
    # ---------------- 白名单与封禁 ----------------
    "fixed_ips": {
        "section": "whitelist",
        "label": "固定 IP 白名单",
        "type": "textarea",
        "placeholder": "每行一个 IP 或 CIDR\n192.0.2.1\n198.51.100.0/24",
        "help": "每行一个；程序会自动加入本机回环地址，并追加所有监测目标的当前 IP。",
    },
    "ipv6_mode": {
        "section": "whitelist",
        "label": "IPv6 白名单方式",
        "type": "select",
        "choices": (
            ("exact", "精确地址（原样放行，IPv6 即 /128）"),
            ("prefix", "监测地址 + 掩码 → 整个网段"),
            ("probe", "公网探测地址 + 掩码 → 整个网段"),
        ),
        "help": "家庭宽带没开 NAT6 时，每台设备各有一个 IPv6，只放行路由器出口地址会把其它设备挡在外面，这时选「网段」。",
    },
    "ipv6_prefix_len": {
        "section": "whitelist",
        "label": "IPv6 掩码长度",
        "type": "number",
        "min": 1,
        "max": 128,
        "placeholder": "64",
        "help": "通常填 64。运营商按 /56 或 /60 分配时填对应值；填得比实际分配短会放行更多地址。",
    },
    "ssh_port": {
        "section": "whitelist",
        "label": "SSH 端口（仅用于 fail2ban 封禁，可选）",
        "type": "text",
        "placeholder": "留空表示不覆盖",
        "help": "填写后配合下方开关写入 jail 覆盖配置；它不会修改 sshd 的监听端口。",
    },
    "write_port": {
        "section": "whitelist",
        "label": "将 SSH 端口写入 jail 配置",
        "type": "checkbox",
        "help": "它不会改变 sshd 监听端口（由 sshd_config 决定）。如已在 sshd.local / jail.local 配过 port，请勿勾选。",
    },
    "jail_name": {
        "section": "whitelist",
        "label": "SSH jail 名称",
        "type": "text",
        "advanced": True,
    },
    "fail2ban_client": {
        "section": "whitelist",
        "label": "fail2ban-client 路径",
        "type": "text",
        "advanced": True,
    },
    "jail_config_path": {
        "section": "whitelist",
        "label": "jail 覆盖配置文件路径",
        "type": "text",
        "advanced": True,
        "help": "必须为绝对路径，由程序自动生成，重启后依然生效。jail.d 下的文件按文件名排序读取，后面的覆盖前面的，所以默认用 <code>zz-</code> 开头，避免被同目录的 <code>sshd.local</code> 之类盖掉。",
    },
    "access_mode": {
        "section": "whitelist",
        "label": "访问控制模式",
        "type": "select",
        "choices": (
            ("blacklist", "黑名单模式 — 只封禁异常 IP（默认，推荐）"),
            ("whitelist", "白名单模式 — 只放行白名单 IP 访问 SSH"),
        ),
        "help": (
            "黑名单模式沿用 fail2ban 封禁异常来源，白名单外的 IP 仍可尝试连接。"
            "白名单模式用 nftables 独立表只放行「固定 IP + 监测目标当前 IP」，其余来源直接拒绝；"
            "IP 变化后有约 5 分钟同步空窗，且你当前公网 IP 必须在白名单内，否则连 SSH 隧道都建不起来。"
        ),
    },
    "simulate": {
        "section": "whitelist",
        "label": "模拟模式（不写 fail2ban 配置、不执行命令）",
        "type": "checkbox",
        "advanced": True,
        "help": "只计算并记录白名单，不写入配置文件、不 reload；适合首次部署或排查问题时观察结果。",
    },
    # ---------------- 邮件通知 ----------------
    "mail_enabled": {
        "section": "mail",
        "label": "IP 变化时发送通知邮件",
        "type": "checkbox",
        "help": "关闭后仍会正常更新白名单，只是不再发送变更通知邮件。",
    },
    "mail_preset": {
        "section": "mail",
        "label": "邮箱服务商",
        "type": "select",
        "choices": tuple((key, spec["label"]) for key, spec in MAIL_PRESETS.items()),
        "help": "仅用于快速填入下方 SMTP 参数，保存后不参与发信逻辑。",
    },
    "smtp_host": {
        "section": "mail",
        "label": "SMTP 服务器",
        "type": "text",
        "placeholder": "smtp.qq.com",
    },
    "smtp_port": {
        "section": "mail",
        "label": "SMTP 端口",
        "type": "number",
        "min": 1,
        "max": 65535,
        "placeholder": "465",
    },
    "smtp_ssl": {
        "section": "mail",
        "label": "加密方式",
        "type": "select",
        "choices": (
            ("1", "SSL/TLS（465）"),
            ("0", "STARTTLS（587）"),
        ),
    },
    "smtp_user": {
        "section": "mail",
        "label": "发件邮箱",
        "type": "text",
        "placeholder": "name@example.com",
    },
    "smtp_password": {
        "section": "mail",
        "label": "授权码 / 应用专用密码",
        "type": "password",
        "placeholder": "填写邮箱授权码",
        "help": "已保存的授权码不会回显到页面，留空即保持不变。",
    },
    "mail_to": {
        "section": "mail",
        "label": "收件邮箱",
        "type": "textarea",
        "placeholder": "多个邮箱用逗号或换行分隔",
        "help": "支持多个收件邮箱，用逗号、分号或换行分隔。",
    },
    "host_identity_source": {
        "section": "mail",
        "label": "标识来源",
        "type": "select",
        "choices": (
            ("interface_ip", "接口 IP（网卡出口地址）"),
            ("public_ip", "公网 IP（检测地址查询）"),
            ("host_name", "本机名称"),
        ),
        "help": "显示在邮件主题和正文中，用于区分多台服务器。",
    },
    "host_ip_check_url": {
        "section": "mail",
        "label": "公网 IP 检测地址",
        "type": "select",
        "help": "内置国内外稳定服务，仅回显 IPv4；探测失败自动回退接口 IP。",
    },
    "host_ip_check_url_custom": {
        "section": "mail",
        "label": "自定义检测地址",
        "type": "text",
        "placeholder": "https://example.com/myip",
        "help": "需以 http:// 或 https:// 开头，响应中含公网 IPv4 即可。",
    },
    "host_name_mode": {
        "section": "mail",
        "label": "本机名称方式",
        "type": "select",
        "choices": (
            ("fixed", "手动输入固定名称"),
            ("template", "命名模板生成"),
        ),
    },
    "host_name_fixed": {
        "section": "mail",
        "label": "固定名称",
        "type": "text",
        "placeholder": "例如 百度云-主服务器",
    },
    "host_name_template": {
        "section": "mail",
        "label": "命名模板",
        "type": "text",
        "placeholder": "{hostname} ({interface_ip})",
        "help": "占位符：<code>{hostname}</code> 系统主机名、<code>{interface_ip}</code> 接口 IP、<code>{public_ip}</code> 公网 IP。例：<code>{hostname} ({interface_ip})</code>",
    },
    # ---------------- 监测参数（迁至监测页工具条） ----------------
    "interval_minutes": {
        "section": "monitor",
        "label": "监测间隔（分钟）",
        "type": "number",
        "min": 1,
        "max": 1440,
        "placeholder": "5",
        "help": "守护模式生效；crontab 部署以 crontab 频率为准。",
    },
    # ---------------- 安全监测（在安全监测页底部设置） ----------------
    "security_enabled": {
        "section": "security",
        "label": "启用登录安全监测",
        "type": "checkbox",
        "help": "每轮监测（或点击「立即采集」）时读取 SSH 登录日志、fail2ban 日志与管理后台登录记录，写入 SQLite 长期保存。",
    },
    "security_trusted_ips": {
        "section": "security",
        "label": "可信来源网段",
        "type": "textarea",
        "placeholder": "每行一个 IP 或 CIDR\n192.0.2.0/24\n10.0.0.0/8",
        "help": "来自这些网段的成功登录判定为正常。当前 fail2ban 白名单地址与回环地址会自动视为可信来源，无需重复填写。",
    },
    "security_alert_mail": {
        "section": "security",
        "label": "异常成功登录时发送告警邮件",
        "type": "checkbox",
        "help": "默认关闭，需勾选并保存后才会发信。发现非可信来源或爆破后的成功登录时，复用「系统设置」中的 SMTP 配置发送告警；仅登录失败或封禁事件只在页面展示，不发邮件。",
    },
    "security_alert_frequency": {
        "section": "security",
        "label": "告警邮件发送频率",
        "type": "select",
        "choices": (
            ("immediate", "立即发送（每次发现即发）"),
            ("10m", "每 10 分钟合并发送"),
            ("30m", "每 30 分钟合并发送"),
            ("hourly", "每小时汇总发送"),
        ),
        "help": "选择合并发送时，窗口内的异常成功登录会在下次采集时合并成一封邮件。",
    },
    "security_auth_log": {
        "section": "security",
        "label": "系统登录日志路径",
        "type": "text",
        "placeholder": "留空自动探测 /var/log/auth.log 或 /var/log/secure",
        "help": "仅支持 SSH 的 syslog 格式日志（Accepted / Failed / Invalid user）。留空时自动选择存在的 auth.log 或 secure。",
    },
    "security_fail2ban_log": {
        "section": "security",
        "label": "fail2ban 日志路径",
        "type": "text",
        "placeholder": "留空使用 /var/log/fail2ban.log",
        "help": "读取其中 Ban 记录作为恶意攻击事件；文件不存在时跳过。",
    },
}

CHECKBOX_KEYS = {key for key, spec in SETTINGS_SCHEMA.items() if spec["type"] == "checkbox"}
# 「系统设置」页面只渲染 whitelist / mail 两个分区：保存该页时仅重置页面上
# 实际存在的复选框，避免把安全监测等独立维护的开关悄悄清零。
SETTINGS_PAGE_CHECKBOX_KEYS = {
    key for key in CHECKBOX_KEYS if SETTINGS_SCHEMA[key]["section"] in ("whitelist", "mail")
}


def normalize_settings(
    values: dict[str, Any],
    defaults: dict[str, str],
    ip_services: dict[str, str],
    on_warning: Callable[[str], None] | None = None,
) -> dict[str, str]:
    """按 schema 规范化提交的设置值；未知键忽略，非法值回退默认或收敛到边界。"""
    cleaned: dict[str, str] = {}
    for key, raw in values.items():
        spec = SETTINGS_SCHEMA.get(key)
        if spec is None:
            continue
        text = str(raw)
        kind = spec["type"]
        if kind == "checkbox":
            cleaned[key] = "1" if text == "1" else "0"
        elif kind == "number":
            try:
                number = int(text.strip())
            except (TypeError, ValueError):
                try:
                    number = int(str(defaults.get(key, spec.get("min", 0))))
                except (TypeError, ValueError):
                    number = int(spec.get("min", 0))
            low, high = int(spec.get("min", 0)), int(spec.get("max", 999999))
            cleaned[key] = str(min(max(number, low), high))
        elif kind == "select":
            choices = spec.get("choices")
            value = text.strip()
            if choices:
                allowed = [choice[0] for choice in choices]
                if value not in allowed:
                    fallback = str(defaults.get(key, allowed[0]))
                    value = fallback if fallback in allowed else allowed[0]
            cleaned[key] = value
        elif kind == "textarea":
            cleaned[key] = text.replace("\r\n", "\n").strip()
        elif kind == "password":
            cleaned[key] = text
        else:
            cleaned[key] = text.strip()

    # 公网 IP 检测地址：兼容旧版直接存 URL 的配置，也接受把 URL 直接贴进该字段
    if "host_ip_check_url" in cleaned:
        value = cleaned["host_ip_check_url"]
        reverse = {url: key for key, url in ip_services.items()}
        if value in ip_services or value == "custom":
            pass
        elif value in reverse:
            cleaned["host_ip_check_url"] = reverse[value]
        elif value.startswith(("http://", "https://")):
            cleaned["host_ip_check_url"] = "custom"
            if not (cleaned.get("host_ip_check_url_custom") or "").strip():
                cleaned["host_ip_check_url_custom"] = value
        else:
            cleaned["host_ip_check_url"] = "ipify" if "ipify" in ip_services else next(iter(ip_services))

    if cleaned.get("host_ip_check_url") == "custom" and "host_ip_check_url_custom" in cleaned:
        custom = (cleaned.get("host_ip_check_url_custom") or "").strip()
        cleaned["host_ip_check_url_custom"] = custom
        if custom and not custom.startswith(("http://", "https://")):
            cleaned["host_ip_check_url_custom"] = ""
            if on_warning is not None:
                on_warning("自定义检测地址需以 http:// 或 https:// 开头，已忽略")

    # 授权码留空表示保持原值，不覆盖数据库里的旧授权码
    if "smtp_password" in cleaned and not cleaned["smtp_password"].strip():
        cleaned.pop("smtp_password")
    return cleaned
