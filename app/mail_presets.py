"""邮箱 SMTP 预设。服务器与端口信息来自各邮箱官方帮助中心，doc 仅列出已核实的官方页面。"""

from __future__ import annotations

from typing import Any

MAIL_PRESETS: dict[str, dict[str, Any]] = {
    "qq": {
        "label": "QQ 邮箱",
        "host": "smtp.qq.com",
        "port": 465,
        "ssl": True,
        "help": "设置 → 账号与安全 → 开启 POP3/IMAP/SMTP 服务并生成 16 位授权码",
        "doc": "https://help.mail.qq.com/detail/0/1087",
    },
    "163": {
        "label": "网易 163 邮箱",
        "host": "smtp.163.com",
        "port": 465,
        "ssl": True,
        "help": "设置 → POP3/SMTP/IMAP → 开启服务并新增授权密码",
        "doc": "https://help.mail.163.com/",
    },
    "126": {
        "label": "网易 126 邮箱",
        "host": "smtp.126.com",
        "port": 465,
        "ssl": True,
        "help": "设置 → POP3/SMTP/IMAP → 开启服务并新增授权密码",
        "doc": "",
    },
    "gmail": {
        "label": "Gmail",
        "host": "smtp.gmail.com",
        "port": 465,
        "ssl": True,
        "help": "开启两步验证后生成应用专用密码；也支持 587 端口 STARTTLS",
        "doc": "https://developers.google.com/workspace/gmail/imap/smtp",
    },
    "outlook": {
        "label": "Outlook / Hotmail",
        "host": "smtp-mail.outlook.com",
        "port": 587,
        "ssl": False,
        "help": "使用账户密码；开启了两步验证则用应用专用密码",
        "doc": "",
    },
    "exmail": {
        "label": "腾讯企业邮箱",
        "host": "smtp.exmail.qq.com",
        "port": 465,
        "ssl": True,
        "help": "在邮箱设置里生成客户端专用密码",
        "doc": "",
    },
    "aliyun": {
        "label": "阿里云邮箱",
        "host": "smtp.aliyun.com",
        "port": 465,
        "ssl": True,
        "help": "使用邮箱登录密码",
        "doc": "",
    },
    "feishu": {
        "label": "飞书邮箱",
        "host": "smtp.feishu.cn",
        "port": 465,
        "ssl": True,
        "help": "开启第三方客户端登录并生成授权码",
        "doc": "",
    },
    "qiye163": {
        "label": "网易企业邮箱",
        "host": "smtp.qiye.163.com",
        "port": 994,
        "ssl": True,
        "help": "使用邮箱登录密码或管理员开启的客户端授权码",
        "doc": "https://qiye.163.com/help/client-profile.html",
    },
    "custom": {
        "label": "自定义（手动填写）",
        "host": "",
        "port": 465,
        "ssl": True,
        "help": "手动填写 SMTP 服务器、端口和加密方式",
        "doc": "",
    },
}


def preset_by_host(host: str) -> str:
    """根据 SMTP 服务器地址反查预设，用于编辑页自动选中；找不到时返回 custom。"""
    host = (host or "").strip().lower()
    for key, preset in MAIL_PRESETS.items():
        if key != "custom" and preset["host"] == host:
            return key
    return "custom"
