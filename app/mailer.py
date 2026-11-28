"""SMTP 邮件通知：IP 变化时发送更新详情。"""
from __future__ import annotations

import smtplib
import ssl
from email.header import Header
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formataddr, formatdate
from typing import Any


def parse_recipients(text: str) -> list[str]:
    parts = text.replace(";", "\n").replace(",", "\n").splitlines()
    return [item.strip() for item in parts if "@" in item and item.strip()]


def build_subject(new_ip: str, old_ip: str) -> str:
    tag = "首次同步" if not old_ip else "已更新"
    return f"【动态IP监测】宽带公网IP{tag}为 {new_ip}"


def build_body(
    new_ip: str,
    old_ip: str,
    host: str,
    check_time: str,
    whitelist_detail: str,
    ignore_ips: list[str] | Any,
) -> str:
    rows = "\n".join(
        f"<li>{item}</li>" for item in (ignore_ips or [])
    ) or "<li>（无）</li>"
    source = host or "（未配置）"
    return f"""\
<html><body style="font-family: -apple-system, 'Microsoft YaHei', sans-serif; font-size: 14px; color: #222;">
  <h2 style="margin:0 0 12px;">宽带公网 IP 变更通知</h2>
  <p>检测到家庭宽带公网 IP 发生变化，fail2ban 白名单已按新 IP 重新生成。</p>
  <table cellpadding="8" cellspacing="0" border="1" style="border-collapse: collapse; border-color: #ddd;">
    <tr><td style="background:#f6f6f6;">原 IP</td><td>{old_ip or '（首次同步，无历史 IP）'}</td></tr>
    <tr><td style="background:#f6f6f6;">新 IP</td><td><b style="color:#c0392b;">{new_ip}</b></td></tr>
    <tr><td style="background:#f6f6f6;">DDNS 域名</td><td>{source}</td></tr>
    <tr><td style="background:#f6f6f6;">检测时间</td><td>{check_time}</td></tr>
    <tr><td style="background:#f6f6f6;">白名单状态</td><td>{whitelist_detail}</td></tr>
  </table>
  <p style="margin-top:14px;">当前生效白名单（含本机回环地址）：</p>
  <ul>{rows}</ul>
  <p style="color:#888; font-size:12px;">本邮件由动态 IP 监测程序自动发送，请勿直接回复。</p>
</body></html>"""


def send_update_mail(
    settings: dict[str, str],
    old_ip: str,
    new_ip: str,
    whitelist_detail: str,
    check_time: str,
    ignore_ips: list[str] | None = None,
) -> tuple[bool, str]:
    if settings.get("mail_enabled") != "1":
        return True, "邮件通知已关闭，本次跳过"
    host = (settings.get("smtp_host") or "").strip()
    user = (settings.get("smtp_user") or "").strip()
    password = settings.get("smtp_password") or ""
    recipients = parse_recipients(settings.get("mail_to", ""))
    if not all([host, user, password]) or not recipients:
        return False, "邮件配置不完整：需要 SMTP 服务器、发件邮箱、授权码和至少一个收件邮箱"
    try:
        port = int(settings.get("smtp_port") or "465")
    except ValueError:
        return False, "SMTP 端口不是有效数字"

    message = MIMEMultipart("alternative")
    message["Subject"] = str(Header(build_subject(new_ip, old_ip), "utf-8"))
    message["From"] = formataddr((str(Header("动态IP监测", "utf-8")), user))
    message["To"] = ", ".join(recipients)
    message["Date"] = formatdate(localtime=True)
    message.attach(MIMEText(build_body(new_ip, old_ip, settings.get("ddns_host", ""), check_time, whitelist_detail, ignore_ips or []), "html", "utf-8"))

    context = ssl.create_default_context()
    try:
        if settings.get("smtp_ssl") == "1":
            server = smtplib.SMTP_SSL(host, port, timeout=20, context=context)
        else:
            server = smtplib.SMTP(host, port, timeout=20)
            server.starttls(context=context)
        with server:
            server.login(user, password)
            server.sendmail(user, recipients, message.as_string())
        return True, f"已发送至 {', '.join(recipients)}"
    except Exception as exc:
        return False, f"邮件发送失败: {exc}"
