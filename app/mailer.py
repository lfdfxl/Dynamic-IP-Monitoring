"""SMTP 邮件通知：IP 变化时发送详情，也可发送测试邮件。"""
from __future__ import annotations

import html
import smtplib
import ssl
from email.header import Header
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formataddr, formatdate
from typing import Any

SENDER_NAME = "动态IP监测"

_STYLE = (
    "font-family: -apple-system, 'Microsoft YaHei', sans-serif; font-size: 14px; color: #222;"
)
_TD = "background:#f6f6f6;"


def parse_recipients(text: str) -> list[str]:
    parts = text.replace(";", "\n").replace(",", "\n").splitlines()
    return [item.strip() for item in parts if "@" in item and item.strip()]


def _escape(value: Any) -> str:
    return html.escape(str(value if value not in (None, "") else "—"))


def _format_ips(ips: list[str], first_text: str = "（首次同步）") -> str:
    return html.escape(", ".join(ips)) if ips else first_text


def build_subject(changes: list[dict[str, Any]]) -> str:
    if len(changes) == 1:
        change = changes[0]
        tag = "首次同步" if not change["old"] else "已更新"
        return f"【{SENDER_NAME}】{change['label']} {tag}为 {', '.join(change['new'])}"
    return f"【{SENDER_NAME}】{len(changes)} 个域名的 IP 已更新"


def build_body(
    changes: list[dict[str, Any]],
    check_time: str,
    whitelist_detail: str,
    ignore_ips: list[str],
) -> str:
    rows = "".join(
        f"<tr><td style='{_TD}'>{_escape(change['label'])}</td>"
        f"<td>{_format_ips(change['old'])}</td>"
        f"<td><b style='color:#c0392b;'>{_format_ips(change['new'], '')}</b></td>"
        f"<td>{_escape(change.get('source') or '—')}</td></tr>"
        for change in changes
    )
    items = "".join(f"<li>{_escape(ip)}</li>" for ip in ignore_ips) or "<li>（无）</li>"
    return f"""\
<html><body style="{_STYLE}">
  <h2 style="margin:0 0 12px;">公网 IP 变更通知</h2>
  <p>检测到监测目标的 IP 发生变化，fail2ban 白名单已按新 IP 重新生成。</p>
  <table cellpadding="8" cellspacing="0" border="1" style="border-collapse: collapse; border-color: #ddd;">
    <tr style="{_TD}"><th>监测目标</th><th>原 IP</th><th>新 IP</th><th>来源</th></tr>
    {rows}
  </table>
  <table cellpadding="8" cellspacing="0" border="1" style="border-collapse: collapse; border-color: #ddd; margin-top:12px;">
    <tr><td style="{_TD}">检测时间</td><td>{_escape(check_time)}</td></tr>
    <tr><td style="{_TD}">白名单状态</td><td>{_escape(whitelist_detail)}</td></tr>
  </table>
  <p style="margin-top:14px;">当前生效白名单（含本机回环地址）：</p>
  <ul>{items}</ul>
  <p style="color:#888; font-size:12px;">本邮件由动态 IP 监测程序自动发送，请勿直接回复。</p>
</body></html>"""


def test_body() -> str:
    return (
        f'<html><body style="{_STYLE}"><h2 style="margin:0 0 12px;">测试邮件</h2>'
        "<p>收到这封邮件说明 SMTP 配置可以正常发信。</p>"
        f"<p style='color:#888; font-size:12px;'>{SENDER_NAME}</p></body></html>"
    )


def _deliver(settings: dict[str, str], subject: str, body_html: str) -> tuple[bool, str]:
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
    message["Subject"] = str(Header(subject, "utf-8"))
    message["From"] = formataddr((str(Header(SENDER_NAME, "utf-8")), user))
    message["To"] = ", ".join(recipients)
    message["Date"] = formatdate(localtime=True)
    message.attach(MIMEText(body_html, "html", "utf-8"))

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
    except Exception as exc:  # noqa: BLE001  向页面返回可读的失败原因
        return False, f"邮件发送失败: {exc}"


def send_update_mail(
    settings: dict[str, str],
    changes: list[dict[str, Any]],
    check_time: str,
    whitelist_detail: str,
    ignore_ips: list[str],
) -> tuple[bool, str]:
    if settings.get("mail_enabled") != "1":
        return True, "邮件通知已关闭，本次跳过"
    return _deliver(settings, build_subject(changes), build_body(changes, check_time, whitelist_detail, ignore_ips))


def send_test_mail(settings: dict[str, str]) -> tuple[bool, str]:
    return _deliver(settings, f"【{SENDER_NAME}】测试邮件", test_body())
