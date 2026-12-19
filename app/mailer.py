"""SMTP 邮件通知：IP 变化时发送详情，也可发送测试邮件。"""
from __future__ import annotations

import html
import re
import smtplib
import socket
import ssl
from email.header import Header
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formataddr, formatdate
from typing import Any

import ipaddress
import requests

SENDER_NAME = "动态IP监测"

_STYLE = (
    "font-family: -apple-system, 'Microsoft YaHei', sans-serif; font-size: 14px; color: #222;"
)
_TD = "background:#f6f6f6;"

# 内置公网 IP 检测服务（国内外稳定源，仅回显 IPv4 地址）
IP_CHECK_SERVICES: dict[str, str] = {
    "ipify": "https://api.ipify.org",
    "ipinfo": "https://ipinfo.io/ip",
    "ipify_cn": "https://api.ipify.org/?format=text",
    "3322": "https://ip.3322.net",
    "icanhazip": "https://icanhazip.com",
}
IP_CHECK_TIMEOUT = 5
IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def parse_recipients(text: str) -> list[str]:
    parts = text.replace(";", "\n").replace(",", "\n").splitlines()
    return [item.strip() for item in parts if "@" in item and item.strip()]


def _escape(value: Any) -> str:
    return html.escape(str(value if value not in (None, "") else "—"))


def _format_ips(ips: list[str], first_text: str = "（首次同步）") -> str:
    return html.escape(", ".join(ips)) if ips else first_text


def interface_ip() -> str:
    """取本机出口 IPv4（UDP connect 不发包），失败返回空串。"""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(0.5)
            sock.connect(("223.5.5.5", 53))
            ip = sock.getsockname()[0]
            return ip if ip and not ip.startswith("127.") else ""
    except OSError:
        return ""


def system_hostname() -> str:
    try:
        return socket.gethostname() or ""
    except OSError:
        return ""


def resolve_ip_check_url(settings: dict[str, str]) -> str:
    """解析要使用的公网 IP 检测地址：custom 时用自定义，否则取内置映射，回退默认值。

    兼容旧版配置里直接保存 http(s) URL 的情况。
    """
    key = (settings.get("host_ip_check_url") or "").strip()
    if key == "custom":
        return (settings.get("host_ip_check_url_custom") or "").strip()
    if key in IP_CHECK_SERVICES:
        return IP_CHECK_SERVICES[key]
    if key.startswith(("http://", "https://")):
        return key
    return IP_CHECK_SERVICES["ipify"]


def public_ip(settings: dict[str, str] | None = None) -> tuple[str, str]:
    """从检测地址查询本机公网 IPv4，返回 (ip, 错误说明)。"""
    url = resolve_ip_check_url(settings or {})
    if not url:
        return "", "未配置公网 IP 检测地址"
    if not url.startswith(("http://", "https://")):
        return "", "检测地址必须以 http:// 或 https:// 开头"
    try:
        response = requests.get(url, timeout=IP_CHECK_TIMEOUT, headers={"User-Agent": "DynamicIPMonitor/2.0"})
        response.raise_for_status()
        text = response.text or ""
        match = IP_PATTERN.search(text)
        if not match:
            return "", "检测地址未返回 IPv4 地址"
        try:
            addr = ipaddress.ip_address(match.group(0))
        except ValueError:
            return "", "检测地址返回了无效的 IPv4 地址"
        if addr.version != 4 or addr.is_private:
            return "", "检测地址返回了非公网 IPv4"
        return str(addr), ""
    except Exception as exc:  # noqa: BLE001 页面与邮件都需要可读原因
        if isinstance(exc, (ValueError, ipaddress.AddressValueError)):
            return "", "检测地址返回了无效的 IPv4 地址"
        return "", f"公网 IP 探测失败: {exc.__class__.__name__}"


def render_host_name(settings: dict[str, str], iface_ip: str = "", pub_ip: str = "") -> str:
    """按固定名称或命名模板生成本机名称。模板占位符：hostname/interface_ip/public_ip。"""
    if (settings.get("host_name_mode") or "fixed") == "fixed":
        return (settings.get("host_name_fixed") or "").strip()
    template = (settings.get("host_name_template") or "").strip()
    if not template:
        return ""
    values = {
        "{hostname}": system_hostname(),
        "{interface_ip}": iface_ip,
        "{public_ip}": pub_ip,
    }
    # 只替换白名单占位符，避免 .format 执行 !r / :格式符或抛未知键异常
    for token, value in values.items():
        template = template.replace(token, value)
    # 清理其余未识别的 {...} 片段（如 {hostname!r}、{foo}），避免原样出现在邮件里
    template = re.sub(r"\{[^{}]*\}", "", template)
    return template.strip()


def _resolve(settings: dict[str, str] | None, pub_override: str | None = None) -> str:
    """按配置解析最终发信主机标识。默认（无配置）行为与旧版一致：出口 IPv4，失败回退主机名。

    pub_override 用于复用已探测到的公网 IP，避免预览页重复请求导致显示不一致。
    """
    settings = settings or {}
    source = (settings.get("host_identity_source") or "interface_ip").strip()
    iface = interface_ip()
    need_pub = source == "public_ip" or (
        source == "host_name" and "{public_ip}" in (settings.get("host_name_template") or "")
    )
    pub = pub_override if pub_override is not None else ""
    if need_pub and not pub:
        pub, _ = public_ip(settings)
    if source == "public_ip":
        if pub:
            return pub
        return iface or system_hostname() or "未知主机"
    if source == "host_name":
        name = render_host_name(settings, iface, pub)
        if name:
            return name
        return iface or system_hostname() or "未知主机"
    return iface or system_hostname() or "未知主机"


def sender_info(settings: dict[str, str] | None = None) -> str:
    """返回发信主机标识，兼容旧调用（无参数时保持接口 IP 优先）。"""
    return _resolve(settings)


def host_identity_preview(settings: dict[str, str]) -> dict[str, str]:
    """配置页预览：返回接口 IP、公网 IP、当前生效标识及探测错误。只探测一次，保证展示一致。"""
    iface = interface_ip()
    source = (settings.get("host_identity_source") or "interface_ip").strip()
    pub = ""
    error = ""
    template = settings.get("host_name_template") or ""
    if source == "public_ip" or (source == "host_name" and "{public_ip}" in template):
        pub, error = public_ip(settings)
    return {
        "source": source,
        "interface_ip": iface or "未获取到",
        "public_ip": pub or ("探测失败" if error else "未探测"),
        "error": error,
        "effective": _resolve(settings, pub_override=pub),
    }


def build_subject(changes: list[dict[str, Any]], host_label: str = "") -> str:
    host = (host_label or sender_info()).strip()
    prefix = f"【{SENDER_NAME}·{host}】"
    if len(changes) == 1:
        change = changes[0]
        tag = "首次同步" if not change["old"] else "已更新"
        return f"{prefix}{change['label']} {tag}为 {', '.join(change['new'])}"
    return f"{prefix}{len(changes)} 个域名的 IP 已更新"


def build_body(
    changes: list[dict[str, Any]],
    check_time: str,
    whitelist_detail: str,
    ignore_ips: list[str],
    host_label: str = "",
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
    <tr><td style="{_TD}">发信主机标识</td><td>{_escape((host_label or sender_info()).strip())}</td></tr>
    <tr><td style="{_TD}">检测时间</td><td>{_escape(check_time)}</td></tr>
    <tr><td style="{_TD}">白名单状态</td><td>{_escape(whitelist_detail)}</td></tr>
  </table>
  <p style="margin-top:14px;">当前生效白名单（含本机回环地址）：</p>
  <ul>{items}</ul>
  <p style="color:#888; font-size:12px;">本邮件由动态 IP 监测程序自动发送，请勿直接回复。</p>
</body></html>"""


def test_body(host_label: str = "") -> str:
    host = (host_label or sender_info()).strip()
    return (
        f'<html><body style="{_STYLE}"><h2 style="margin:0 0 12px;">测试邮件</h2>'
        "<p>收到这封邮件说明 SMTP 配置可以正常发信。</p>"
        f"<p>发信主机标识：<b>{_escape(host)}</b></p>"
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
    host = sender_info(settings)
    return _deliver(
        settings,
        build_subject(changes, host),
        build_body(changes, check_time, whitelist_detail, ignore_ips, host),
    )


def send_test_mail(settings: dict[str, str]) -> tuple[bool, str]:
    host = sender_info(settings)
    return _deliver(settings, f"【{SENDER_NAME}·{host}】测试邮件", test_body(host))


_SEC_SOURCE = {"ssh": "SSH 登录", "fail2ban": "fail2ban 封禁", "web": "管理后台"}
_SEC_SEVERITY = {"normal": "正常", "abnormal": "异常", "malicious": "恶意"}


def build_security_subject(events: list[dict[str, Any]], host_label: str = "") -> str:
    host = (host_label or sender_info()).strip()
    return f"【{SENDER_NAME}·{host}】异常登录成功告警（{len(events)} 起）"


def build_security_body(events: list[dict[str, Any]], host_label: str = "") -> str:
    rows = "".join(
        f"<tr><td style='{_TD}'>{_escape(item.get('ts'))}</td>"
        f"<td>{_escape(_SEC_SOURCE.get(item.get('source', ''), item.get('source', '')))}</td>"
        f"<td>{_escape(item.get('username'))}</td>"
        f"<td><b style='color:#c0392b;'>{_escape(item.get('ip'))}</b></td>"
        f"<td>{_escape(_SEC_SEVERITY.get(item.get('severity', ''), item.get('severity', '')))}</td>"
        f"<td>{_escape(item.get('reason'))}</td>"
        f"<td>{_escape(item.get('detail'))}</td></tr>"
        for item in events
    )
    return f"""\
<html><body style="{_STYLE}">
  <h2 style="margin:0 0 12px;color:#b91c1c;">异常登录成功告警</h2>
  <p style="color:#444;">检测到以下异常的成功登录，请立即核查主机是否被盗用、口令是否泄露：</p>
  <table cellpadding="8" cellspacing="0" border="1" style="border-collapse: collapse; border-color: #ddd;">
    <tr style="{_TD}"><th>时间</th><th>来源</th><th>用户名</th><th>来源 IP</th><th>风险</th><th>判定原因</th><th>详情</th></tr>
    {rows}
  </table>
  <p style="margin-top:12px;">发信主机标识：<b>{_escape((host_label or sender_info()).strip())}</b></p>
  <p style="color:#888; font-size:12px;">本邮件由动态 IP 监测程序自动发送，请勿直接回复。</p>
</body></html>"""


def send_security_alert_mail(settings: dict[str, str], events: list[dict[str, Any]]) -> tuple[bool, str]:
    """异常成功登录告警邮件：复用 IP 变更通知的 SMTP 配置。"""
    host = sender_info(settings)
    return _deliver(settings, build_security_subject(events, host), build_security_body(events, host))
