"""Flask Web 配置页面：首次建管理员、登录认证、分区配置、日志查看。"""
from __future__ import annotations

import functools
import os
import secrets
from datetime import datetime, timedelta

from flask import (
    Flask,
    Response,
    abort,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from . import db
from .crypto import DATA_DIR
from .dns_providers import PROVIDERS
from .fail2ban import DEFAULT_IPV6_PREFIX_LEN, IPV6_MODES, apply_whitelist
from .mail_presets import MAIL_PRESETS
from .mailer import IP_CHECK_SERVICES, host_identity_preview, public_ip
from .monitor import run_once
from .port_inspect import inspect_ports
from .probe import detect_public_ipv6, resolve_ipv6_source

SECRET_FILE = DATA_DIR / "web_secret.key"
CHECKBOX_KEYS = {"write_port", "simulate", "mail_enabled"}


def _load_secret_key() -> str:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if SECRET_FILE.exists():
        return SECRET_FILE.read_text(encoding="utf-8").strip()
    key = secrets.token_hex(32)
    SECRET_FILE.write_text(key, encoding="utf-8")
    try:
        os.chmod(SECRET_FILE, 0o600)
    except OSError:
        pass
    return key


HOST_ID_SOURCES = ("interface_ip", "public_ip", "host_name")
HOST_NAME_MODES = ("fixed", "template")

app = Flask(__name__)
app.secret_key = _load_secret_key()
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=1)
app.config["MAX_CONTENT_LENGTH"] = 256 * 1024


@app.before_request
def guard() -> object | None:
    if request.method == "POST":
        token = request.form.get("csrf_token", "")
        expected = session.get("csrf_token", "")
        if not expected or not secrets.compare_digest(token, expected):
            abort(400, "CSRF 校验失败，请刷新页面后重试")
    if request.endpoint not in ("static", "setup") and not db.has_admin():
        return redirect(url_for("setup"))
    return None


@app.context_processor
def inject_csrf() -> dict[str, object]:
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(24)
    return {
        "csrf_token": session["csrf_token"],
        "admin_name": db.get_admin_username() if session.get("logged_in") else "",
    }


def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def _next_url(default: str) -> str:
    """「未保存离开」对话框点保存时带回的目标地址；只接受站内相对路径。"""
    nxt = request.form.get("_next", "").strip()
    if nxt.startswith("/") and not nxt.startswith("//") and "\\" not in nxt:
        return nxt
    return default


@app.route("/")
def index():
    if not session.get("logged_in"):
        return redirect(url_for("login") if db.has_admin() else url_for("setup"))
    return redirect(url_for("targets"))


@app.route("/setup", methods=["GET", "POST"])
def setup():
    if db.has_admin():
        return redirect(url_for("login"))
    error = ""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")
        if not username or len(password) < 8:
            error = "账号不能为空，密码长度至少 8 位"
        elif password != confirm:
            error = "两次输入的密码不一致"
        elif db.create_admin(username, password):
            session.clear()
            flash("管理员账号创建成功，请登录", "success")
            return redirect(url_for("login"))
        else:
            error = "管理员账号已存在"
    return render_template("setup.html", error=error)


@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if db.verify_admin(username, password):
            session.clear()
            session["logged_in"] = True
            session["csrf_token"] = secrets.token_urlsafe(24)
            session.permanent = True
            return redirect(url_for("targets"))
        error = "账号或密码错误"
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    flash("已退出登录", "success")
    return redirect(url_for("login"))


# ---------------- 监测目标 ----------------

@app.route("/targets")
@login_required
def targets():
    edit_id = request.args.get("edit", "").strip()
    editing = db.get_target(int(edit_id)) if edit_id.isdigit() else None
    return render_template(
        "targets.html",
        active="targets",
        targets=db.list_targets(),
        accounts=db.list_accounts(),
        editing=editing,
        zone_hints={key: spec["zone_label"] for key, spec in PROVIDERS.items()},
    )


@app.route("/target/save", methods=["POST"])
@login_required
def target_save():
    target_id = request.form.get("id", "").strip()
    values = {key: request.form.get(key, "") for key in db.TARGET_FIELDS}
    try:
        parsed_id = int(target_id) if target_id else None
    except ValueError:
        parsed_id = None
    saved_id, error = db.save_target(values, parsed_id)
    if error:
        flash(f"保存失败：{error}", "error")
    else:
        db.add_log("INFO", f"监测目标已保存（ID {saved_id}）")
        flash("监测目标已保存", "success")
    return redirect(_next_url(url_for("targets")))


@app.route("/target/<int:target_id>/toggle", methods=["POST"])
@login_required
def target_toggle(target_id: int):
    target = db.get_target(target_id)
    if target is None:
        flash("监测目标不存在", "error")
    else:
        enabled = not target["enabled"]
        db.set_target_enabled(target_id, enabled)
        db.add_log("INFO", f"监测目标已{'启用' if enabled else '停用'}（ID {target_id}）")
        flash("已切换启用状态", "success")
    return redirect(url_for("targets"))


@app.route("/target/<int:target_id>/delete", methods=["POST"])
@login_required
def target_delete(target_id: int):
    db.delete_target(target_id)
    db.add_log("INFO", f"监测目标已删除（ID {target_id}）")
    flash("监测目标已删除", "success")
    return redirect(url_for("targets"))


# ---------------- 托管平台账号 ----------------

@app.route("/accounts")
@login_required
def accounts():
    edit_id = request.args.get("edit", "").strip()
    editing = db.get_account(int(edit_id)) if edit_id.isdigit() else None
    return render_template(
        "accounts.html",
        active="accounts",
        accounts=db.list_accounts(),
        providers=PROVIDERS,
        targets=db.list_targets(),
        editing=editing,
        editing_auth={},  # 不把解密后的凭据回显到页面，留空即保留原值
    )


@app.route("/account/save", methods=["POST"])
@login_required
def account_save():
    account_id = request.form.get("id", "").strip()
    provider = request.form.get("provider", "").strip()
    label = request.form.get("label", "").strip()
    if provider not in PROVIDERS:
        flash("不支持的托管平台", "error")
        return redirect(url_for("accounts"))
    auth = {
        key: request.form.get(key, "")
        for key, _, _ in PROVIDERS[provider]["fields"]
    }
    try:
        parsed_id = int(account_id) if account_id else None
    except ValueError:
        parsed_id = None
    saved_id, error = db.save_account(provider, label, auth, parsed_id)
    if error:
        flash(f"保存失败：{error}", "error")
    else:
        db.add_log("INFO", f"托管平台账号已保存（ID {saved_id}）")
        flash("账号已保存，凭据加密存储", "success")
    return redirect(_next_url(url_for("accounts")))


@app.route("/account/<int:account_id>/delete", methods=["POST"])
@login_required
def account_delete(account_id: int):
    used = [target["label"] for target in db.list_targets() if target.get("account_id") == account_id]
    if used:
        flash(f"该账号仍被监测目标使用：{', '.join(used)}，请先修改这些目标", "error")
    else:
        db.delete_account(account_id)
        db.add_log("INFO", f"托管平台账号已删除（ID {account_id}）")
        flash("账号已删除", "success")
    return redirect(url_for("accounts"))


# ---------------- 系统设置 ----------------

@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    if request.method == "POST":
        # 只更新表单实际提交的字段，避免缺字段时把其它配置清空
        values = {
            key: request.form[key]
            for key in db.EDITABLE_KEYS
            if key not in CHECKBOX_KEYS and key in request.form
        }
        # 完整设置表单会带此标记；此时未勾选的复选框要显式置 0
        if request.form.get("_settings_form") == "1":
            for key in CHECKBOX_KEYS:
                values[key] = "1" if request.form.get(key) == "1" else "0"
        if "ipv6_mode" in values and values["ipv6_mode"] not in IPV6_MODES:
            values["ipv6_mode"] = "exact"
        if "ipv6_prefix_len" in values:
            try:
                values["ipv6_prefix_len"] = str(min(max(int(values["ipv6_prefix_len"]), 1), 128))
            except ValueError:
                values["ipv6_prefix_len"] = str(DEFAULT_IPV6_PREFIX_LEN)
        # 主机标识相关字段做白名单校验，非法值回退默认
        if "host_identity_source" in values and values["host_identity_source"] not in HOST_ID_SOURCES:
            values["host_identity_source"] = "interface_ip"
        if "host_name_mode" in values and values["host_name_mode"] not in HOST_NAME_MODES:
            values["host_name_mode"] = "fixed"
        if "host_ip_check_url" in values:
            if values["host_ip_check_url"] not in IP_CHECK_SERVICES and values["host_ip_check_url"] != "custom":
                values["host_ip_check_url"] = "ipify"
        # 自定义检测地址必须是 http(s)，否则探测时只会报误导性错误
        if values.get("host_ip_check_url") == "custom" and "host_ip_check_url_custom" in values:
            custom_url = values["host_ip_check_url_custom"].strip()
            if custom_url and not custom_url.startswith(("http://", "https://")):
                values["host_ip_check_url_custom"] = ""
                flash("自定义检测地址需以 http:// 或 https:// 开头，已忽略", "error")
        # 授权码不回显到页面，留空表示保留原值
        if "smtp_password" in values and not values["smtp_password"].strip():
            values.pop("smtp_password")
        db.set_settings(values)
        db.add_log("INFO", "系统设置已更新")

        # 配置变更后按当前所有目标的有效 IP 重新应用白名单
        current = db.get_all_settings()
        ips = sorted(
            {ip for target in db.list_targets(enabled_only=True) for ip in (target.get("ips") or [])}
        )
        ips, note = resolve_ipv6_source(current, ips)
        if note:
            db.add_log("INFO", note)
        result = apply_whitelist(current, ips)
        level = "INFO" if result.get("reloaded") else "WARNING"
        db.add_log(level, f"保存设置后应用白名单：{result['detail']}")
        db.set_state("current_ignore", " ".join(result.get("ips", [])))
        db.set_state("current_ignore_simulated", "1" if result.get("simulated") else "0")
        if not result.get("ok"):
            flash(f"设置已保存，但白名单文件未写入：{result['detail']}", "error")
            return redirect(url_for("settings"))
        flash("设置已保存（敏感信息加密存储）", "success")
        return redirect(_next_url(url_for("settings")))

    current = db.get_all_settings()
    return render_template(
        "settings.html",
        active="settings",
        s=current,
        ports=inspect_ports(current),
        presets=MAIL_PRESETS,
        ip_check_services=IP_CHECK_SERVICES,
        host_id_sources=HOST_ID_SOURCES,
        host_name_modes=HOST_NAME_MODES,
        identity=host_identity_preview(current),
    )


@app.route("/probe/ipv6")
@login_required
def probe_ipv6():
    addr, error = detect_public_ipv6()
    if addr:
        flash(f"本机公网 IPv6：{addr}", "success")
    else:
        flash(f"公网 IPv6 探测失败：{error}", "error")
    return redirect(url_for("settings"))


@app.route("/probe/public-ip", methods=["POST"])
@login_required
def probe_public_ip():
    addr, error = public_ip(db.get_all_settings())
    if addr:
        flash(f"本机公网 IPv4：{addr}", "success")
    else:
        flash(f"公网 IP 探测失败：{error}", "error")
    return redirect(_next_url(url_for("settings")))


@app.route("/mail/test", methods=["POST"])
@login_required
def test_mail():
    from .mailer import send_test_mail

    ok, message = send_test_mail(db.get_all_settings())
    flash(f"测试邮件：{message}", "success" if ok else "error")
    return redirect(url_for("settings"))


@app.route("/password", methods=["POST"])
@login_required
def password():
    current = request.form.get("current_password", "")
    new_password = request.form.get("new_password", "")
    confirm = request.form.get("confirm", "")
    if not db.verify_admin(db.get_admin_username(), current):
        flash("当前密码错误", "error")
    elif len(new_password) < 8:
        flash("新密码长度至少 8 位", "error")
    elif new_password != confirm:
        flash("两次输入的新密码不一致", "error")
    else:
        db.update_admin_password(new_password)
        flash("管理员密码已更新", "success")
    return redirect(url_for("settings"))


# ---------------- 日志与手动触发 ----------------

LOG_DAY_CHOICES = (1, 7, 30, 90, 0)  # 0 = 全部
CHART_W, CHART_H = 720, 200
PLOT_X, PLOT_TOP, PLOT_BOTTOM = 34, 12, 162


def _build_log_chart(stats: dict) -> dict:
    """把每日统计换算成 SVG 堆叠柱坐标，模板只管画。"""
    daily = stats["daily"]
    peak = max(stats.get("max_daily") or 0, 1)
    count = max(len(daily), 1)
    slot = (CHART_W - PLOT_X) / count
    bar_w = min(max(2.0, slot * 0.62), 46.0)
    plot_h = PLOT_BOTTOM - PLOT_TOP

    # 日期标签：均匀抽样 + 强制保留最后一天，太近时丢掉倒数第二个避免重叠
    label_step = 1 if count <= 14 else max(2, (count + 11) // 12)
    label_idx = set(range(0, count, label_step))
    label_idx.add(count - 1)
    others = sorted(i for i in label_idx if i != count - 1)
    if others and count - 1 - others[-1] < 3:
        label_idx.discard(others[-1])

    bars = []
    for index, item in enumerate(daily):
        h_err = item["error"] / peak * plot_h
        h_warn = item["warning"] / peak * plot_h
        h_info = item["info"] / peak * plot_h
        cursor = PLOT_BOTTOM
        bar = {
            "x": round(PLOT_X + index * slot + (slot - bar_w) / 2, 1),
            "w": round(bar_w, 1),
            "label": item["label"],
            "total": item["total"],
            "show_label": index in label_idx,
            "label_x": round(PLOT_X + index * slot + slot / 2, 1),
            "label_anchor": "middle",
        }
        # 首尾标签贴边对齐，否则文字会被画布裁掉
        if count > 1 and index == 0:
            bar["label_x"], bar["label_anchor"] = PLOT_X, "start"
        elif count > 1 and index == count - 1:
            bar["label_x"], bar["label_anchor"] = CHART_W - 4, "end"
        for key, height in (("info", h_info), ("warning", h_warn), ("error", h_err)):
            bar[f"y_{key}"] = round(cursor - height, 1)
            bar[f"h_{key}"] = round(height, 1)
            cursor -= height
        bars.append(bar)

    grid = [round(PLOT_BOTTOM - plot_h * ratio, 1) for ratio in (0.25, 0.5, 0.75, 1.0)]
    hours = [
        {
            "hour": index,
            "count": value,
            "alpha": round(0.10 + 0.90 * (value / stats["max_hour"]), 2) if stats.get("max_hour") else 0.10,
        }
        for index, value in enumerate(stats["hours"])
    ]
    return {"bars": bars, "grid": grid, "hours": hours, "view": f"0 0 {CHART_W} {CHART_H}",
            "plot_x": PLOT_X, "plot_right": CHART_W - 4, "plot_top": PLOT_TOP, "plot_bottom": PLOT_BOTTOM}


def _log_range(value: str) -> tuple[int, str]:
    """把 ?days= 解析成 (天数, 起始时间)；非法值回落到近 7 天，0 表示全部。"""
    try:
        days = int(value)
    except (TypeError, ValueError):
        days = 7
    if days not in LOG_DAY_CHOICES:
        days = 7
    start = ""
    if days > 0:
        start = (datetime.now() - timedelta(days=days - 1)).strftime("%Y-%m-%d 00:00:00")
    return days, start


@app.route("/logs")
@login_required
def logs():
    level = request.args.get("level", "").strip().upper()
    keyword = request.args.get("q", "").strip()[:80]
    days, start = _log_range(request.args.get("days", "7"))
    try:
        page = int(request.args.get("page", "1"))
    except (TypeError, ValueError):
        page = 1

    result = db.query_logs(level=level, keyword=keyword, start=start, page=page, per_page=50)
    stats = db.log_stats(days)
    return render_template(
        "logs.html",
        active="logs",
        keep=db.LOG_KEEP,
        level=level,
        keyword=keyword,
        days=days,
        day_choices=((1, "今天"), (7, "近 7 天"), (30, "近 30 天"), (90, "近 90 天"), (0, "全部")),
        result=result,
        stats=stats,
        chart=_build_log_chart(stats),
    )


@app.route("/logs/export")
@login_required
def logs_export():
    level = request.args.get("level", "").strip().upper()
    keyword = request.args.get("q", "").strip()[:80]
    _, start = _log_range(request.args.get("days", "7"))
    content = db.logs_csv(level=level, keyword=keyword, start=start)
    stamp = datetime.now().strftime("%Y%m%d-%H%M")
    return Response(
        content,
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="logs-{stamp}.csv"'},
    )


@app.route("/logs/clear", methods=["POST"])
@login_required
def logs_clear():
    if request.form.get("action") == "clear":
        db.clear_logs()
        db.add_log("INFO", "运行日志已被手动清空")
        flash("日志已清空", "success")
    return redirect(url_for("logs"))


@app.route("/check", methods=["POST"])
@login_required
def check():
    result = run_once(force=request.form.get("force") == "1")
    if result.get("status") == "error":
        flash(f"监测失败：{result.get('message')}", "error")
    else:
        changes = result.get("changes") or []
        detail = (result.get("whitelist") or {}).get("detail", "")
        flash(
            f"监测完成：{len(changes)} 个目标变更，{result.get('message', '')}；{detail}",
            "success",
        )
    return redirect(url_for("logs"))
