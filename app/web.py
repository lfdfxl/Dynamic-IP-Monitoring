"""Flask Web 配置页面：首次建管理员、登录认证、分区配置、日志查看。"""
from __future__ import annotations

import functools
import os
import secrets
from datetime import timedelta

from flask import (
    Flask,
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

@app.route("/logs", methods=["GET", "POST"])
@login_required
def logs():
    if request.method == "POST":
        if request.form.get("action") == "clear":
            db.clear_logs()
            flash("日志已清空", "success")
        return redirect(url_for("logs"))
    return render_template("logs.html", active="logs", logs=db.get_logs(1000), keep=db.LOG_KEEP)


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
