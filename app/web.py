"""Flask Web 配置页面：首次建管理员、登录认证、配置维护、日志查看。"""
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
from .fail2ban import apply_whitelist
from .monitor import run_once
from .port_inspect import inspect_ports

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
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024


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
    return {"csrf_token": session["csrf_token"]}


def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


@app.route("/")
def index():
    if not session.get("logged_in"):
        return redirect(url_for("login") if db.has_admin() else url_for("setup"))
    return redirect(url_for("config"))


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
            return redirect(url_for("config"))
        error = "账号或密码错误"
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    flash("已退出登录", "success")
    return redirect(url_for("login"))


@app.route("/config", methods=["GET", "POST"])
@login_required
def config():
    if request.method == "POST":
        values = {key: request.form.get(key, "") for key in db.EDITABLE_KEYS if key not in CHECKBOX_KEYS}
        for key in CHECKBOX_KEYS:
            values[key] = "1" if request.form.get(key) == "1" else "0"
        db.set_settings(values)
        db.add_log("INFO", "配置已通过 Web 页面更新")
        flash("配置已保存（敏感信息加密存储）", "success")

        settings = db.get_all_settings()
        last_ip = db.get_state("last_ip", "")
        if last_ip:
            result = apply_whitelist(settings, last_ip)
            level = "INFO" if result.get("reloaded") else "WARNING"
            db.add_log(level, f"保存配置后应用白名单：{result['detail']}")
            if not result.get("ok"):
                flash(f"配置已保存，但白名单文件未写入：{result['detail']}", "error")
        return redirect(url_for("config"))

    settings = db.get_all_settings()
    return render_template(
        "config.html",
        s=settings,
        ports=inspect_ports(settings),
        state={
            "last_ip": db.get_state("last_ip", "尚未同步"),
            "last_check": db.get_state("last_check", "尚未检查"),
            "last_ip_change": db.get_state("last_ip_change", "尚未变更"),
            "current_ignore": db.get_state("current_ignore", ""),
        },
    )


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
    return redirect(url_for("config"))


@app.route("/logs", methods=["GET", "POST"])
@login_required
def logs():
    if request.method == "POST":
        if request.form.get("action") == "clear":
            db.clear_logs()
            flash("日志已清空", "success")
        return redirect(url_for("logs"))
    return render_template("logs.html", logs=db.get_logs(200))


@app.route("/check", methods=["POST"])
@login_required
def check():
    result = run_once(force=request.form.get("force") == "1")
    if result.get("status") == "error":
        flash(f"监测失败：{result.get('message')}", "error")
    else:
        flash(
            f"监测完成：{result.get('old_ip') or '(首次)'} → {result.get('ip')}；{result.get('whitelist', {}).get('detail', '')}",
            "success",
        )
    return redirect(url_for("logs"))
