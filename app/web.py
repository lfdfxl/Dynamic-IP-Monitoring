"""Flask Web 配置页面：首次建管理员、登录认证、总览、监测、日志与系统设置。"""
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

from . import db, security as secmon
from .access_control import MODE_BLACKLIST, MODE_WHITELIST, apply_mode, current_state, normalize_mode, split_addresses
from .crypto import DATA_DIR
from .dns_providers import PROVIDERS
from .fail2ban import apply_whitelist
from .mail_presets import MAIL_PRESETS
from .mailer import IP_CHECK_SERVICES, host_identity_preview, public_ip
from .monitor import run_once
from .port_inspect import inspect_ports
from .probe import detect_public_ipv6, resolve_ipv6_source
from .settings_schema import SECTION_META, SETTINGS_SCHEMA, SETTINGS_PAGE_CHECKBOX_KEYS, normalize_settings

SECRET_FILE = DATA_DIR / "web_secret.key"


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
    full_path = request.full_path
    if full_path.endswith("?"):
        full_path = full_path[:-1]
    return {
        "csrf_token": session["csrf_token"],
        "admin_name": db.get_admin_username() if session.get("logged_in") else "",
        "current_path": full_path,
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
    return redirect(url_for("overview"))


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
        ok = db.verify_admin(username, password)
        try:
            secmon.record_web_login(username, ok, request.remote_addr or "")
        except Exception:  # noqa: BLE001 记录失败不影响登录
            pass
        if ok:
            session.clear()
            session["logged_in"] = True
            session["csrf_token"] = secrets.token_urlsafe(24)
            session.permanent = True
            return redirect(url_for("overview"))
        error = "账号或密码错误"
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    flash("已退出登录", "success")
    return redirect(url_for("login"))


# ---------------- 总览 ----------------

def _choice_label(key: str, value: str) -> str:
    for val, label in SETTINGS_SCHEMA.get(key, {}).get("choices", ()):
        if val == value:
            return label
    return value


@app.route("/overview")
@login_required
def overview():
    settings = db.get_all_settings()
    targets = db.list_targets()
    accounts = db.list_accounts()
    stats = db.log_stats(7)
    recent_logs = db.get_logs(8)
    whitelist = db.get_state("current_ignore", "").split()
    whitelist_simulated = db.get_state("current_ignore_simulated", "") == "1"
    last_run = db.get_state("last_run_at", "")
    last_check = max((item.get("last_check") or "" for item in targets), default="")
    enabled_targets = sum(1 for item in targets if item["enabled"])
    error_targets = sum(1 for item in targets if item["enabled"] and item.get("last_error"))
    now_dt = datetime.now()
    security_alerts = secmon.recent_alerts(
        (now_dt - timedelta(days=6)).strftime("%Y-%m-%d 00:00:00"),
        now_dt.strftime("%Y-%m-%d 23:59:59"),
        limit=3,
    )
    return render_template(
        "overview.html",
        active="overview",
        targets=targets[:6],
        total_targets=len(targets),
        enabled_targets=enabled_targets,
        error_targets=error_targets,
        accounts_count=len(accounts),
        stats=stats,
        recent_logs=recent_logs,
        whitelist=whitelist,
        whitelist_simulated=whitelist_simulated,
        last_run=last_run,
        last_check=last_check,
        interval_minutes=settings.get("interval_minutes", "5"),
        identity_source=_choice_label(
            "host_identity_source", settings.get("host_identity_source", "interface_ip")
        ),
        mail_enabled=settings.get("mail_enabled") == "1",
        simulate=settings.get("simulate") == "1",
        security_alerts=security_alerts,
    )


# ---------------- 监测目标 ----------------

def _targets_url(q: str = "", source_filter: str = "", status_filter: str = "", **extra) -> str:
    params = {key: value for key, value in extra.items() if value not in (None, "")}
    if q:
        params["q"] = q
    if source_filter:
        params["source"] = source_filter
    if status_filter:
        params["status"] = status_filter
    return url_for("targets", **params)


def _normalize_target_filters(q: str, source_filter: str, status_filter: str) -> tuple[str, str, str]:
    q = (q or "").strip()[:80]
    source_filter = source_filter if source_filter in db.SOURCES else ""
    status_filter = status_filter if status_filter in ("enabled", "disabled") else ""
    return q, source_filter, status_filter


def _filter_targets(
    targets: list[dict], q: str, source_filter: str, status_filter: str
) -> list[dict]:
    keyword = q.lower()
    result = []
    for target in targets:
        haystack = " ".join(
            [target.get("label") or "", target.get("host") or "", target.get("account_label") or ""]
        ).lower()
        if keyword and keyword not in haystack:
            continue
        if source_filter and target.get("source") != source_filter:
            continue
        if status_filter == "enabled" and not target.get("enabled"):
            continue
        if status_filter == "disabled" and target.get("enabled"):
            continue
        result.append(target)
    return result


def _default_target_values() -> dict[str, str]:
    return {
        "id": "",
        "label": "",
        "source": "dns",
        "host": "",
        "record_type": "A",
        "dns_server": "",
        "account_id": "",
        "zone": "",
        "zone_name": "",
    }


def _targets_page(
    *,
    q: str = "",
    source_filter: str = "",
    status_filter: str = "",
    drawer_open: bool = False,
    editing: dict | None = None,
    values: dict | None = None,
    form_error: str = "",
):
    q, source_filter, status_filter = _normalize_target_filters(q, source_filter, status_filter)
    all_targets = db.list_targets()
    accounts = db.list_accounts()
    filtered = _filter_targets(all_targets, q, source_filter, status_filter)
    if values is None:
        values = dict(editing) if editing else _default_target_values()
    return render_template(
        "targets.html",
        active="targets",
        targets=filtered,
        total_targets=len(all_targets),
        filtered_count=len(filtered),
        account_count=len(accounts),
        accounts=accounts,
        editing=editing,
        drawer_open=drawer_open,
        values=values,
        form_error=form_error,
        q=q,
        source_filter=source_filter,
        status_filter=status_filter,
        close_url=_targets_url(q, source_filter, status_filter),
        has_filters=bool(q or source_filter or status_filter),
        interval_minutes=db.get_setting("interval_minutes", "5"),
        zone_hints={key: spec["zone_label"] for key, spec in PROVIDERS.items()},
    )


@app.route("/targets")
@login_required
def targets():
    q = request.args.get("q", "")
    source_filter = request.args.get("source", "")
    status_filter = request.args.get("status", "")
    q, source_filter, status_filter = _normalize_target_filters(q, source_filter, status_filter)
    edit_id = request.args.get("edit", "").strip()
    new_mode = request.args.get("new") == "1"
    editing = None
    drawer_open = new_mode
    if edit_id.isdigit():
        editing = db.get_target(int(edit_id))
        if editing is None:
            flash("监测目标不存在", "error")
            return redirect(_targets_url(q, source_filter, status_filter))
        drawer_open = True
    return _targets_page(
        q=q,
        source_filter=source_filter,
        status_filter=status_filter,
        drawer_open=drawer_open,
        editing=editing,
    )


@app.route("/target/save", methods=["POST"])
@login_required
def target_save():
    target_id = request.form.get("id", "").strip()
    values = {key: request.form.get(key, "") for key in db.TARGET_FIELDS}
    values["id"] = target_id
    q = request.form.get("_filter_q", "")
    source_filter = request.form.get("_filter_source", "")
    status_filter = request.form.get("_filter_status", "")
    q, source_filter, status_filter = _normalize_target_filters(q, source_filter, status_filter)
    try:
        parsed_id = int(target_id) if target_id else None
    except ValueError:
        parsed_id = None
    saved_id, error = db.save_target(values, parsed_id)
    if error:
        editing = db.get_target(parsed_id) if parsed_id is not None else None
        return _targets_page(
            q=q,
            source_filter=source_filter,
            status_filter=status_filter,
            drawer_open=True,
            editing=editing,
            values=values,
            form_error=error,
        )
    db.add_log("INFO", f"监测目标已保存（ID {saved_id}）")
    flash("监测目标已保存", "success")
    return redirect(_next_url(_targets_url(q, source_filter, status_filter)))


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
    return redirect(_next_url(url_for("targets")))


@app.route("/target/<int:target_id>/delete", methods=["POST"])
@login_required
def target_delete(target_id: int):
    db.delete_target(target_id)
    db.add_log("INFO", f"监测目标已删除（ID {target_id}）")
    flash("监测目标已删除", "success")
    return redirect(_next_url(url_for("targets")))


@app.route("/monitor/interval", methods=["POST"])
@login_required
def update_interval():
    current = db.get_all_settings()
    defaults = dict(db.DEFAULT_SETTINGS)
    defaults["interval_minutes"] = current.get("interval_minutes", "5")
    cleaned = normalize_settings(
        {"interval_minutes": request.form.get("interval_minutes", "")},
        defaults,
        IP_CHECK_SERVICES,
    )
    db.set_settings(cleaned)
    value = cleaned.get("interval_minutes", current.get("interval_minutes", "5"))
    db.add_log("INFO", f"监测间隔已更新为 {value} 分钟")
    flash(f"监测间隔已保存：每 {value} 分钟（守护模式生效）", "success")
    return redirect(_next_url(url_for("targets")))


# ---------------- 托管平台账号 ----------------

def _accounts_url(q: str = "", provider_filter: str = "", **extra) -> str:
    params = {key: value for key, value in extra.items() if value not in (None, "")}
    if q:
        params["q"] = q
    if provider_filter:
        params["provider"] = provider_filter
    return url_for("accounts", **params)


def _normalize_account_filters(q: str, provider_filter: str) -> tuple[str, str]:
    q = (q or "").strip()[:80]
    provider_filter = provider_filter if provider_filter in PROVIDERS else ""
    return q, provider_filter


def _accounts_page(
    *,
    q: str = "",
    provider_filter: str = "",
    drawer_open: bool = False,
    editing: dict | None = None,
    values: dict | None = None,
    form_error: str = "",
):
    q, provider_filter = _normalize_account_filters(q, provider_filter)
    all_accounts = db.list_accounts()
    keyword = q.lower()
    filtered = []
    for account in all_accounts:
        if provider_filter and account["provider"] != provider_filter:
            continue
        if keyword and keyword not in (account.get("label") or "").lower():
            continue
        filtered.append(account)
    used_ids = {target["account_id"] for target in db.list_targets() if target.get("account_id")}
    if values is None:
        if editing:
            values = dict(editing)
        else:
            values = {
                "id": "",
                "provider": next(iter(PROVIDERS)),
                "label": "",
            }
    return render_template(
        "accounts.html",
        active="accounts",
        accounts=filtered,
        total_accounts=len(all_accounts),
        target_count=len(db.list_targets()),
        used_ids=used_ids,
        providers=PROVIDERS,
        editing=editing,
        drawer_open=drawer_open,
        values=values,
        form_error=form_error,
        q=q,
        provider_filter=provider_filter,
        close_url=_accounts_url(q, provider_filter),
        has_filters=bool(q or provider_filter),
    )


@app.route("/accounts")
@login_required
def accounts():
    q = request.args.get("q", "")
    provider_filter = request.args.get("provider", "")
    q, provider_filter = _normalize_account_filters(q, provider_filter)
    edit_id = request.args.get("edit", "").strip()
    new_mode = request.args.get("new") == "1"
    editing = None
    drawer_open = new_mode
    if edit_id.isdigit():
        editing = db.get_account(int(edit_id))
        if editing is None:
            flash("平台账号不存在", "error")
            return redirect(_accounts_url(q, provider_filter))
        drawer_open = True
    return _accounts_page(
        q=q,
        provider_filter=provider_filter,
        drawer_open=drawer_open,
        editing=editing,
    )


@app.route("/account/save", methods=["POST"])
@login_required
def account_save():
    account_id = request.form.get("id", "").strip()
    provider = request.form.get("provider", "").strip()
    label = request.form.get("label", "").strip()
    q = request.form.get("_filter_q", "")
    provider_filter = request.form.get("_filter_provider", "")
    q, provider_filter = _normalize_account_filters(q, provider_filter)
    if provider not in PROVIDERS:
        flash("不支持的托管平台", "error")
        return redirect(_accounts_url(q, provider_filter))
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
        editing = db.get_account(parsed_id) if parsed_id is not None else None
        return _accounts_page(
            q=q,
            provider_filter=provider_filter,
            drawer_open=True,
            editing=editing,
            values={
                "id": str(parsed_id or ""),
                "provider": provider,
                "label": label,
            },
            form_error=error,
        )
    db.add_log("INFO", f"托管平台账号已保存（ID {saved_id}）")
    flash("账号已保存，凭据加密存储", "success")
    return redirect(_next_url(_accounts_url(q, provider_filter)))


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
    return redirect(_next_url(url_for("accounts")))


# ---------------- 系统设置 ----------------

@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    if request.method == "POST":
        previous_mode = normalize_mode(db.get_setting("access_mode"))
        # 只更新表单实际提交的字段，避免缺字段时把其它配置清空
        submitted = {
            key: request.form[key]
            for key in db.EDITABLE_KEYS
            if key in request.form
        }
        # 完整设置表单会带此标记；此时页面上未勾选的复选框要显式置 0
        if request.form.get("_settings_form") == "1":
            for key in SETTINGS_PAGE_CHECKBOX_KEYS:
                submitted[key] = "1" if request.form.get(key) == "1" else "0"
        cleaned = normalize_settings(
            submitted,
            db.DEFAULT_SETTINGS,
            IP_CHECK_SERVICES,
            on_warning=lambda message: flash(message, "error"),
        )
        db.set_settings(cleaned)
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

        # 访问控制模式：切到白名单时若白名单为空（除回环外）则拒绝切换，防止锁死 SSH
        target_mode = normalize_mode(current.get("access_mode"))
        v4, v6 = split_addresses(result.get("ips", []))
        if target_mode == MODE_WHITELIST and previous_mode != MODE_WHITELIST and not v4 and not v6:
            db.set_settings({"access_mode": MODE_BLACKLIST})
            current["access_mode"] = MODE_BLACKLIST
            flash(
                "白名单为空（除回环外），已拒绝切换到白名单模式以免锁死 SSH；"
                "请先配置监测目标或固定 IP 白名单后再切换。",
                "error",
            )
        # 应用访问控制规则（白名单模式装表、黑名单模式清理表）
        access = apply_mode(current, result.get("ips", []))
        alevel = "INFO" if access.get("ok") else "WARNING"
        db.add_log(alevel, f"访问控制模式：{access['detail']}")
        if not access.get("ok"):
            flash(f"设置已保存，但访问控制规则未生效：{access['detail']}", "error")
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
        identity=host_identity_preview(current),
        schema=SETTINGS_SCHEMA,
        sections=SECTION_META,
        access_state=current_state(),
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
    return redirect(_next_url(url_for("settings")))


@app.route("/account/password")
@login_required
def account_password():
    return render_template("password.html", active="account")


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
        db.add_log("INFO", "管理员密码已更新")
        flash("管理员密码已更新", "success")
    return redirect(url_for("account_password"))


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
    return redirect(_next_url(url_for("logs")))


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
    return redirect(_next_url(url_for("overview")))


# ---------------- 安全监测 ----------------

SECURITY_RANGE_CHOICES = (
    ("1d", "近 1 天", 1),
    ("1w", "近 7 天", 7),
    ("1m", "近 30 天", 30),
    ("1q", "近 90 天", 90),
)
SECURITY_SETTING_KEYS = (
    "security_enabled",
    "security_trusted_ips",
    "security_auth_log",
    "security_fail2ban_log",
    "security_alert_mail",
    "security_alert_frequency",
)


def _parse_day(text: str):
    try:
        return datetime.strptime((text or "").strip(), "%Y-%m-%d").date()
    except ValueError:
        return None


def _security_range(args) -> dict:
    """解析安全监测的时间范围：快捷 1天/1周/1月/1季度，或自定义起止日期。"""
    choices = {key: (label, days) for key, label, days in SECURITY_RANGE_CHOICES}
    preset = (args.get("range") or "1w").strip().lower()
    today = datetime.now().date()
    start_date = end_date = None
    label = ""
    if preset == "custom":
        start_day = _parse_day(args.get("start", ""))
        end_day = _parse_day(args.get("end", ""))
        if start_day is None and end_day is None:
            preset = "1w"
        else:
            start_day = start_day or today
            end_day = end_day or today
            # 未来日期夹到当天，避免查询/图表落在空白区间
            start_day = min(start_day, today)
            end_day = min(end_day, today)
            if start_day > end_day:
                start_day, end_day = end_day, start_day
            if (end_day - start_day).days > secmon.MAX_DAILY_SPAN:
                start_day = end_day - timedelta(days=secmon.MAX_DAILY_SPAN)
            start_date, end_date = start_day, end_day
            label = f"{start_day.isoformat()} 至 {end_day.isoformat()}"
    if preset != "custom":
        if preset not in choices:
            preset = "1w"
        label, days = choices[preset]
        end_date = today
        start_date = today - timedelta(days=days - 1)
    return {
        "preset": preset,
        "start": start_date.isoformat(),
        "end": end_date.isoformat(),
        "start_ts": f"{start_date.isoformat()} 00:00:00",
        "end_ts": f"{end_date.isoformat()} 23:59:59",
        "label": label,
        "days": (end_date - start_date).days + 1,
    }


def _security_filters(args) -> dict[str, str]:
    severity = (args.get("sev") or "").strip().lower()
    source = (args.get("src") or "").strip().lower()
    event_type = (args.get("typ") or "").strip().lower()
    return {
        "severity": severity if severity in secmon.SEVERITIES else "",
        "source": source if source in secmon.SOURCES else "",
        "event_type": event_type if event_type in secmon.EVENT_TYPES else "",
        "keyword": (args.get("q") or "").strip()[:80],
    }


def _build_security_chart(stats: dict) -> dict:
    """把每日风险级别统计换算成 SVG 堆叠柱坐标（正常=绿，异常=橙，恶意=红）。"""
    daily = stats["daily"]
    peak = max(stats.get("max_daily") or 0, 1)
    count = max(len(daily), 1)
    slot = (CHART_W - PLOT_X) / count
    bar_w = min(max(2.0, slot * 0.62), 46.0)
    plot_h = PLOT_BOTTOM - PLOT_TOP
    label_step = 1 if count <= 14 else max(2, (count + 11) // 12)
    label_idx = set(range(0, count, label_step))
    label_idx.add(count - 1)
    others = sorted(i for i in label_idx if i != count - 1)
    if others and count - 1 - others[-1] < 3:
        label_idx.discard(others[-1])

    bars = []
    for index, item in enumerate(daily):
        heights = {
            "normal": item["normal"] / peak * plot_h,
            "abnormal": item["abnormal"] / peak * plot_h,
            "malicious": item["malicious"] / peak * plot_h,
        }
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
        if count > 1 and index == 0:
            bar["label_x"], bar["label_anchor"] = PLOT_X, "start"
        elif count > 1 and index == count - 1:
            bar["label_x"], bar["label_anchor"] = CHART_W - 4, "end"
        for key, height in heights.items():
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
    return {
        "bars": bars,
        "grid": grid,
        "hours": hours,
        "view": f"0 0 {CHART_W} {CHART_H}",
        "plot_x": PLOT_X,
        "plot_right": CHART_W - 4,
        "plot_top": PLOT_TOP,
        "plot_bottom": PLOT_BOTTOM,
    }


@app.route("/security")
@login_required
def security_view():
    period = _security_range(request.args)
    filters = _security_filters(request.args)
    try:
        page = int(request.args.get("page", "1"))
    except (TypeError, ValueError):
        page = 1
    stats = secmon.stats(period["start_ts"], period["end_ts"])
    result = secmon.query_events(
        severity=filters["severity"],
        source=filters["source"],
        event_type=filters["event_type"],
        keyword=filters["keyword"],
        start=period["start_ts"],
        end=period["end_ts"],
        page=page,
        per_page=50,
    )
    settings = db.get_all_settings()
    freq_label = dict(secmon.ALERT_FREQUENCIES).get(
        settings.get("security_alert_frequency", "immediate"), "立即发送（每次发现即发）"
    )
    ip_history = db.list_ip_history(limit=100)
    return render_template(
        "security.html",
        active="security",
        period=period,
        range_choices=[(key, label) for key, label, _ in SECURITY_RANGE_CHOICES],
        severity=filters["severity"],
        source=filters["source"],
        event_type=filters["event_type"],
        keyword=filters["keyword"],
        stats=stats,
        chart=_build_security_chart(stats),
        result=result,
        s=settings,
        schema=SETTINGS_SCHEMA,
        source_labels=secmon.SOURCE_LABELS,
        event_labels=secmon.EVENT_LABELS,
        severity_labels=secmon.SEVERITY_LABELS,
        alert_frequency_label=freq_label,
        ip_history=ip_history,
        server_public_ip=db.get_state("server_public_ip", ""),
        keep=db.LOGIN_EVENT_KEEP,
    )


@app.route("/security/collect", methods=["POST"])
@login_required
def security_collect():
    settings = db.get_all_settings()
    # 告警邮件检查交给后台线程，避免 SMTP 超时把单线程 Web 服务整体卡住
    summary = secmon.collect(settings, send_alerts=False)
    warnings = summary.get("warnings") or []
    if not summary.get("enabled"):
        flash("安全监测采集已关闭，请先在本页底部开启并保存设置", "error")
        return redirect(_next_url(url_for("security_view")))
    if not summary.get("files"):
        message = (
            summary.get("source_message")
            or summary.get("alert_message")
            or "未找到可采集的登录日志文件（auth.log / secure / fail2ban.log）"
        )
        if warnings:
            message += "；警告：" + "；".join(warnings)
        flash(message, "error")
        return redirect(_next_url(url_for("security_view")))
    text = f"采集完成：新增 {summary['new']} 条事件"
    if summary.get("abnormal_success"):
        text += f"，其中异常成功登录 {summary['abnormal_success']} 起"
    if summary.get("malicious"):
        text += f"，恶意事件 {summary['malicious']} 条"
    if summary.get("alert_message"):
        text += f"；{summary['alert_message']}"
    if warnings:
        text += "；警告：" + "；".join(warnings)
    flash(text, "error" if (summary.get("abnormal_success") or warnings) else "success")
    return redirect(_next_url(url_for("security_view")))


@app.route("/security/settings", methods=["POST"])
@login_required
def security_settings():
    submitted = {key: request.form.get(key, "") for key in SECURITY_SETTING_KEYS}
    for key in ("security_enabled", "security_alert_mail"):
        submitted[key] = "1" if request.form.get(key) == "1" else "0"
    cleaned = normalize_settings(
        submitted, db.DEFAULT_SETTINGS, IP_CHECK_SERVICES, on_warning=lambda message: flash(message, "error")
    )
    db.set_settings(cleaned)
    db.add_log("INFO", "安全监测设置已更新")
    flash("安全监测设置已保存", "success")
    return redirect(_next_url(url_for("security_view")))


@app.route("/security/export")
@login_required
def security_export():
    period = _security_range(request.args)
    filters = _security_filters(request.args)
    content = secmon.events_csv(
        severity=filters["severity"],
        source=filters["source"],
        event_type=filters["event_type"],
        keyword=filters["keyword"],
        start=period["start_ts"],
        end=period["end_ts"],
    )
    stamp = datetime.now().strftime("%Y%m%d-%H%M")
    return Response(
        content,
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="security-events-{stamp}.csv"'},
    )
