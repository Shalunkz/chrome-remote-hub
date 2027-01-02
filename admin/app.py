import csv
import fcntl
import hashlib
import hmac
import io
import logging
import re
import secrets
import string
import threading
import time
from datetime import date, datetime
from functools import wraps
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import psutil
from flask import (
    Blueprint,
    Flask,
    Response,
    jsonify,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from werkzeug.utils import secure_filename

import db
import geoip_helper
from cloudflare_dns import CloudflareDNS
from config import Config
from docker_manager import DockerManager

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("chrome_remote.app")

app = Flask(__name__, static_url_path="/admin/static")
app.secret_key = Config.SECRET_KEY
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024  # 50 MB max for uploads

dm = DockerManager()
cf_dns = CloudflareDNS()
bp = Blueprint("admin", __name__, url_prefix="/admin")

_stats_cache_lock = threading.Lock()
_stats_cache: Dict[str, Dict[str, Any]] = {}


def _stats_poller_worker() -> None:
    """Фоновый сбор Docker stats (RAM/CPU), чтобы /admin/api/overview отвечал мгновенно (<40 мс)."""
    global _stats_cache
    while True:
        try:
            fresh = dm.get_containers_runtime_map(include_stats=True)
            with _stats_cache_lock:
                _stats_cache = fresh
        except Exception as exc:
            logger.debug("Stats poller warning: %s", exc)
        time.sleep(6)

USERNAME_RE = re.compile(r"^[a-z][a-z0-9._-]{1,23}$")
RESERVED_USERNAMES = {"admin", "api", "static", "login", "logout", "health", "well-known"}
MEM_RE = re.compile(r"^[1-9][0-9]{0,2}[mgMG]$")
ALLOWED_EDS_EXT = {".p12", ".pfx", ".cer", ".crt", ".pem", ".der", ".jks"}


def generate_password(length: int = 12) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


@app.after_request
def add_safari_no_cache_headers(response: Response) -> Response:
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    return response


def login_required(fn: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        if not session.get("admin_authenticated"):
            if request.path.startswith("/admin/api/"):
                return jsonify({"error": "Требуется авторизация"}), 401
            return redirect(url_for("admin.login_page"))
        # Подтягиваем актуальную роль из БД
        acc = db.get_account(session.get("admin_user", ""))
        if not acc:
            session.clear()
            if request.path.startswith("/admin/api/"):
                return jsonify({"error": "Учётная запись удалена"}), 401
            return redirect(url_for("admin.login_page"))
        session["admin_role"] = acc["role"]
        session["admin_perms"] = acc["permissions"]
        return fn(*args, **kwargs)

    return wrapper


def _has_perm(perm: str) -> bool:
    if session.get("admin_role") == "admin":
        return True
    perms = session.get("admin_perms") or {}
    return bool(perms.get(perm, False))


def admin_required(fn: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        if session.get("admin_role") != "admin":
            return jsonify({"error": "Недостаточно прав (требуется роль Администратор)"}), 403
        return fn(*args, **kwargs)

    return wrapper


def perm_required(perm: str) -> Callable[..., Any]:
    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if not _has_perm(perm):
                return jsonify({"error": "Недостаточно прав для этого действия"}), 403
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def _public_base_url() -> str:
    settings = db.get_settings()
    configured = (settings.get("public_base_url") or "").strip().rstrip("/")
    if configured:
        return configured
    scheme = request.headers.get("X-Forwarded-Proto", request.scheme)
    host = request.headers.get("Host", request.host)
    return f"{scheme}://{host}"


def _host_metrics() -> Dict[str, Any]:
    vm = psutil.virtual_memory()
    disk_path = str(Config.DATA_DIR) if Config.DATA_DIR.exists() else "/"
    du = psutil.disk_usage(disk_path)
    return {
        "cpu_percent": psutil.cpu_percent(interval=None),
        "cpu_cores": psutil.cpu_count(logical=True) or 1,
        "ram_used_gb": round((vm.total - vm.available) / (1024**3), 2),
        "ram_total_gb": round(vm.total / (1024**3), 2),
        "ram_percent": vm.percent,
        "disk_used_gb": round(du.used / (1024**3), 1),
        "disk_total_gb": round(du.total / (1024**3), 1),
        "disk_percent": du.percent,
    }


def _validate_username(username: str) -> str:
    u = (username or "").strip().lower()
    if not USERNAME_RE.match(u) or ".." in u or u.endswith("."):
        raise ValueError(
            "Логин должен начинаться с латинской буквы, содержать только a-z, 0-9, ., _ или - (2–24 символа, без «..» и точки в конце)."
        )
    if u in RESERVED_USERNAMES:
        raise ValueError(f"Логин '{u}' зарезервирован системой.")
    return u


def _validate_mem(mem: str) -> str:
    m = (mem or "2g").strip().lower()
    if not MEM_RE.match(m):
        raise ValueError("Лимит RAM должен быть в формате вроде 2g или 1536m.")
    return m


def _validate_cpus(val: Any) -> float:
    try:
        cpus = float(val)
    except (TypeError, ValueError):
        raise ValueError("Лимит CPU должен быть числом (например 2.0).")
    if cpus < 0.5 or cpus > 16.0:
        raise ValueError("Лимит CPU должен быть от 0.5 до 16.0.")
    return round(cpus, 2)


def _validate_expires_at(val: Any) -> str:
    s = str(val or "").strip()
    if not s:
        return ""
    try:
        datetime.strptime(s, "%Y-%m-%d")
    except ValueError:
        raise ValueError("Срок действия должен быть в формате ГГГГ-ММ-ДД (например 2027-01-31).")
    return s


def _expiry_info(user: Dict[str, Any]) -> Dict[str, Any]:
    exp = str(user.get("expires_at") or "").strip()
    if not exp:
        return {"expires_at": "", "expired": False, "days_left": None}
    try:
        exp_date = datetime.strptime(exp, "%Y-%m-%d").date()
        delta = (exp_date - date.today()).days
        return {"expires_at": exp, "expired": delta < 0, "days_left": delta}
    except ValueError:
        return {"expires_at": "", "expired": False, "days_left": None}


def _sync_user_external_access(user: Dict[str, Any], want_external: bool) -> Dict[str, Any]:
    """Включает или отключает персональный внешний поддомен br-xxxxxxxx.example.com через Cloudflare API.
    Удаляет строго ТОЛЬКО запись по сохранённому cf_record_id.
    """
    username = user["username"]
    settings = db.get_settings()
    cf_domain = (settings.get("cf_domain") or "example.com").strip().lower().lstrip("*.")
    cf_ip = (settings.get("cf_external_ip") or "").strip()
    cf_proxied = settings.get("cf_proxied") == "true"

    if want_external:
        if not (user.get("password") or "").strip():
            raise ValueError("Для внешнего доступа обязателен пароль! Снимите беспарольный вход и задайте пароль.")
        existing_host = (user.get("external_host") or "").strip()
        existing_rec_id = (user.get("cf_record_id") or "").strip()
        if existing_host and existing_rec_id:
            updated = db.update_user_external(username, True, existing_host, existing_rec_id) or user
            dm.write_external_nginx_vhost(username, existing_host)
            dm.reload_nginx()
            return updated
        if not cf_dns.is_configured():
            raise ValueError("Cloudflare API не настроен в .env сервера.")
        if not cf_ip:
            raise ValueError("Сначала укажите «Внешний IP сервера» в разделе «⚙ Настройки» → Cloudflare.")
        fqdn, rec_id = cf_dns.create_user_subdomain(
            domain=cf_domain,
            target_ip=cf_ip,
            proxied=cf_proxied,
            username_hint=username,
        )
        updated = db.update_user_external(username, True, fqdn, rec_id) or user
        dm.write_external_nginx_vhost(username, fqdn)
        dm.reload_nginx()
        return updated

    # Отключение внешнего доступа: удаляем DNS-запись строго по cf_record_id и убираем Nginx vhost
    rec_id = (user.get("cf_record_id") or "").strip()
    if rec_id:
        cf_dns.delete_record(cf_domain, rec_id)
    updated = db.update_user_external(username, False, "", "") or user
    dm.remove_external_nginx_vhost(username)
    dm.reload_nginx()
    return updated


# ---------- Страницы ----------

@app.route("/")
def root_redirect() -> Any:
    return redirect("/admin/")


@bp.route("/health")
def health() -> Any:
    return jsonify({"status": "ok"})


@bp.route("/manifest.webmanifest")
def pwa_manifest() -> Response:
    content = (Path(app.static_folder or "static") / "manifest.webmanifest").read_text(encoding="utf-8")
    return Response(content, mimetype="application/manifest+json; charset=utf-8")


@bp.route("/sw.js")
def pwa_service_worker() -> Response:
    content = (Path(app.static_folder or "static") / "sw.js").read_text(encoding="utf-8")
    resp = Response(content, mimetype="application/javascript; charset=utf-8")
    resp.headers["Service-Worker-Allowed"] = "/admin/"
    return resp


@bp.route("/login", methods=["GET", "POST"])
def login_page() -> Any:
    error = None
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        acc = db.verify_account(username, password)
        if acc:
            session["admin_authenticated"] = True
            session["admin_user"] = acc["username"]
            session["admin_role"] = acc["role"]
            session["admin_perms"] = acc["permissions"]
            return redirect(url_for("admin.dashboard"))
        error = "Неверный логин или пароль."
    return render_template("login.html", error=error)


@bp.route("/logout", methods=["POST"])
def logout() -> Any:
    session.clear()
    return redirect(url_for("admin.login_page"))


@bp.route("/")
@login_required
def dashboard() -> Any:
    return render_template(
        "dashboard.html",
        admin_user=session.get("admin_user", "admin"),
        admin_role=session.get("admin_role", "operator"),
        admin_perms=session.get("admin_perms", {}),
    )


# ---------- API ----------

@bp.route("/api/overview", methods=["GET"])
@login_required
def api_overview() -> Any:
    if _last_nginx_log_poll_ts is None or (time.time() - _last_nginx_log_poll_ts) >= 5:
        _sync_last_logins_from_nginx()
    users = db.list_users()
    # Мгновенный статус контейнеров (~15 мс) + фоново кэшированные RAM/CPU stats (0 мс)
    runtime_map = dm.get_containers_runtime_map(include_stats=False)
    with _stats_cache_lock:
        cached_stats = dict(_stats_cache)
    for uname, info in runtime_map.items():
        if info.get("status") == "running" and uname in cached_stats:
            cs = cached_stats[uname]
            info["mem_used_mb"] = cs.get("mem_used_mb", 0.0)
            info["mem_limit_mb"] = cs.get("mem_limit_mb", 0.0)
            info["cpu_percent"] = cs.get("cpu_percent", 0.0)
    base_url = _public_base_url()
    settings_now = db.get_settings()
    ext_base_url = (settings_now.get("external_base_url") or "").strip().rstrip("/")
    smb_host = Config.SMB_SHARE_HOST or request.headers.get("Host", request.host).split(":")[0]
    smb_name = Config.SMB_SHARE_NAME or "keys"

    enriched = []
    running_count = 0
    for u in users:
        rt = runtime_map.get(
            u["username"],
            {
                "container_id": "",
                "status": "not_created",
                "started_at": "",
                "mem_used_mb": 0.0,
                "mem_limit_mb": 0.0,
                "cpu_percent": 0.0,
            },
        )
        if rt["status"] == "running":
            running_count += 1
        eds_count = len(dm.list_eds_files(u["username"]))
        exp_meta = _expiry_info(u)
        ext_host = (u.get("external_host") or "").strip()
        if u.get("external_enabled") and ext_host:
            ext_acc_url = f"https://{ext_host}/{u['username']}/"
            ext_dl_url = f"https://{ext_host}/{u['username']}/downloads/"
        elif ext_base_url:
            ext_acc_url = f"{ext_base_url}/{u['username']}/"
            ext_dl_url = f"{ext_base_url}/{u['username']}/downloads/"
        else:
            ext_acc_url = ""
            ext_dl_url = ""
        ll_ip = (u.get("last_login_ip") or "").strip()
        ll_cc = (u.get("last_login_country") or "").strip()
        ll_cname = (u.get("last_login_country_name") or "").strip()
        if ll_ip and not ll_cname:
            ll_cc, ll_cname = geoip_helper.lookup_country(ll_ip, Config.DATA_DIR)
        enriched.append(
            {
                **u,
                **rt,
                **exp_meta,
                "eds_count": eds_count,
                "access_url": f"{base_url}/{u['username']}/",
                "downloads_url": f"{base_url}/{u['username']}/downloads/",
                "external_access_url": ext_acc_url,
                "external_downloads_url": ext_dl_url,
                "dl_smb_mac": f"smb://{smb_host}/dl_{u['username']}",
                "dl_smb_win": f"\\\\{smb_host}\\dl_{u['username']}",
                "last_login_country": ll_cc,
                "last_login_country_name": ll_cname,
                "last_login_country_flag": geoip_helper.country_flag(ll_cc),
                "bound_device_country_flag": geoip_helper.country_flag(u.get("bound_device_country", "")),
            }
        )

    img_info = dm.check_image_status()
    img_info["updating"] = _is_image_updating()
    img_info["update_available"] = db.get_settings().get("image_update_available") == "true"
    img_info["update_checked_at"] = db.get_settings().get("image_update_checked_at", "")

    return jsonify(
        {
            "me": {
                "username": session.get("admin_user", ""),
                "role": session.get("admin_role", "operator"),
                "permissions": session.get("admin_perms", {}),
            },
            "smb": {
                "host": smb_host,
                "share": smb_name,
                "mac_url": f"smb://{smb_host}/{smb_name}",
                "win_path": f"\\\\{smb_host}\\{smb_name}",
                "downloads_mac_url": f"smb://{smb_host}/downloads",
                "downloads_win_path": f"\\\\{smb_host}\\downloads",
            },
            "host": _host_metrics(),
            "image": img_info,
            "cloudflare": {
                "configured": cf_dns.is_configured(),
                "zone_id": Config.CF_ZONE_ID,
            },
            "settings": db.get_settings(),
            "summary": {
                "total_users": len(enriched),
                "running_users": running_count,
                "stopped_users": len(enriched) - running_count,
            },
            "users": enriched,
        }
    )


@bp.route("/api/users", methods=["POST"])
@login_required
@perm_required("create_users")
def api_create_user() -> Any:
    data = request.get_json(silent=True) or {}
    settings = db.get_settings()
    try:
        username = _validate_username(data.get("username", ""))
        if db.get_user(username):
            return jsonify({"error": f"Пользователь '{username}' уже существует."}), 409

        full_name = (data.get("full_name") or "").strip()
        passwordless = bool(data.get("passwordless", False))
        external_enabled = bool(data.get("external_enabled", False))
        if passwordless:
            password = ""
        else:
            password = (data.get("password") or "").strip() or generate_password()
        if external_enabled and not password:
            raise ValueError("Для внешнего доступа обязателен пароль! Снимите беспарольный вход и задайте пароль.")
        start_url = (data.get("start_url") if "start_url" in data else settings.get("default_start_url", "") or "").strip()
        mem_limit = _validate_mem(
            data.get("mem_limit") or settings.get("default_mem_limit", Config.DEFAULT_MEM_LIMIT)
        )
        cpus = _validate_cpus(
            data.get("cpus") or settings.get("default_cpus", Config.DEFAULT_CPUS)
        )
        shm_size = _validate_mem(
            data.get("shm_size") or settings.get("default_shm_size", Config.DEFAULT_SHM_SIZE)
        )
        expires_at = _validate_expires_at(data.get("expires_at", ""))
        auto_start = bool(data.get("start", True))

        user = db.create_user(
            username=username,
            full_name=full_name,
            password=password,
            start_url=start_url,
            mem_limit=mem_limit,
            cpus=cpus,
            shm_size=shm_size,
            expires_at=expires_at,
        )
        if external_enabled:
            try:
                user = _sync_user_external_access(user, True)
            except Exception:
                db.delete_user(username)
                raise
        _sync_user_policy_now(user)
        dm.create_or_recreate_container(user, start=auto_start)
        dm.sync_samba_user_shares(db.list_users())
        user["access_url"] = f"{_public_base_url()}/{username}/"
        return jsonify({"ok": True, "user": user}), 201
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        logger.exception("Create user failed")
        return jsonify({"error": f"Ошибка создания контейнера: {exc}"}), 500


@bp.route("/api/users/batch", methods=["POST"])
@login_required
@perm_required("create_users")
def api_batch_create_users() -> Any:
    data = request.get_json(silent=True) or {}
    settings = db.get_settings()
    try:
        prefix = (data.get("prefix") or "u").strip().lower()
        if not re.match(r"^[a-z][a-z0-9_-]{0,14}$", prefix):
            raise ValueError("Префикс должен начинаться с латинской буквы (например, u или user).")
        start_num = int(data.get("start_num", 1))
        count = int(data.get("count", 10))
        if count < 1 or count > 50:
            raise ValueError("За один раз можно создать от 1 до 50 пользователей.")
        mem_limit = _validate_mem(
            data.get("mem_limit") or settings.get("default_mem_limit", Config.DEFAULT_MEM_LIMIT)
        )
        cpus = _validate_cpus(
            data.get("cpus") or settings.get("default_cpus", Config.DEFAULT_CPUS)
        )
        shm_size = _validate_mem(
            data.get("shm_size") or settings.get("default_shm_size", Config.DEFAULT_SHM_SIZE)
        )
        start_url = (data.get("start_url") if "start_url" in data else settings.get("default_start_url", "") or "").strip()
        auto_start = bool(data.get("start", False))
        passwordless = bool(data.get("passwordless", True))

        created = []
        skipped = []
        base_url = _public_base_url()

        for idx in range(start_num, start_num + count):
            uname = f"{prefix}{idx}"
            if db.get_user(uname):
                skipped.append(uname)
                continue
            pwd = "" if passwordless else generate_password()
            user = db.create_user(
                username=uname,
                full_name=f"Сотрудник {idx}",
                password=pwd,
                start_url=start_url,
                mem_limit=mem_limit,
                cpus=cpus,
                shm_size=shm_size,
            )
            _sync_user_policy_now(user)
            dm.create_or_recreate_container(user, start=auto_start)
            user["access_url"] = f"{base_url}/{uname}/"
            created.append(user)

        dm.sync_samba_user_shares(db.list_users())
        return jsonify({"ok": True, "created": created, "skipped": skipped}), 201
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        logger.exception("Batch create failed")
        return jsonify({"error": f"Ошибка массового создания: {exc}"}), 500


@bp.route("/api/users/<username>", methods=["PUT"])
@login_required
@perm_required("edit_users")
def api_update_user(username: str) -> Any:
    existing = db.get_user(username)
    if not existing:
        return jsonify({"error": "Пользователь не найден"}), 404
    data = request.get_json(silent=True) or {}
    try:
        full_name = data.get("full_name")
        if full_name is not None:
            full_name = full_name.strip()
        password = data.get("password")
        if data.get("passwordless") is True:
            password = ""
        elif password is not None:
            password = password.strip()
        start_url = data.get("start_url")
        if start_url is not None:
            start_url = start_url.strip()
        mem_limit = _validate_mem(data["mem_limit"]) if "mem_limit" in data else None
        cpus = _validate_cpus(data["cpus"]) if "cpus" in data else None
        shm_size = _validate_mem(data["shm_size"]) if "shm_size" in data else None
        expires_at = _validate_expires_at(data["expires_at"]) if "expires_at" in data else None
        want_external = data.get("external_enabled") if "external_enabled" in data else None
        effective_password = existing.get("password", "") if password is None else password
        effective_external = bool(existing.get("external_enabled")) if want_external is None else bool(want_external)
        if effective_external and not (effective_password or "").strip():
            raise ValueError("Для внешнего доступа обязателен пароль! Снимите беспарольный вход и задайте пароль.")

        updated = db.update_user(
            username=username,
            full_name=full_name,
            password=password,
            start_url=start_url,
            mem_limit=mem_limit,
            cpus=cpus,
            shm_size=shm_size,
            expires_at=expires_at,
        )
        if want_external is not None and updated is not None:
            updated = _sync_user_external_access(updated, bool(want_external))
        runtime = dm.get_containers_runtime_map(include_stats=False).get(username, {})
        was_running = runtime.get("status") == "running"
        dm.create_or_recreate_container(updated, start=was_running)  # type: ignore[arg-type]
        return jsonify({"ok": True, "user": updated})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        logger.exception("Update user failed")
        return jsonify({"error": f"Ошибка обновления: {exc}"}), 500


@bp.route("/api/users/<username>", methods=["DELETE"])
@login_required
@perm_required("delete_users")
def api_delete_user(username: str) -> Any:
    u = db.get_user(username)
    if not u:
        return jsonify({"error": "Пользователь не найден"}), 404
    delete_data = request.args.get("delete_data", "0") in ("1", "true", "yes")
    try:
        if u.get("cf_record_id"):
            cf_domain = (db.get_settings().get("cf_domain") or "example.com").strip().lower().lstrip("*.")
            cf_dns.delete_record(cf_domain, u["cf_record_id"])
        dm.delete_user_resources(username, delete_data=delete_data)
        db.delete_user(username)
        dm.sync_samba_user_shares(db.list_users())
        return jsonify({"ok": True})
    except Exception as exc:
        logger.exception("Delete user failed")
        return jsonify({"error": f"Ошибка удаления: {exc}"}), 500


@bp.route("/api/users/<username>/external", methods=["POST"])
@login_required
@perm_required("edit_users")
def api_toggle_user_external(username: str) -> Any:
    user = db.get_user(username)
    if not user:
        return jsonify({"error": "Пользователь не найден"}), 404
    data = request.get_json(silent=True) or {}
    want_external = bool(data.get("enabled", False))
    generated_pwd = ""
    try:
        if want_external and not (user.get("password") or "").strip():
            generated_pwd = generate_password(12)
            user = db.update_user(username=username, password=generated_pwd) or user
        updated = _sync_user_external_access(user, want_external)
        runtime = dm.get_containers_runtime_map(include_stats=False).get(username, {})
        was_running = runtime.get("status") == "running"
        dm.create_or_recreate_container(updated, start=was_running)
        return jsonify({"ok": True, "user": updated, "generated_password": generated_pwd})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        logger.exception("Toggle external failed for %s", username)
        return jsonify({"error": f"Ошибка переключения внешнего доступа: {exc}"}), 500


@bp.route("/api/users/<username>/<action>", methods=["POST"])
@login_required
def api_user_action(username: str, action: str) -> Any:
    user = db.get_user(username)
    if not user:
        return jsonify({"error": "Пользователь не найден"}), 404
    try:
        if action == "start":
            if _expiry_info(user)["expired"]:
                return jsonify({"error": f"Срок действия доступа истёк ({user.get('expires_at')}). Продлите срок в ✏️ Изм."}), 403
            dm.start_user(user)
        elif action == "stop":
            dm.stop_user(username)
        elif action == "restart":
            dm.restart_user(user)
        elif action == "restart-ncalayer":
            dm.restart_ncalayer(username)
        else:
            return jsonify({"error": "Неизвестное действие"}), 400
        return jsonify({"ok": True})
    except Exception as exc:
        logger.exception("Action %s failed for %s", action, username)
        return jsonify({"error": f"Ошибка выполнения ({action}): {exc}"}), 500


@bp.route("/api/users/bulk/<action>", methods=["POST"])
@login_required
def api_bulk_action(action: str) -> Any:
    users = db.list_users()
    errors = []
    affected = 0
    if action == "restart-all":
        runtime_map = dm.get_containers_runtime_map(include_stats=False)
        for u in users:
            if runtime_map.get(u["username"], {}).get("status") == "running":
                try:
                    dm.restart_user(u)
                    affected += 1
                except Exception as exc:
                    errors.append(f"{u['username']}: {exc}")
        return jsonify({"ok": len(errors) == 0, "count": affected, "errors": errors})

    for u in users:
        try:
            if action == "start-all":
                dm.start_user(u)
                affected += 1
            elif action == "stop-all":
                dm.stop_user(u["username"])
                affected += 1
            else:
                return jsonify({"error": "Неизвестное действие"}), 400
        except Exception as exc:
            errors.append(f"{u['username']}: {exc}")
    return jsonify({"ok": len(errors) == 0, "count": affected, "errors": errors})


# ---------- Ключи ЭЦП (.p12) ----------

@bp.route("/api/users/<username>/eds", methods=["GET"])
@login_required
def api_list_eds(username: str) -> Any:
    if not db.get_user(username):
        return jsonify({"error": "Пользователь не найден"}), 404
    return jsonify({"files": dm.list_eds_files(username)})


@bp.route("/api/users/<username>/eds", methods=["POST"])
@login_required
@perm_required("manage_eds")
def api_upload_eds(username: str) -> Any:
    if not db.get_user(username):
        return jsonify({"error": "Пользователь не найден"}), 404
    if "files" not in request.files:
        return jsonify({"error": "Файлы не переданы"}), 400

    eds_dir = dm.user_eds_dir(username)
    eds_dir.mkdir(parents=True, exist_ok=True)

    saved = []
    for f in request.files.getlist("files"):
        if not f or not f.filename:
            continue
        safe_name = secure_filename(f.filename)
        if not safe_name:
            continue
        ext = Path(safe_name).suffix.lower()
        if ext not in ALLOWED_EDS_EXT:
            return (
                jsonify(
                    {
                        "error": f"Недопустимое расширение файла '{safe_name}'. Разрешены: {', '.join(sorted(ALLOWED_EDS_EXT))}"
                    }
                ),
                400,
            )
        target = eds_dir / safe_name
        f.save(str(target))
        saved.append(safe_name)

    return jsonify({"ok": True, "saved": saved, "files": dm.list_eds_files(username)})


@bp.route("/api/users/<username>/eds/<filename>", methods=["DELETE"])
@login_required
@perm_required("manage_eds")
def api_delete_eds(username: str, filename: str) -> Any:
    if not db.get_user(username):
        return jsonify({"error": "Пользователь не найден"}), 404
    safe_name = secure_filename(filename)
    target = dm.user_eds_dir(username) / safe_name
    if target.exists() and target.is_file():
        target.unlink()
    return jsonify({"ok": True, "files": dm.list_eds_files(username)})


# ---------- Экспорт TXT / CSV и Настройки ----------

@bp.route("/api/users/<username>/config.txt", methods=["GET"])
@login_required
def api_user_config_txt(username: str) -> Response:
    u = db.get_user(username)
    if not u:
        return jsonify({"error": "Пользователь не найден"}), 404  # type: ignore[return-value]
    base_url = _public_base_url()
    ext_base_url = (db.get_settings().get("external_base_url") or "").strip().rstrip("/")
    smb_host = Config.SMB_SHARE_HOST or request.headers.get("Host", request.host).split(":")[0]
    smb_name = Config.SMB_SHARE_NAME or "keys"
    access_url = f"{base_url}/{u['username']}/"
    downloads_url = f"{base_url}/{u['username']}/downloads/"
    dl_win = f"\\\\{smb_host}\\dl_{u['username']}"
    dl_mac = f"smb://{smb_host}/dl_{u['username']}"
    keys_win = f"\\\\{smb_host}\\{smb_name}"
    keys_mac = f"smb://{smb_host}/{smb_name}"

    title = f"{u['username']} — {u['full_name']}" if u.get("full_name") else u["username"]
    is_ext_user = bool(u.get("external_enabled")) and bool((u.get("external_host") or "").strip())

    if is_ext_user:
        ext_h = u["external_host"].strip()
        lines = [
            "Доступ к ресурсам компании",
            f"Рабочий браузер Chrome ({title})",
            "=" * 56,
            "",
            "*ИНСТРУКЦИЯ (ПРОЧТИТЕ ПЕРЕД ВХОДОМ):*",
            "1. Как войти в рабочий браузер:",
            "   - Откройте «Ссылку на браузер» (внизу файла) в Chrome, Safari или Edge",
            "     в ОБЫЧНОМ окне (НЕ в режиме «Инкогнито»).",
            "   - В появившемся окне авторизации введите Логин и Пароль.",
            "   - После входа откроется настроенный рабочий браузер Chrome.",
            "     Основные рабочие сайты закреплены на панели закладок.",
            "2. Как забрать скачанные файлы:",
            "   - Все файлы, скачанные внутри рабочего браузера, сразу доступны по ссылке",
            "     «Скачанные файлы (веб)» — откройте её и введите те же Логин и Пароль.",
            "3. Клавиатура:",
            "   - Переключение раскладки (RU/EN) внутри браузера: Alt + Shift.",
            "4. Правила безопасности и ограничения:",
        ]
        if u.get("device_lock_enabled"):
            lines.extend(
                [
                    "   - *ПРИВЯЗКА СТРОГО К ОДНОМУ УСТРОЙСТВУ:* при первом входе учётная запись автоматически",
                    "     привязывается к вашему компьютеру и браузеру. Не открывайте ссылку в режиме",
                    "     «Инкогнито» и не очищайте cookie — иначе вход заблокируется.",
                    "     Вход с других компьютеров, телефонов или других браузеров запрещён.",
                    "     Передавать ссылку, логин и пароль третьим лицам запрещено.",
                    "     Для переноса доступа на другое устройство обратитесь к администратору.",
                ]
            )
        else:
            lines.append("   - Учётная запись персональная — передавать ссылку, логин и пароль третьим лицам запрещено.")
        if u.get("whitelist_enabled"):
            lines.append("   - *БЕЛЫЙ СПИСОК САЙТОВ:* открыт доступ только к разрешённым рабочим ресурсам компании, остальные сайты заблокированы.")
        lines.extend(
            [
                "   - Все подключения и посещаемые рабочие страницы фиксируются в журнале безопасности.",
                "",
                "=" * 56,
                "*ДАННЫЕ ДЛЯ ВХОДА:*",
                f"Ссылка на браузер:     https://{ext_h}/{u['username']}/",
                f"Скачанные файлы (веб): https://{ext_h}/{u['username']}/downloads/",
                f"Логин:  {u['username']}",
                f"Пароль: {u.get('password') or ''}",
            ]
        )
        if u.get("expires_at"):
            lines.append(f"Доступ действует до: {u['expires_at']}")
        lines.append("")
    else:
        lines = [
            "Доступ к ресурсам компании",
            f"Рабочий браузер Chrome ({title})",
            "=" * 56,
            "",
            "*ИНСТРУКЦИЯ (ПРОЧТИТЕ ПЕРЕД ВХОДОМ):*",
            "1. Как войти в рабочий браузер:",
            (
                "   - Откройте «Ссылку на браузер» (внизу файла) в Chrome, Safari или Edge — в ОБЫЧНОМ окне (НЕ в режиме «Инкогнито») — и введите Логин и Пароль."
                if u.get("password")
                else "   - Просто откройте «Ссылку на браузер» (внизу файла) в Chrome, Safari или Edge — в ОБЫЧНОМ окне (НЕ в режиме «Инкогнито») — вход выполняется без пароля."
            ),
            "   - Основные рабочие сайты закреплены на панели закладок вверху окна.",
            "2. Как забрать скачанные файлы и подключить папки:",
            "   - Через браузер: откройте ссылку «Веб-загрузки (HTTPS)».",
            "   - Windows: скопируйте путь \\\\... в адресную строку Проводника и нажмите Enter",
            "     (если Windows 11 запросит логин/пароль — логин: keys, пароль: keys).",
            "   - macOS:   Finder -> Cmd + K -> вставьте smb://... -> Подключиться как Гость.",
            "3. Клавиатура:",
            "   - Переключение раскладки (RU/EN) внутри браузера: Alt + Shift.",
            "4. Правила безопасности и ограничения:",
        ]
        if u.get("device_lock_enabled"):
            lines.extend(
                [
                    "   - *ПРИВЯЗКА СТРОГО К ОДНОМУ УСТРОЙСТВУ:* при первом входе учётная запись автоматически",
                    "     привязывается к вашему компьютеру и браузеру (не используйте режим «Инкогнито»",
                    "     и не очищайте cookie). Вход с других устройств будет заблокирован —",
                    "     для переноса доступа обратитесь к администратору.",
                ]
            )
        else:
            lines.append("   - Учётная запись персональная — передавать ссылку и доступ третьим лицам запрещено.")
        if u.get("whitelist_enabled"):
            lines.append("   - *БЕЛЫЙ СПИСОК САЙТОВ:* открыт доступ только к разрешённым рабочим ресурсам компании, остальные сайты заблокированы.")
        lines.extend(
            [
                "   - Все подключения и посещаемые рабочие страницы фиксируются в журнале безопасности.",
                "",
                "=" * 56,
                "*ДАННЫЕ ДЛЯ ВХОДА:*",
                f"Ссылка на браузер (офис):  {access_url}",
                f"Веб-загрузки (HTTPS):      {downloads_url}",
            ]
        )
        if ext_base_url:
            lines.append(f"Внешняя ссылка (удалёнка): {ext_base_url}/{u['username']}/")
            lines.append(f"Внешние загрузки (HTTPS):  {ext_base_url}/{u['username']}/downloads/")
        if u.get("password"):
            lines.append(f"Логин:  {u['username']}")
            lines.append(f"Пароль: {u['password']}")
        else:
            lines.append("Вход:   без пароля по ссылке")
        if u.get("expires_at"):
            lines.append(f"Доступ действует до: {u['expires_at']}")
        lines.extend(
            [
                "",
                "Личная папка загрузок (файлы, скачанные в браузере):",
                f"  Windows: {dl_win}",
                f"  macOS:   {dl_mac}",
                "",
                "Общая папка ключей ЭЦП (.p12):",
                f"  Windows: {keys_win}",
                f"  macOS:   {keys_mac}",
                "",
            ]
        )
    content = "\ufeff" + "\r\n".join(lines)
    filename = f"chrome_{u['username']}.txt"
    return Response(
        content,
        mimetype="text/plain; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-cache, no-store, must-revalidate",
        },
    )


@bp.route("/api/users/export.csv", methods=["GET"])
@login_required
def api_export_csv() -> Response:
    users = db.list_users()
    base_url = _public_base_url()
    output = io.StringIO()
    output.write("\ufeff")  # BOM для корректного открытия русского текста в Excel
    writer = csv.writer(output, delimiter=";")
    writer.writerow(["Логин", "ФИО / Комментарий", "Ссылка", "Пароль", "RAM", "CPU", "Последний вход"])
    for u in users:
        writer.writerow(
            [
                u["username"],
                u["full_name"],
                f"{base_url}/{u['username']}/",
                u["password"] or "(без пароля)",
                u["mem_limit"],
                u["cpus"],
                u.get("last_login_at") or "",
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=chrome_remote_users.csv"},
    )


@bp.route("/api/settings", methods=["GET", "PUT"])
@login_required
def api_settings() -> Any:
    if request.method == "GET":
        return jsonify(db.get_settings())
    if not _has_perm("manage_settings"):
        return jsonify({"error": "Недостаточно прав"}), 403
    data = request.get_json(silent=True) or {}
    allowed_keys = {
        "public_base_url",
        "external_base_url",
        "cf_domain",
        "cf_external_ip",
        "cf_proxied",
        "default_start_url",
        "default_mem_limit",
        "default_cpus",
        "default_shm_size",
        "auto_stop_enabled",
        "auto_stop_time",
        "auto_update_enabled",
        "auto_update_day",
        "auto_update_time",
        "bookmark_bar_enabled",
        "managed_bookmarks",
        "allowed_urls",
        "whitelist_default_new",
        "ignore_cert_errors",
    }
    prev_settings = db.get_settings()
    updates: Dict[str, str] = {}
    for k in allowed_keys:
        if k in data:
            val = str(data[k]).strip()
            if k in ("public_base_url", "external_base_url"):
                val = val.rstrip("/")
            updates[k] = val
    new_settings = db.update_settings(updates)
    if any(k in updates for k in ("bookmark_bar_enabled", "managed_bookmarks", "allowed_urls")):
        need_reload_bm = "managed_bookmarks" in updates
        threading.Thread(
            target=_sync_all_policies_now,
            args=(dict(new_settings), need_reload_bm),
            daemon=True,
            name="sync-policies-settings",
        ).start()
    if "ignore_cert_errors" in updates and updates["ignore_cert_errors"] != prev_settings.get("ignore_cert_errors", "true"):
        ic_enabled = updates["ignore_cert_errors"] == "true"
        threading.Thread(
            target=dm.sync_ignore_cert_errors,
            args=(db.list_users(), ic_enabled),
            daemon=True,
            name="sync-ignore-certs",
        ).start()
    return jsonify({"ok": True, "settings": new_settings})


# ---------- Смена пароля и учётные записи панели (Админ / Дежурный) ----------

@bp.route("/api/me/password", methods=["POST"])
@login_required
def api_change_my_password() -> Any:
    data = request.get_json(silent=True) or {}
    current_pwd = data.get("current_password") or ""
    new_pwd = (data.get("new_password") or "").strip()
    if len(new_pwd) < 6:
        return jsonify({"error": "Новый пароль должен быть не короче 6 символов."}), 400
    me = session.get("admin_user", "")
    if not db.verify_account(me, current_pwd):
        return jsonify({"error": "Текущий пароль указан неверно."}), 400
    db.update_account_password(me, new_pwd)
    return jsonify({"ok": True})


@bp.route("/api/accounts", methods=["GET"])
@login_required
@perm_required("manage_accounts")
def api_list_accounts() -> Any:
    return jsonify({"accounts": db.list_accounts()})


@bp.route("/api/accounts", methods=["POST"])
@login_required
@perm_required("manage_accounts")
def api_create_account() -> Any:
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip().lower()
    password = (data.get("password") or "").strip()
    role = (data.get("role") or "operator").strip()
    full_name = (data.get("full_name") or "").strip()
    permissions = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}

    if not re.match(r"^[a-z][a-z0-9_.-]{1,23}$", username):
        return jsonify({"error": "Логин должен начинаться с латинской буквы (2–24 символа: a-z, 0-9, _, -, .)."}), 400
    if len(password) < 6:
        return jsonify({"error": "Пароль должен быть не короче 6 символов."}), 400
    if role not in ("admin", "operator"):
        return jsonify({"error": "Роль должна быть 'admin' или 'operator'."}), 400
    if role == "admin" and session.get("admin_role") != "admin":
        return jsonify({"error": "Только Администратор может создавать учётки с ролью Администратор."}), 403
    if db.get_account(username):
        return jsonify({"error": f"Учётная запись '{username}' уже существует."}), 409

    acc = db.create_account(
        username=username,
        password=password,
        role=role,
        full_name=full_name,
        permissions=permissions,
    )
    return jsonify({"ok": True, "account": acc}), 201


@bp.route("/api/accounts/<username>", methods=["PUT"])
@login_required
@perm_required("manage_accounts")
def api_update_account(username: str) -> Any:
    acc = db.get_account(username)
    if not acc:
        return jsonify({"error": "Учётная запись не найдена."}), 404
    is_caller_admin = session.get("admin_role") == "admin"
    if acc["role"] == "admin" and not is_caller_admin:
        return jsonify({"error": "Только Администратор может изменять учётку Администратора."}), 403

    data = request.get_json(silent=True) or {}
    new_role = (data.get("role") or acc["role"]).strip()
    new_full_name = data.get("full_name")
    new_perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else None

    if new_role not in ("admin", "operator"):
        return jsonify({"error": "Роль должна быть 'admin' или 'operator'."}), 400
    if new_role == "admin" and not is_caller_admin:
        return jsonify({"error": "Только Администратор может назначать роль Администратор."}), 403
    if acc["username"] == session.get("admin_user") and new_role != acc["role"]:
        return jsonify({"error": "Нельзя понизить собственную роль."}), 400
    if acc["role"] == "admin" and new_role != "admin" and db.count_admins() <= 1:
        return jsonify({"error": "Нельзя снять роль у последнего администратора."}), 400

    updated = db.update_account(
        username=username,
        role=new_role,
        full_name=new_full_name,
        permissions=new_perms,
    )
    return jsonify({"ok": True, "account": updated})


@bp.route("/api/accounts/<username>/password", methods=["PUT"])
@login_required
@perm_required("manage_accounts")
def api_reset_account_password(username: str) -> Any:
    data = request.get_json(silent=True) or {}
    new_pwd = (data.get("new_password") or "").strip()
    if len(new_pwd) < 6:
        return jsonify({"error": "Новый пароль должен быть не короче 6 символов."}), 400
    acc = db.get_account(username)
    if not acc:
        return jsonify({"error": "Учётная запись не найдена."}), 404
    if acc["role"] == "admin" and session.get("admin_role") != "admin":
        return jsonify({"error": "Только Администратор может менять пароль Администратору."}), 403
    db.update_account_password(username, new_pwd)
    return jsonify({"ok": True})


@bp.route("/api/accounts/<username>", methods=["DELETE"])
@login_required
@perm_required("manage_accounts")
def api_delete_account(username: str) -> Any:
    acc = db.get_account(username)
    if not acc:
        return jsonify({"error": "Учётная запись не найдена."}), 404
    if acc["role"] == "admin" and session.get("admin_role") != "admin":
        return jsonify({"error": "Только Администратор может удалять Администратора."}), 403
    if acc["username"] == session.get("admin_user"):
        return jsonify({"error": "Нельзя удалить собственную учётную запись."}), 400
    if acc["role"] == "admin" and db.count_admins() <= 1:
        return jsonify({"error": "Нельзя удалить последнего администратора."}), 400
    db.delete_account(username)
    return jsonify({"ok": True})


# ---------- Обновление базового образа Chrome + NCALayer ----------

_update_lock_path = Config.DATA_DIR / "image_update.lock"
_update_state_file = Config.DATA_DIR / "image_update_running"


def _is_image_updating() -> bool:
    return _update_state_file.exists()


def _run_image_update_job(trigger: str = "manual") -> bool:
    Config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    lock_fd = open(str(_update_lock_path), "w")
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lock_fd.close()
        return False

    def _worker() -> None:
        try:
            _update_state_file.write_text(trigger, encoding="utf-8")
            db.update_settings({"last_update_status": f"Выполняется обновление ({trigger})…"})
            res = dm.rebuild_chrome_image_and_recreate_users(db.list_users())
            now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
            err_count = len(res.get("errors") or [])
            cnt = len(res.get("recreated") or [])
            status_msg = (
                f"Успешно ({cnt} конт.)" if err_count == 0 else f"Завершено с ошибками ({err_count})"
            )
            db.update_settings(
                {
                    "last_update_at": now_str,
                    "last_update_status": status_msg,
                    "image_update_available": "false",
                }
            )
            logger.info("Обновление образа завершено: %s", status_msg)
        except Exception as exc:
            now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
            db.update_settings({"last_update_at": now_str, "last_update_status": f"Ошибка: {exc}"})
            logger.exception("Ошибка обновления образа")
        finally:
            _update_state_file.unlink(missing_ok=True)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
                lock_fd.close()
            except Exception:
                pass

    t = threading.Thread(target=_worker, daemon=True)
    t.start()
    return True


@bp.route("/api/image/update", methods=["POST"])
@login_required
@perm_required("manage_settings")
def api_trigger_image_update() -> Any:
    if _is_image_updating():
        return jsonify({"error": "Обновление образа уже выполняется в фоне."}), 409
    started = _run_image_update_job(trigger="вручную")
    if not started:
        return jsonify({"error": "Обновление образа уже выполняется."}), 409
    return jsonify({"ok": True, "message": "Обновление образа Chrome + NCALayer запущено в фоне (2–4 минуты)."})


@bp.route("/api/image/check-update", methods=["POST"])
@login_required
def api_check_image_update() -> Any:
    res = dm.check_base_image_update()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
    if res.get("checked"):
        db.update_settings(
            {
                "image_update_available": "true" if res.get("update_available") else "false",
                "image_update_checked_at": now_str,
            }
        )
    return jsonify({"ok": True, **res, "checked_at": now_str})


# ---------- Журнал посещённых страниц и Блеклист (глобальный и по пользователям) ----------

@bp.route("/api/history", methods=["GET"])
@login_required
@perm_required("manage_settings")
def api_history() -> Any:
    target_user = (request.args.get("user") or "all").strip().lower()
    query = (request.args.get("q") or "").strip().lower()
    try:
        limit = max(20, min(500, int(request.args.get("limit", "200"))))
    except ValueError:
        limit = 200

    users = db.list_users()
    user_map = {u["username"]: u for u in users}
    selected = (
        [user_map[target_user]]
        if target_user != "all" and target_user in user_map
        else users
    )

    per_user_limit = limit if len(selected) == 1 else max(40, min(150, limit // max(1, len(selected)) + 30))
    all_items: List[Dict[str, Any]] = []
    for u in selected:
        uname = u["username"]
        for item in dm.read_user_history(uname, limit=per_user_limit):
            item["full_name"] = u.get("full_name", "")
            if query:
                hay = f"{item['domain']} {item['url']} {item['title']} {uname} {item['full_name']}".lower()
                if query not in hay:
                    continue
            all_items.append(item)

    all_items.sort(key=lambda x: x["ts"], reverse=True)
    settings = db.get_settings()
    global_blocked = db.parse_blocked_urls(settings.get("blocked_urls", ""))
    user_blocked = {
        u["username"]: db.parse_blocked_urls(u.get("blocked_urls", ""))
        for u in users
    }

    return jsonify(
        {
            "items": all_items[:limit],
            "global_blocked": global_blocked,
            "user_blocked": user_blocked,
        }
    )


@bp.route("/api/blocklist", methods=["GET", "PUT"])
@login_required
@perm_required("manage_settings")
def api_blocklist() -> Any:
    users = db.list_users()
    settings = db.get_settings()
    global_blocked = db.parse_blocked_urls(settings.get("blocked_urls", ""))

    if request.method == "GET":
        return jsonify(
            {
                "global_blocked": global_blocked,
                "user_blocked": {
                    u["username"]: db.parse_blocked_urls(u.get("blocked_urls", ""))
                    for u in users
                },
            }
        )

    data = request.get_json(silent=True) or {}
    scope = (data.get("scope") or "global").strip().lower()
    action = (data.get("action") or "set").strip().lower()

    if scope == "global":
        if action == "add":
            domain = db.parse_blocked_urls(data.get("domain", ""))
            new_list = db.parse_blocked_urls(global_blocked + domain)
        elif action == "remove":
            rem = set(db.parse_blocked_urls(data.get("domain", "")))
            new_list = [x for x in global_blocked if x not in rem]
        else:
            new_list = db.parse_blocked_urls(data.get("urls", ""))
        db.update_settings({"blocked_urls": "\n".join(new_list)})
        dm.sync_all_chrome_policies(
            users,
            new_list,
            db.parse_blocked_urls,
            global_allowed=db.parse_blocked_urls(db.get_settings().get("allowed_urls", "")),
            bookmark_bar_enabled=db.get_settings().get("bookmark_bar_enabled", "true") == "true",
            managed_bookmarks=db.parse_managed_bookmarks(db.get_settings().get("managed_bookmarks", "")),
        )
        global_blocked = new_list
    else:
        u = db.get_user(scope)
        if not u:
            return jsonify({"error": f"Пользователь '{scope}' не найден"}), 404
        cur_u = db.parse_blocked_urls(u.get("blocked_urls", ""))
        if action == "add":
            domain = db.parse_blocked_urls(data.get("domain", ""))
            new_u = db.parse_blocked_urls(cur_u + domain)
        elif action == "remove":
            rem = set(db.parse_blocked_urls(data.get("domain", "")))
            new_u = [x for x in cur_u if x not in rem]
        else:
            new_u = db.parse_blocked_urls(data.get("urls", ""))
        db.update_user_blocked_urls(scope, new_u)
        u_obj = db.get_user(scope) or {}
        st = db.get_settings()
        dm.sync_chrome_policy(
            scope,
            global_blocked,
            new_u,
            whitelist_enabled=bool(u_obj.get("whitelist_enabled")),
            global_allowed=db.parse_blocked_urls(st.get("allowed_urls", "")),
            user_allowed=db.parse_blocked_urls(u_obj.get("allowed_urls", "")),
            bookmark_bar_enabled=st.get("bookmark_bar_enabled", "true") == "true",
            managed_bookmarks=db.parse_managed_bookmarks(st.get("managed_bookmarks", "")),
        )

    refreshed_users = db.list_users()
    return jsonify(
        {
            "ok": True,
            "global_blocked": global_blocked,
            "user_blocked": {
                u["username"]: db.parse_blocked_urls(u.get("blocked_urls", ""))
                for u in refreshed_users
            },
        }
    )


app.register_blueprint(bp)


# ---------- Персональные веб-загрузки по HTTPS (/<username>/downloads/) ----------

def _check_downloads_auth(user: Dict[str, Any]) -> Optional[Response]:
    if _expiry_info(user)["expired"]:
        return Response(
            "Срок действия вашей учётной записи истёк. Обратитесь к администратору.",
            status=403,
            mimetype="text/plain; charset=utf-8",
        )
    pwd = (user.get("password") or "").strip()
    if not pwd:
        return None
    auth = request.authorization
    if not auth or not hmac.compare_digest(auth.username or "", user["username"]) or not hmac.compare_digest(auth.password or "", pwd):
        return Response(
            "Требуется авторизация (логин и пароль от вашего браузера)",
            status=401,
            headers={"WWW-Authenticate": f'Basic realm="Downloads ({user["username"]})"'},
        )
    return None


@app.route("/downloads/<username>/", methods=["GET"])
def user_web_downloads_page(username: str) -> Any:
    user = db.get_user(username)
    if not user:
        return Response("Пользователь не найден", status=404, mimetype="text/plain; charset=utf-8")
    auth_resp = _check_downloads_auth(user)
    if auth_resp is not None:
        return auth_resp

    dl_dir = Config.DATA_DIR / "downloads" / username
    dl_dir.mkdir(parents=True, exist_ok=True)
    files: List[Dict[str, Any]] = []
    for p in sorted(dl_dir.iterdir(), key=lambda x: x.stat().st_mtime if x.exists() else 0, reverse=True):
        if p.is_file() and not p.name.startswith("."):
            st = p.stat()
            size = st.st_size
            if size >= 1024 * 1024:
                size_str = f"{size / (1024 * 1024):.1f} МБ"
            elif size >= 1024:
                size_str = f"{size / 1024:.1f} КБ"
            else:
                size_str = f"{size} Б"
            files.append(
                {
                    "name": p.name,
                    "size_str": size_str,
                    "modified": datetime.fromtimestamp(st.st_mtime).strftime("%d.%m.%Y %H:%M"),
                }
            )
    return render_template("downloads.html", user=user, files=files)


@app.route("/downloads/<username>/file/<path:filename>", methods=["GET"])
def user_web_downloads_file(username: str, filename: str) -> Any:
    user = db.get_user(username)
    if not user:
        return Response("Пользователь не найден", status=404)
    auth_resp = _check_downloads_auth(user)
    if auth_resp is not None:
        return auth_resp
    dl_dir = (Config.DATA_DIR / "downloads" / username).resolve()
    target = (dl_dir / filename).resolve()
    if dl_dir not in target.parents or not target.is_file():
        return Response("Файл не найден", status=404)
    return send_from_directory(str(dl_dir), target.name, as_attachment=True)


@app.route("/downloads/<username>/delete", methods=["POST"])
def user_web_downloads_delete(username: str) -> Any:
    user = db.get_user(username)
    if not user:
        return Response("Пользователь не найден", status=404)
    auth_resp = _check_downloads_auth(user)
    if auth_resp is not None:
        return auth_resp
    filename = (request.form.get("filename") or "").strip()
    if filename:
        dl_dir = (Config.DATA_DIR / "downloads" / username).resolve()
        target = (dl_dir / filename).resolve()
        if dl_dir in target.parents and target.is_file():
            try:
                target.unlink()
            except OSError:
                pass
    return redirect(f"/{username}/downloads/")


# ---------- Привязка устройства (Device Binding) + GeoIP + История подключений ----------

_DEVICE_COOKIE_NAME = "crh_dev"


def _sign_device_id(device_id: str) -> str:
    mac = hmac.new(
        Config.SECRET_KEY.encode("utf-8"),
        device_id.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:16]
    return f"{device_id}.{mac}"


def _extract_valid_device_id() -> str:
    raw = (request.cookies.get(_DEVICE_COOKIE_NAME) or "").strip()
    if "." not in raw:
        return ""
    dev_id, sig = raw.split(".", 1)
    if not dev_id.startswith("dev-") or len(dev_id) < 10:
        return ""
    expected = hmac.new(
        Config.SECRET_KEY.encode("utf-8"),
        dev_id.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:16]
    if hmac.compare_digest(sig, expected):
        return dev_id
    return ""


def _build_device_cookie_header(device_id: str) -> str:
    token = _sign_device_id(device_id)
    return f"{_DEVICE_COOKIE_NAME}={token}; Path=/; Max-Age=31536000; HttpOnly; Secure; SameSite=Lax"


def _client_ip_from_headers() -> str:
    real_ip = (request.headers.get("X-Real-IP") or "").strip()
    if real_ip:
        return real_ip
    xff = (request.headers.get("X-Forwarded-For") or "").strip()
    if xff:
        return xff.split(",")[0].strip()
    return (request.remote_addr or "").strip()


def _is_primary_browser_hit(orig_uri: str, upgrade: str) -> bool:
    if (upgrade or "").lower() == "websocket":
        return True
    path = (orig_uri or "").split("?", 1)[0]
    if path.endswith("/") or path.endswith("/api/status") or path.endswith("/selkies-core.js") or path.endswith("/api/websockets"):
        return True
    return False


_LINK_PREVIEW_BOT_RE = re.compile(
    r"(whatsapp|telegrambot|facebookexternalhit|facebot|twitterbot|slackbot|discordbot|"
    r"viber|skypeuripreview|linkedinbot|vkshare|applebot|bingpreview|googlebot|"
    r"yandexbot|duckduckbot|embedly|quora link preview|pinterest|bitlybot|curl/|wget/|"
    r"python-requests|go-http-client|okhttp|headlesschrome)",
    re.IGNORECASE,
)


def _is_link_preview_bot(user_agent: str) -> bool:
    ua = (user_agent or "").strip()
    if not ua:
        return True
    return bool(_LINK_PREVIEW_BOT_RE.search(ua))


@app.route("/admin/internal/device-auth/<username>", methods=["GET", "POST", "HEAD", "OPTIONS"])
def internal_device_auth(username: str) -> Any:
    user = db.get_user(username)
    if not user:
        return Response("Not found", status=200)

    ip = _client_ip_from_headers()
    ua = request.headers.get("User-Agent", "")
    orig_uri = request.headers.get("X-Original-URI", "")
    upgrade = request.headers.get("X-Original-Upgrade", "")

    # Игнорируем ботов предпросмотра ссылок (WhatsApp, Telegram, Slack, Viber и др.),
    # чтобы отправка ссылки в мессенджер НЕ привязывала бота как устройство пользователя!
    if _is_link_preview_bot(ua):
        return Response("Preview bot ignored", status=403)

    dev_id = (request.headers.get("X-Device-Id") or "").strip() or _extract_valid_device_id()
    need_cookie = False
    if not dev_id:
        dev_id = f"dev-{secrets.token_hex(6)}"
        need_cookie = True

    lock_on = bool(user.get("device_lock_enabled"))
    bound_id = (user.get("bound_device_id") or "").strip()
    is_primary = _is_primary_browser_hit(orig_uri, upgrade)

    # Быстрый путь: привязка выключена и это вторичный ассет (.js/.css/.png)
    if not lock_on and not is_primary:
        resp = Response("", status=200)
        if need_cookie:
            resp.headers["Set-Cookie"] = _build_device_cookie_header(dev_id)
        return resp

    cc, cname = geoip_helper.lookup_country(ip, Config.DATA_DIR)
    mac = geoip_helper.lookup_arp_mac(ip)
    dev_info = geoip_helper.parse_user_agent(ua)

    if lock_on:
        if not bound_id:
            # Автопривязка первого устройства (TOFU)
            db.bind_user_device(
                username,
                device_id=dev_id,
                device_info=dev_info,
                ip=ip,
                country=cc,
                mac=mac,
            )
            db.record_connection_event(
                username=username,
                ip=ip,
                country_code=cc,
                country_name=cname,
                mac=mac,
                device_id=dev_id,
                device_info=dev_info,
                user_agent=ua,
                status="bound",
                reason="Первичная привязка устройства",
            )
            resp = Response("", status=200)
            resp.headers["Set-Cookie"] = _build_device_cookie_header(dev_id)
            return resp

        if dev_id != bound_id:
            if is_primary:
                db.record_connection_event(
                    username=username,
                    ip=ip,
                    country_code=cc,
                    country_name=cname,
                    mac=mac,
                    device_id=dev_id,
                    device_info=dev_info,
                    user_agent=ua,
                    status="denied",
                    reason="Доступ с непривязанного устройства запрещён",
                )
            resp = Response("Device not allowed", status=403)
            resp.headers["X-Device-Id"] = dev_id
            if need_cookie:
                resp.headers["Set-Cookie"] = _build_device_cookie_header(dev_id)
            return resp

    # Разрешённый вход
    if is_primary:
        db.record_connection_event(
            username=username,
            ip=ip,
            country_code=cc,
            country_name=cname,
            mac=mac,
            device_id=dev_id,
            device_info=dev_info,
            user_agent=ua,
            status="allowed",
            reason="",
        )
    resp = Response("", status=200)
    if need_cookie:
        resp.headers["Set-Cookie"] = _build_device_cookie_header(dev_id)
    return resp


@app.route("/admin/internal/device-denied/<username>", methods=["GET", "POST", "HEAD"])
def internal_device_denied(username: str) -> Any:
    ip = _client_ip_from_headers()
    ua = request.headers.get("User-Agent", "")
    dev_id = (request.headers.get("X-Device-Id") or "").strip() or _extract_valid_device_id()
    need_cookie = False
    if not dev_id:
        dev_id = f"dev-{secrets.token_hex(6)}"
        need_cookie = True
    cc, cname = geoip_helper.lookup_country(ip, Config.DATA_DIR)
    mac = geoip_helper.lookup_arp_mac(ip)
    dev_info = geoip_helper.parse_user_agent(ua)
    html = render_template(
        "device_denied.html",
        username=username,
        device_id=dev_id,
        device_info=dev_info,
        client_ip=ip,
        country_flag=geoip_helper.country_flag(cc),
        country_name=cname or cc or "Неизвестно",
        client_mac=mac,
    )
    resp = Response(html, status=403, mimetype="text/html; charset=utf-8")
    if need_cookie:
        resp.headers["Set-Cookie"] = _build_device_cookie_header(dev_id)
    return resp


def _kick_user_session_async(user: Dict[str, Any]) -> None:
    """Мягко перезапускает запущенный контейнер пользователя в фоне, чтобы мгновенно
    разорвать старую WebSocket-сессию (с сохранением открытых вкладок Chrome) и
    применить новую политику привязки устройства без ожидания закрытия вкладки."""
    uname = user.get("username", "")
    if not uname:
        return

    def _worker() -> None:
        try:
            runtime = dm.get_containers_runtime_map(include_stats=False).get(uname, {})
            if runtime.get("status") == "running":
                dm.restart_user(user)
                logger.info("Soft-restarted %s to enforce device binding on active WebSocket", uname)
        except Exception as exc:
            logger.warning("Failed to soft-restart %s after device-lock change: %s", uname, exc)

    threading.Thread(target=_worker, daemon=True, name=f"kick-dev-{uname}").start()


@app.route("/admin/api/users/<username>/device-lock", methods=["POST"])
@perm_required("edit_users")
def api_user_device_lock(username: str) -> Any:
    user = db.get_user(username)
    if not user:
        return jsonify({"error": "Пользователь не найден"}), 404
    data = request.get_json(force=True, silent=True) or {}
    enabled = bool(data.get("enabled"))
    updated = db.set_user_device_lock(username, enabled)
    if enabled and updated:
        _kick_user_session_async(updated)
    return jsonify({"ok": True, "user": updated})


@app.route("/admin/api/users/<username>/device-reset", methods=["POST"])
@perm_required("edit_users")
def api_user_device_reset(username: str) -> Any:
    user = db.get_user(username)
    if not user:
        return jsonify({"error": "Пользователь не найден"}), 404
    updated = db.reset_user_device_binding(username)
    if updated:
        _kick_user_session_async(updated)
    return jsonify({"ok": True, "user": updated})


@app.route("/admin/api/users/<username>/device-bind", methods=["POST"])
@perm_required("edit_users")
def api_user_device_bind(username: str) -> Any:
    user = db.get_user(username)
    if not user:
        return jsonify({"error": "Пользователь не найден"}), 404
    data = request.get_json(force=True, silent=True) or {}
    dev_id = str(data.get("device_id") or "").strip()
    if not dev_id:
        return jsonify({"error": "Не указан код устройства"}), 400
    updated = db.bind_user_device(
        username,
        device_id=dev_id,
        device_info=str(data.get("device_info") or ""),
        ip=str(data.get("ip") or ""),
        country=str(data.get("country_code") or ""),
        mac=str(data.get("mac") or ""),
        enable_lock=True,
    )
    if updated:
        _kick_user_session_async(updated)
    return jsonify({"ok": True, "user": updated})


def _sync_all_policies_now(
    settings: Optional[Dict[str, str]] = None,
    reload_bookmarks: bool = False,
) -> None:
    st = settings or db.get_settings()
    users = db.list_users()
    dm.sync_all_chrome_policies(
        users,
        db.parse_blocked_urls(st.get("blocked_urls", "")),
        db.parse_blocked_urls,
        global_allowed=db.parse_blocked_urls(st.get("allowed_urls", "")),
        bookmark_bar_enabled=st.get("bookmark_bar_enabled", "true") == "true",
        managed_bookmarks=db.parse_managed_bookmarks(st.get("managed_bookmarks", "")),
        reload_bookmarks=reload_bookmarks,
    )


def _sync_user_policy_now(user: Dict[str, Any]) -> None:
    st = db.get_settings()
    dm.sync_chrome_policy(
        user["username"],
        db.parse_blocked_urls(st.get("blocked_urls", "")),
        db.parse_blocked_urls(user.get("blocked_urls", "")),
        whitelist_enabled=bool(user.get("whitelist_enabled")),
        global_allowed=db.parse_blocked_urls(st.get("allowed_urls", "")),
        user_allowed=db.parse_blocked_urls(user.get("allowed_urls", "")),
        bookmark_bar_enabled=st.get("bookmark_bar_enabled", "true") == "true",
        managed_bookmarks=db.parse_managed_bookmarks(st.get("managed_bookmarks", "")),
    )


@app.route("/admin/api/users/<username>/whitelist", methods=["POST"])
@perm_required("edit_users")
def api_user_whitelist(username: str) -> Any:
    user = db.get_user(username)
    if not user:
        return jsonify({"error": "Пользователь не найден"}), 404
    data = request.get_json(force=True, silent=True) or {}
    enabled = bool(data.get("enabled"))
    updated = db.set_user_whitelist(username, enabled)
    if updated:
        _sync_user_policy_now(updated)
    return jsonify({"ok": True, "user": updated})


@app.route("/admin/api/connections", methods=["GET"])
@login_required
def api_connections() -> Any:
    username = (request.args.get("username") or "").strip()
    status = (request.args.get("status") or "").strip()
    q = (request.args.get("q") or "").strip()
    try:
        limit = int(request.args.get("limit") or 300)
    except ValueError:
        limit = 300
    rows = db.list_connection_logs(username=username, status=status, query=q, limit=limit)
    for r in rows:
        r["country_flag"] = geoip_helper.country_flag(r.get("country_code", ""))
    return jsonify({"items": rows})


_last_nginx_log_poll_ts: Optional[int] = None


def _sync_last_logins_from_nginx() -> None:
    global _last_nginx_log_poll_ts
    try:
        users = db.list_users()
        known = {u["username"] for u in users}
        now_ts = int(time.time())
        updates = dm.collect_nginx_last_logins(known, since_ts=_last_nginx_log_poll_ts)
        _last_nginx_log_poll_ts = now_ts
        if updates:
            db.bulk_update_last_logins(updates)
    except Exception as exc:
        logger.debug("Sync last logins skipped: %s", exc)


# ---------- Фоновый планировщик авто-остановки, проверки и автообновления ----------

def _scheduler_worker() -> None:
    last_stop_day = ""
    last_update_day = ""
    last_check_ts = 0.0
    while True:
        try:
            _sync_last_logins_from_nginx()
            settings = db.get_settings()
            now = datetime.now()
            today = now.strftime("%Y-%m-%d")
            current_hm = now.strftime("%H:%M")

            # 0. Проверка наличия свежего образа lscr.io/linuxserver/chrome:latest раз в 6 часов
            if time.time() - last_check_ts > 6 * 3600:
                last_check_ts = time.time()
                chk = dm.check_base_image_update()
                if chk.get("checked"):
                    db.update_settings(
                        {
                            "image_update_available": "true" if chk.get("update_available") else "false",
                            "image_update_checked_at": now.strftime("%Y-%m-%d %H:%M"),
                        }
                    )

            # 0.5. Авто-остановка контейнеров и отзыв внешней DNS-ссылки при истечении срока (expires_at)
            for u in db.list_users():
                if _expiry_info(u)["expired"]:
                    dm.stop_user(u["username"])
                    if u.get("external_enabled") or u.get("cf_record_id"):
                        try:
                            _sync_user_external_access(u, False)
                            logger.info("Отозван внешний доступ (истёк срок) для %s", u["username"])
                        except Exception as exc:
                            logger.warning("Ошибка отзыва внешнего доступа для %s: %s", u["username"], exc)

            # 1. Ежедневная авто-остановка контейнеров
            if settings.get("auto_stop_enabled") == "true":
                target_hm = settings.get("auto_stop_time", "21:00")
                if current_hm == target_hm and last_stop_day != today:
                    last_stop_day = today
                    logger.info("Авто-остановка всех контейнеров по расписанию (%s)", target_hm)
                    for u in db.list_users():
                        dm.stop_user(u["username"])

            # 2. Автообновление образа Chrome + NCALayer по расписанию (по умолчанию: Понедельник 04:00)
            if settings.get("auto_update_enabled", "true") == "true":
                upd_day = str(settings.get("auto_update_day", "0"))
                upd_hm = settings.get("auto_update_time", "04:00")
                weekday_ok = (upd_day == "daily") or (str(now.weekday()) == upd_day)
                if weekday_ok and current_hm == upd_hm and last_update_day != today:
                    last_update_day = today
                    logger.info("Запуск планового автообновления образа (%s %s)", upd_day, upd_hm)
                    _run_image_update_job(trigger="по расписанию")
        except Exception as exc:
            logger.warning("Scheduler worker warning: %s", exc)
        time.sleep(30)


def bootstrap() -> None:
    db.init_db()
    _update_state_file.unlink(missing_ok=True)
    try:
        users = db.list_users()
        dm.sync_all_nginx_routes(users)
        _sync_all_policies_now()
        _sync_last_logins_from_nginx()
    except Exception as exc:
        logger.warning("Initial sync skipped: %s", exc)
    t = threading.Thread(target=_scheduler_worker, daemon=True)
    t.start()
    ts = threading.Thread(target=_stats_poller_worker, daemon=True)
    ts.start()


bootstrap()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=False)
