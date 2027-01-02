import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from werkzeug.security import check_password_hash, generate_password_hash

from config import Config

_db_lock = threading.RLock()

ALL_PERMISSIONS = (
    "create_users",
    "edit_users",
    "delete_users",
    "manage_eds",
    "manage_settings",
    "manage_accounts",
)


def normalize_permissions(role: str, raw: Any = None) -> Dict[str, bool]:
    if role == "admin":
        return {p: True for p in ALL_PERMISSIONS}
    parsed: Dict[str, Any] = {}
    if isinstance(raw, str) and raw.strip():
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                parsed = obj
        except Exception:
            parsed = {}
    elif isinstance(raw, dict):
        parsed = raw
    return {p: bool(parsed.get(p, False)) for p in ALL_PERMISSIONS}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_conn() -> sqlite3.Connection:
    Config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(Config.DB_PATH), check_same_thread=False, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn


def init_db() -> None:
    with _db_lock:
        conn = get_conn()
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    full_name TEXT NOT NULL DEFAULT '',
                    password TEXT NOT NULL,
                    start_url TEXT NOT NULL DEFAULT 'https://egov.kz',
                    mem_limit TEXT NOT NULL DEFAULT '2g',
                    cpus REAL NOT NULL DEFAULT 2.0,
                    shm_size TEXT NOT NULL DEFAULT '1g',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS admin_accounts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    plain_password TEXT NOT NULL DEFAULT '',
                    role TEXT NOT NULL DEFAULT 'operator',
                    full_name TEXT NOT NULL DEFAULT '',
                    permissions TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS connection_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL,
                    ip TEXT NOT NULL DEFAULT '',
                    country_code TEXT NOT NULL DEFAULT '',
                    country_name TEXT NOT NULL DEFAULT '',
                    mac TEXT NOT NULL DEFAULT '',
                    device_id TEXT NOT NULL DEFAULT '',
                    device_info TEXT NOT NULL DEFAULT '',
                    user_agent TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'allowed',
                    reason TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_conn_logs_user_time ON connection_logs(username, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_conn_logs_time ON connection_logs(created_at DESC);
                """
            )
            # Мягкая миграция для уже существующей таблицы admin_accounts
            cols = [
                r["name"]
                for r in conn.execute("PRAGMA table_info(admin_accounts)").fetchall()
            ]
            if "plain_password" not in cols:
                conn.execute(
                    "ALTER TABLE admin_accounts ADD COLUMN plain_password TEXT NOT NULL DEFAULT ''"
                )
            if "permissions" not in cols:
                conn.execute(
                    "ALTER TABLE admin_accounts ADD COLUMN permissions TEXT NOT NULL DEFAULT '{}'"
                )
            # Мягкая миграция таблицы users для персонального блеклиста сайтов
            u_cols = [
                r["name"]
                for r in conn.execute("PRAGMA table_info(users)").fetchall()
            ]
            if "blocked_urls" not in u_cols:
                conn.execute(
                    "ALTER TABLE users ADD COLUMN blocked_urls TEXT NOT NULL DEFAULT ''"
                )
            if "expires_at" not in u_cols:
                conn.execute(
                    "ALTER TABLE users ADD COLUMN expires_at TEXT NOT NULL DEFAULT ''"
                )
            if "external_enabled" not in u_cols:
                conn.execute(
                    "ALTER TABLE users ADD COLUMN external_enabled INTEGER NOT NULL DEFAULT 0"
                )
            if "external_host" not in u_cols:
                conn.execute(
                    "ALTER TABLE users ADD COLUMN external_host TEXT NOT NULL DEFAULT ''"
                )
            if "cf_record_id" not in u_cols:
                conn.execute(
                    "ALTER TABLE users ADD COLUMN cf_record_id TEXT NOT NULL DEFAULT ''"
                )
            if "last_login_at" not in u_cols:
                conn.execute(
                    "ALTER TABLE users ADD COLUMN last_login_at TEXT NOT NULL DEFAULT ''"
                )
            if "last_login_ip" not in u_cols:
                conn.execute(
                    "ALTER TABLE users ADD COLUMN last_login_ip TEXT NOT NULL DEFAULT ''"
                )
            for col_name, col_def in (
                ("last_login_country", "TEXT NOT NULL DEFAULT ''"),
                ("last_login_country_name", "TEXT NOT NULL DEFAULT ''"),
                ("last_login_mac", "TEXT NOT NULL DEFAULT ''"),
                ("device_lock_enabled", "INTEGER NOT NULL DEFAULT 0"),
                ("bound_device_id", "TEXT NOT NULL DEFAULT ''"),
                ("bound_device_info", "TEXT NOT NULL DEFAULT ''"),
                ("bound_device_ip", "TEXT NOT NULL DEFAULT ''"),
                ("bound_device_country", "TEXT NOT NULL DEFAULT ''"),
                ("bound_device_mac", "TEXT NOT NULL DEFAULT ''"),
                ("bound_device_at", "TEXT NOT NULL DEFAULT ''"),
                ("whitelist_enabled", "INTEGER NOT NULL DEFAULT 0"),
                ("allowed_urls", "TEXT NOT NULL DEFAULT ''"),
            ):
                if col_name not in u_cols:
                    conn.execute(f"ALTER TABLE users ADD COLUMN {col_name} {col_def}")
            # Создаём главного администратора из .env, если таблица учёток ещё пуста
            cnt = conn.execute("SELECT COUNT(*) AS c FROM admin_accounts").fetchone()["c"]
            if cnt == 0:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO admin_accounts
                        (username, password_hash, plain_password, role, full_name, created_at)
                    VALUES (?, ?, ?, 'admin', 'Главный администратор', ?)
                    """,
                    (
                        Config.ADMIN_USERNAME,
                        generate_password_hash(Config.ADMIN_PASSWORD),
                        Config.ADMIN_PASSWORD,
                        _utc_now_iso(),
                    ),
                )
            else:
                # Заполняем plain_password для admin из .env, если пароль ещё не менялся
                row_adm = conn.execute(
                    "SELECT password_hash, plain_password FROM admin_accounts WHERE username = ?",
                    (Config.ADMIN_USERNAME,),
                ).fetchone()
                if (
                    row_adm
                    and not row_adm["plain_password"]
                    and check_password_hash(row_adm["password_hash"], Config.ADMIN_PASSWORD)
                ):
                    conn.execute(
                        "UPDATE admin_accounts SET plain_password = ? WHERE username = ?",
                        (Config.ADMIN_PASSWORD, Config.ADMIN_USERNAME),
                    )
            defaults = {
                "public_base_url": Config.PUBLIC_BASE_URL,
                "default_start_url": Config.DEFAULT_START_URL,
                "default_mem_limit": Config.DEFAULT_MEM_LIMIT,
                "default_cpus": str(Config.DEFAULT_CPUS),
                "default_shm_size": Config.DEFAULT_SHM_SIZE,
                "auto_stop_enabled": "false",
                "auto_stop_time": "21:00",
                "auto_update_enabled": "true",
                "auto_update_day": "0",
                "auto_update_time": "04:00",
                "last_update_at": "",
                "last_update_status": "",
                "blocked_urls": "",
                "external_base_url": "",
                "cf_domain": "example.com",
                "cf_external_ip": "",
                "cf_proxied": "false",
                "bookmark_bar_enabled": "true",
                "managed_bookmarks": "",
                "allowed_urls": "",
                "whitelist_default_new": "true",
                "ignore_cert_errors": "true",
            }
            for k, v in defaults.items():
                conn.execute(
                    "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                    (k, v),
                )
            conn.commit()
        finally:
            conn.close()


def parse_blocked_urls(raw: Any) -> List[str]:
    if isinstance(raw, list):
        items = raw
    else:
        items = str(raw or "").replace(",", "\n").splitlines()
    seen = set()
    result: List[str] = []
    for item in items:
        s = str(item or "").strip().lower()
        if not s or s.startswith("#"):
            continue
        # Убираем лишние пробелы
        s = s.split()[0]
        if s not in seen:
            seen.add(s)
            result.append(s)
    return result


def parse_managed_bookmarks(raw: Any) -> List[Dict[str, str]]:
    """Парсит строки вида 'Название, https://example.com' (также поддерживает '|' или просто URL)."""
    if isinstance(raw, list):
        lines = [str(x) for x in raw]
    else:
        lines = str(raw or "").splitlines()
    result: List[Dict[str, str]] = []
    for line in lines:
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if "," in s and "://" not in s.split(",", 1)[0]:
            name_part, url_part = s.split(",", 1)
            name = name_part.strip()
            url = url_part.strip()
        elif "|" in s:
            name_part, url_part = s.split("|", 1)
            name = name_part.strip()
            url = url_part.strip()
        else:
            url = s
            name = ""
        if not url:
            continue
        if "://" not in url:
            url = "https://" + url
        # Канонизация URL как в Chromium GURL (https://host -> https://host/),
        # иначе MD5-checksum файла Bookmarks при загрузке в Chrome не совпадёт
        scheme_rest = url.split("://", 1)
        if len(scheme_rest) == 2 and "/" not in scheme_rest[1] and "?" not in scheme_rest[1] and "#" not in scheme_rest[1]:
            url = url + "/"
        if not name:
            name = url.split("://", 1)[-1].split("/", 1)[0]
        result.append({"name": name, "url": url})
    return result


def set_user_whitelist(username: str, enabled: bool) -> Optional[Dict[str, Any]]:
    now = _utc_now_iso()
    with _db_lock:
        conn = get_conn()
        try:
            conn.execute(
                "UPDATE users SET whitelist_enabled = ?, updated_at = ? WHERE username = ?",
                (1 if enabled else 0, now, username.strip()),
            )
            conn.commit()
        finally:
            conn.close()
    return get_user(username)


def update_user_blocked_urls(username: str, urls: List[str]) -> List[str]:
    cleaned = parse_blocked_urls(urls)
    now = _utc_now_iso()
    with _db_lock:
        conn = get_conn()
        try:
            conn.execute(
                "UPDATE users SET blocked_urls = ?, updated_at = ? WHERE username = ?",
                ("\n".join(cleaned), now, username.strip()),
            )
            conn.commit()
            return cleaned
        finally:
            conn.close()


def bulk_update_last_logins(updates: Dict[str, Tuple[str, str]]) -> None:
    """Обновляет last_login_at и last_login_ip для пользователей только если новое время свежее."""
    if not updates:
        return
    from geoip_helper import lookup_arp_mac, lookup_country

    with _db_lock:
        conn = get_conn()
        try:
            for uname, (iso_ts, ip) in updates.items():
                if not iso_ts:
                    continue
                cc, cname = lookup_country(ip, Config.DATA_DIR)
                mac = lookup_arp_mac(ip)
                conn.execute(
                    """
                    UPDATE users
                    SET last_login_at = ?,
                        last_login_ip = ?,
                        last_login_country = CASE WHEN ? != '' THEN ? ELSE last_login_country END,
                        last_login_country_name = CASE WHEN ? != '' THEN ? ELSE last_login_country_name END,
                        last_login_mac = CASE WHEN ? != '' THEN ? ELSE last_login_mac END
                    WHERE username = ?
                      AND (last_login_at = '' OR last_login_at < ?)
                    """,
                    (iso_ts, ip or "", cc, cc, cname, cname, mac, mac, uname, iso_ts),
                )
            conn.commit()
        finally:
            conn.close()


def set_user_device_lock(username: str, enabled: bool) -> Optional[Dict[str, Any]]:
    now = _utc_now_iso()
    with _db_lock:
        conn = get_conn()
        try:
            conn.execute(
                "UPDATE users SET device_lock_enabled = ?, updated_at = ? WHERE username = ?",
                (1 if enabled else 0, now, username.strip()),
            )
            conn.commit()
        finally:
            conn.close()
    return get_user(username)


def bind_user_device(
    username: str,
    device_id: str,
    device_info: str = "",
    ip: str = "",
    country: str = "",
    mac: str = "",
    enable_lock: Optional[bool] = None,
) -> Optional[Dict[str, Any]]:
    now = _utc_now_iso()
    with _db_lock:
        conn = get_conn()
        try:
            if enable_lock is None:
                conn.execute(
                    """
                    UPDATE users
                    SET bound_device_id = ?, bound_device_info = ?, bound_device_ip = ?,
                        bound_device_country = ?, bound_device_mac = ?, bound_device_at = ?,
                        updated_at = ?
                    WHERE username = ?
                    """,
                    (
                        device_id.strip(),
                        device_info.strip(),
                        ip.strip(),
                        country.strip(),
                        mac.strip(),
                        now,
                        now,
                        username.strip(),
                    ),
                )
            else:
                conn.execute(
                    """
                    UPDATE users
                    SET device_lock_enabled = ?,
                        bound_device_id = ?, bound_device_info = ?, bound_device_ip = ?,
                        bound_device_country = ?, bound_device_mac = ?, bound_device_at = ?,
                        updated_at = ?
                    WHERE username = ?
                    """,
                    (
                        1 if enable_lock else 0,
                        device_id.strip(),
                        device_info.strip(),
                        ip.strip(),
                        country.strip(),
                        mac.strip(),
                        now,
                        now,
                        username.strip(),
                    ),
                )
            conn.commit()
        finally:
            conn.close()
    return get_user(username)


def reset_user_device_binding(username: str) -> Optional[Dict[str, Any]]:
    now = _utc_now_iso()
    with _db_lock:
        conn = get_conn()
        try:
            conn.execute(
                """
                UPDATE users
                SET bound_device_id = '', bound_device_info = '', bound_device_ip = '',
                    bound_device_country = '', bound_device_mac = '', bound_device_at = '',
                    updated_at = ?
                WHERE username = ?
                """,
                (now, username.strip()),
            )
            conn.commit()
        finally:
            conn.close()
    return get_user(username)


def record_connection_event(
    username: str,
    ip: str,
    country_code: str,
    country_name: str,
    mac: str,
    device_id: str,
    device_info: str,
    user_agent: str,
    status: str = "allowed",
    reason: str = "",
) -> None:
    """Записывает событие подключения в connection_logs (с дедупликацией 120 сек)
    и обновляет last_login_* при успешном входе."""
    now = _utc_now_iso()
    with _db_lock:
        conn = get_conn()
        try:
            if status in ("allowed", "bound"):
                conn.execute(
                    """
                    UPDATE users
                    SET last_login_at = ?,
                        last_login_ip = ?,
                        last_login_country = ?,
                        last_login_country_name = ?,
                        last_login_mac = CASE WHEN ? != '' THEN ? ELSE last_login_mac END
                    WHERE username = ?
                    """,
                    (now, ip, country_code, country_name, mac, mac, username),
                )
            # Дедупликация: не пишем дубль той же пары (username, ip, device_id, status) чаще раза в 2 минуты
            last_row = conn.execute(
                """
                SELECT created_at FROM connection_logs
                WHERE username = ? AND ip = ? AND device_id = ? AND status = ?
                ORDER BY id DESC LIMIT 1
                """,
                (username, ip, device_id, status),
            ).fetchone()
            should_insert = True
            if last_row and last_row["created_at"]:
                try:
                    prev_dt = datetime.strptime(last_row["created_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                    now_dt = datetime.now(timezone.utc)
                    if (now_dt - prev_dt).total_seconds() < 120:
                        should_insert = False
                except Exception:
                    pass
            if should_insert:
                conn.execute(
                    """
                    INSERT INTO connection_logs
                        (username, ip, country_code, country_name, mac, device_id, device_info, user_agent, status, reason, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        username,
                        ip,
                        country_code,
                        country_name,
                        mac,
                        device_id,
                        device_info,
                        (user_agent or "")[:300],
                        status,
                        reason,
                        now,
                    ),
                )
                # Оставляем последние 5000 записей
                conn.execute(
                    """
                    DELETE FROM connection_logs
                    WHERE id NOT IN (SELECT id FROM connection_logs ORDER BY id DESC LIMIT 5000)
                    """
                )
            conn.commit()
        finally:
            conn.close()


def list_connection_logs(
    username: str = "",
    status: str = "",
    query: str = "",
    limit: int = 300,
) -> List[Dict[str, Any]]:
    clauses: List[str] = []
    params: List[Any] = []
    if username:
        clauses.append("username = ?")
        params.append(username.strip())
    if status in ("allowed", "denied", "bound"):
        clauses.append("status = ?")
        params.append(status)
    if query:
        like = f"%{query.strip()}%"
        clauses.append(
            "(username LIKE ? OR ip LIKE ? OR country_name LIKE ? OR country_code LIKE ? OR mac LIKE ? OR device_id LIKE ? OR device_info LIKE ?)"
        )
        params.extend([like] * 7)
    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(max(1, min(int(limit), 1000)))
    with _db_lock:
        conn = get_conn()
        try:
            rows = conn.execute(
                f"SELECT * FROM connection_logs {where_sql} ORDER BY id DESC LIMIT ?",
                params,
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()


def update_user_external(
    username: str,
    external_enabled: bool,
    external_host: str = "",
    cf_record_id: str = "",
) -> Optional[Dict[str, Any]]:
    now = _utc_now_iso()
    with _db_lock:
        conn = get_conn()
        try:
            conn.execute(
                """
                UPDATE users
                SET external_enabled = ?,
                    external_host = ?,
                    cf_record_id = ?,
                    updated_at = ?
                WHERE username = ?
                """,
                (
                    1 if external_enabled else 0,
                    external_host.strip(),
                    cf_record_id.strip(),
                    now,
                    username.strip(),
                ),
            )
            conn.commit()
            return get_user(username)
        finally:
            conn.close()


def list_users() -> List[Dict[str, Any]]:
    with _db_lock:
        conn = get_conn()
        try:
            rows = conn.execute(
                "SELECT * FROM users ORDER BY id ASC"
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()


def get_user(username: str) -> Optional[Dict[str, Any]]:
    with _db_lock:
        conn = get_conn()
        try:
            row = conn.execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()


def create_user(
    username: str,
    full_name: str,
    password: str,
    start_url: str,
    mem_limit: str,
    cpus: float,
    shm_size: str,
    expires_at: str = "",
    whitelist_enabled: Optional[bool] = None,
) -> Dict[str, Any]:
    now = _utc_now_iso()
    if whitelist_enabled is None:
        wl_flag = 1 if get_settings().get("whitelist_default_new", "true") == "true" else 0
    else:
        wl_flag = 1 if whitelist_enabled else 0
    with _db_lock:
        conn = get_conn()
        try:
            conn.execute(
                """
                INSERT INTO users
                    (username, full_name, password, start_url, mem_limit, cpus, shm_size, expires_at, whitelist_enabled, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    username,
                    full_name,
                    password,
                    start_url,
                    mem_limit,
                    cpus,
                    shm_size,
                    (expires_at or "").strip(),
                    wl_flag,
                    now,
                    now,
                ),
            )
            conn.commit()
            return get_user(username)  # type: ignore[return-value]
        finally:
            conn.close()


def update_user(
    username: str,
    full_name: Optional[str] = None,
    password: Optional[str] = None,
    start_url: Optional[str] = None,
    mem_limit: Optional[str] = None,
    cpus: Optional[float] = None,
    shm_size: Optional[str] = None,
    expires_at: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    existing = get_user(username)
    if not existing:
        return None
    now = _utc_now_iso()
    with _db_lock:
        conn = get_conn()
        try:
            conn.execute(
                """
                UPDATE users
                SET full_name = ?,
                    password = ?,
                    start_url = ?,
                    mem_limit = ?,
                    cpus = ?,
                    shm_size = ?,
                    expires_at = ?,
                    updated_at = ?
                WHERE username = ?
                """,
                (
                    full_name if full_name is not None else existing["full_name"],
                    password if password is not None else existing["password"],
                    start_url if start_url is not None else existing["start_url"],
                    mem_limit if mem_limit is not None else existing["mem_limit"],
                    cpus if cpus is not None else existing["cpus"],
                    shm_size if shm_size is not None else existing["shm_size"],
                    expires_at.strip() if expires_at is not None else existing.get("expires_at", ""),
                    now,
                    username,
                ),
            )
            conn.commit()
            return get_user(username)
        finally:
            conn.close()


def delete_user(username: str) -> bool:
    with _db_lock:
        conn = get_conn()
        try:
            cur = conn.execute("DELETE FROM users WHERE username = ?", (username,))
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()


def get_settings() -> Dict[str, str]:
    with _db_lock:
        conn = get_conn()
        try:
            rows = conn.execute("SELECT key, value FROM settings").fetchall()
            return {r["key"]: r["value"] for r in rows}
        finally:
            conn.close()


def update_settings(updates: Dict[str, str]) -> Dict[str, str]:
    with _db_lock:
        conn = get_conn()
        try:
            for k, v in updates.items():
                conn.execute(
                    "INSERT INTO settings (key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (k, str(v)),
                )
            conn.commit()
            return get_settings()
        finally:
            conn.close()


# ---------- Учётные записи панели (Администратор / Дежурный) ----------

def verify_account(username: str, password: str) -> Optional[Dict[str, Any]]:
    with _db_lock:
        conn = get_conn()
        try:
            row = conn.execute(
                "SELECT id, username, password_hash, role, full_name, permissions, created_at "
                "FROM admin_accounts WHERE username = ?",
                (username.strip(),),
            ).fetchone()
            if not row:
                return None
            if not check_password_hash(row["password_hash"], password):
                return None
            return {
                "id": row["id"],
                "username": row["username"],
                "role": row["role"],
                "full_name": row["full_name"],
                "permissions": normalize_permissions(row["role"], row["permissions"]),
                "created_at": row["created_at"],
            }
        finally:
            conn.close()


def get_account(username: str) -> Optional[Dict[str, Any]]:
    with _db_lock:
        conn = get_conn()
        try:
            row = conn.execute(
                "SELECT id, username, role, full_name, permissions, created_at "
                "FROM admin_accounts WHERE username = ?",
                (username.strip(),),
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            d["permissions"] = normalize_permissions(d["role"], d.get("permissions"))
            return d
        finally:
            conn.close()


def list_accounts() -> List[Dict[str, Any]]:
    with _db_lock:
        conn = get_conn()
        try:
            rows = conn.execute(
                "SELECT id, username, plain_password AS password, role, full_name, permissions, created_at "
                "FROM admin_accounts ORDER BY id ASC"
            ).fetchall()
            out: List[Dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                d["permissions"] = normalize_permissions(d["role"], d.get("permissions"))
                out.append(d)
            return out
        finally:
            conn.close()


def create_account(
    username: str,
    password: str,
    role: str = "operator",
    full_name: str = "",
    permissions: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    now = _utc_now_iso()
    perms_norm = normalize_permissions(role, permissions)
    with _db_lock:
        conn = get_conn()
        try:
            conn.execute(
                """
                INSERT INTO admin_accounts
                    (username, password_hash, plain_password, role, full_name, permissions, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    username.strip(),
                    generate_password_hash(password),
                    password,
                    role,
                    full_name.strip(),
                    json.dumps(perms_norm),
                    now,
                ),
            )
            conn.commit()
            return get_account(username)  # type: ignore[return-value]
        finally:
            conn.close()


def update_account(
    username: str,
    role: Optional[str] = None,
    full_name: Optional[str] = None,
    permissions: Optional[Dict[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    with _db_lock:
        existing = get_account(username)
        if not existing:
            return None
        new_role = role if role is not None else existing["role"]
        new_full_name = full_name.strip() if full_name is not None else existing["full_name"]
        new_perms = normalize_permissions(
            new_role,
            permissions if permissions is not None else existing["permissions"],
        )
        conn = get_conn()
        try:
            conn.execute(
                "UPDATE admin_accounts SET role = ?, full_name = ?, permissions = ? WHERE username = ?",
                (new_role, new_full_name, json.dumps(new_perms), username.strip()),
            )
            conn.commit()
            return get_account(username)
        finally:
            conn.close()


def update_account_password(username: str, new_password: str) -> bool:
    with _db_lock:
        conn = get_conn()
        try:
            cur = conn.execute(
                "UPDATE admin_accounts SET password_hash = ?, plain_password = ? WHERE username = ?",
                (generate_password_hash(new_password), new_password, username.strip()),
            )
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()


def count_admins() -> int:
    with _db_lock:
        conn = get_conn()
        try:
            row = conn.execute(
                "SELECT COUNT(*) AS c FROM admin_accounts WHERE role = 'admin'"
            ).fetchone()
            return int(row["c"])
        finally:
            conn.close()


def delete_account(username: str) -> bool:
    with _db_lock:
        conn = get_conn()
        try:
            cur = conn.execute(
                "DELETE FROM admin_accounts WHERE username = ?",
                (username.strip(),),
            )
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()
