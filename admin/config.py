import os
from pathlib import Path


class Config:
    SECRET_KEY = os.environ.get("ADMIN_SECRET_KEY", "change-me-in-production")
    ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin")
    ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "admin12345")

    # Внутренние пути в контейнере admin
    DATA_DIR = Path(os.environ.get("DATA_DIR", "/data"))
    USERS_DATA_DIR = DATA_DIR / "users"
    DB_PATH = DATA_DIR / "admin.db"
    NGINX_USERS_DIR = Path(os.environ.get("NGINX_USERS_DIR", "/nginx-users"))

    # Путь на ХОСТЕ для bind-монтирования профилей в дочерние контейнеры Chrome
    HOST_DATA_DIR = os.environ.get("HOST_DATA_DIR", "/opt/chrome_remote/data")

    # Параметры Docker
    DOCKER_NETWORK = os.environ.get("DOCKER_NETWORK", "chrome-remote-net")
    DOCKER_EXT_NETWORK = os.environ.get("DOCKER_EXT_NETWORK", "chrome-remote-ext-net")
    CHROME_IMAGE = os.environ.get("CHROME_IMAGE", "chrome-ncalayer:latest")
    NGINX_CONTAINER_NAME = os.environ.get("NGINX_CONTAINER_NAME", "chrome-remote-nginx")
    CONTAINER_PREFIX = os.environ.get("CONTAINER_PREFIX", "chrome-u-")

    # Значения по умолчанию для новых пользователей
    DEFAULT_START_URL = os.environ.get("DEFAULT_START_URL", "")
    DEFAULT_MEM_LIMIT = os.environ.get("DEFAULT_MEM_LIMIT", "2g")
    DEFAULT_SHM_SIZE = os.environ.get("DEFAULT_SHM_SIZE", "1g")
    DEFAULT_CPUS = float(os.environ.get("DEFAULT_CPUS", "2.0"))
    DEFAULT_TZ = os.environ.get("TZ", "Asia/Almaty")
    PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL", "").rstrip("/")
    SMB_SHARE_HOST = os.environ.get("SMB_SHARE_HOST", "").strip()
    SMB_SHARE_NAME = os.environ.get("SMB_SHARE_NAME", "keys").strip()
    WEBRTC_PUBLIC_IP = os.environ.get("WEBRTC_PUBLIC_IP", "").strip()
    WEBRTC_PORT_BASE = int(os.environ.get("WEBRTC_PORT_BASE", "59000"))

    # Cloudflare API для генерации персональных внешних ссылок (br-xxxxxxxx.example.com)
    NGINX_EXT_USERS_DIR = Path(os.environ.get("NGINX_EXT_USERS_DIR", "/nginx-ext-users"))
    CF_API_TOKEN = os.environ.get("CF_API_TOKEN", "").strip()
    CF_API_EMAIL = os.environ.get("CF_API_EMAIL", "").strip()
    CF_API_KEY = os.environ.get("CF_API_KEY", "").strip()
    CF_ZONE_ID = os.environ.get("CF_ZONE_ID", "").strip()
