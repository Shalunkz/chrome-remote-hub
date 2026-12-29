#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"

echo "============================================================"
echo "  Chrome Remote Hub (Chrome + NCALayer + Web Admin + Nginx)"
echo "============================================================"

if [ "$(id -u)" -ne 0 ]; then
    echo "Запустите скрипт с правами root: sudo ./install.sh"
    exit 1
fi

# 1. Проверка и установка Docker + Compose Plugin (Debian/Ubuntu)
if ! command -v docker >/dev/null 2>&1; then
    echo "[1/5] Установка Docker..."
    apt-get update -qq
    apt-get install -y -qq ca-certificates curl gnupg openssl
    curl -fsSL https://get.docker.com | sh
    systemctl enable --now docker
else
    echo "[1/5] Docker уже установлен ($(docker --version))"
fi

if ! docker compose version >/dev/null 2>&1; then
    echo "ОШИБКА: Плагин 'docker compose' не найден. Установите docker-compose-plugin."
    exit 1
fi

# 2. Подготовка каталогов
echo "[2/5] Подготовка каталогов..."
mkdir -p "${PROJECT_DIR}/data/users" \
         "${PROJECT_DIR}/nginx/users.d" \
         "${PROJECT_DIR}/nginx/certs" \
         "${PROJECT_DIR}/nginx/certbot-www"
chmod +x "${PROJECT_DIR}/nginx/entrypoint.sh" "${PROJECT_DIR}/enable-ssl.sh" 2>/dev/null || true

# 3. Создание .env при первом запуске
if [ ! -f "${PROJECT_DIR}/.env" ]; then
    echo "[3/5] Генерация .env и надёжных паролей..."
    ADMIN_PASS="$(openssl rand -base64 14 | tr -dc 'A-Za-z0-9' | head -c 14)"
    SECRET_KEY="$(openssl rand -hex 32)"
    SERVER_IP="$(hostname -I | awk '{print $1}')"

    cat <<EOF > "${PROJECT_DIR}/.env"
ADMIN_USERNAME=admin
ADMIN_PASSWORD=${ADMIN_PASS}
ADMIN_SECRET_KEY=${SECRET_KEY}
TZ=Asia/Almaty
SERVER_DOMAIN=${SERVER_IP:-chrome-remote.local}
PUBLIC_BASE_URL=
HTTP_PORT=80
HTTPS_PORT=443
HOST_DATA_DIR=${PROJECT_DIR}/data
CHROME_IMAGE=chrome-ncalayer:latest
DEFAULT_START_URL=https://egov.kz
DEFAULT_MEM_LIMIT=2g
DEFAULT_SHM_SIZE=1g
DEFAULT_CPUS=2.0
EOF
    chmod 600 "${PROJECT_DIR}/.env"
    CREATED_NEW_ENV=1
else
    echo "[3/5] Файл .env уже существует — оставляем текущие настройки."
    # Актуализируем HOST_DATA_DIR, если проект перенесли в другой каталог
    sed -i "s|^HOST_DATA_DIR=.*|HOST_DATA_DIR=${PROJECT_DIR}/data|" "${PROJECT_DIR}/.env"
    CREATED_NEW_ENV=0
fi

# 4. Сборка образов (браузер Chrome + NCALayer и веб-админка)
echo "[4/5] Сборка Docker-образа Chrome + NCALayer (может занять 2-4 минуты)..."
docker compose --profile build-only build chrome-image

echo "[4/5] Сборка Docker-образа веб-админки..."
docker compose build admin

# 5. Запуск стека (Admin + Nginx)
echo "[5/5] Запуск веб-админки и Nginx..."
docker compose up -d admin nginx

source "${PROJECT_DIR}/.env"
SERVER_IP="$(hostname -I | awk '{print $1}')"

echo ""
echo "============================================================"
echo "  ГОТОВО! Chrome Remote Hub успешно запущен."
echo "============================================================"
echo "  Веб-панель: https://${SERVER_IP}/admin/"
echo "  Логин:      ${ADMIN_USERNAME}"
if [ "$CREATED_NEW_ENV" -eq 1 ]; then
    echo "  Пароль:     ${ADMIN_PASSWORD}  (сохранён в ${PROJECT_DIR}/.env)"
else
    echo "  Пароль:     (из вашего файла ${PROJECT_DIR}/.env)"
fi
echo ""
echo "  Для подключения реального домена и Let's Encrypt SSL:"
echo "    sudo ./enable-ssl.sh browser.your-domain.kz admin@your-domain.kz"
echo "============================================================"
