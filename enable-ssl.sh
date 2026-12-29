#!/usr/bin/env bash
set -euo pipefail

# Подключение бесплатного HTTPS-сертификата Let's Encrypt для домена
# Использование: sudo ./enable-ssl.sh browser.example.kz admin@example.kz

if [ "$#" -lt 2 ]; then
    echo "Использование: sudo $0 <ДОМЕН> <EMAIL>"
    echo "Пример:        sudo $0 browser.company.kz admin@company.kz"
    exit 1
fi

DOMAIN="$1"
EMAIL="$2"
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "[SSL] Запрос сертификата Let's Encrypt для ${DOMAIN}..."

docker run --rm \
    -v "${PROJECT_DIR}/nginx/certbot-www:/var/www/certbot" \
    -v "/etc/letsencrypt:/etc/letsencrypt" \
    certbot/certbot certonly --webroot \
    -w /var/www/certbot \
    -d "$DOMAIN" \
    --email "$EMAIL" \
    --agree-tos \
    --non-interactive

cp -L "/etc/letsencrypt/live/${DOMAIN}/fullchain.pem" "${PROJECT_DIR}/nginx/certs/fullchain.pem"
cp -L "/etc/letsencrypt/live/${DOMAIN}/privkey.pem" "${PROJECT_DIR}/nginx/certs/privkey.pem"

# Обновляем SERVER_DOMAIN и PUBLIC_BASE_URL в .env
if [ -f "${PROJECT_DIR}/.env" ]; then
    sed -i "s|^SERVER_DOMAIN=.*|SERVER_DOMAIN=${DOMAIN}|" "${PROJECT_DIR}/.env"
    sed -i "s|^PUBLIC_BASE_URL=.*|PUBLIC_BASE_URL=https://${DOMAIN}|" "${PROJECT_DIR}/.env"
fi

docker exec chrome-remote-nginx nginx -s reload

echo "[SSL] Готово! Сертификат установлен для https://${DOMAIN}/admin/"
echo "[SSL] Для автопродления добавьте в cron (crontab -e):"
echo "0 4 * * * certbot renew --quiet && cp -L /etc/letsencrypt/live/${DOMAIN}/fullchain.pem ${PROJECT_DIR}/nginx/certs/fullchain.pem && cp -L /etc/letsencrypt/live/${DOMAIN}/privkey.pem ${PROJECT_DIR}/nginx/certs/privkey.pem && docker exec chrome-remote-nginx nginx -s reload"
