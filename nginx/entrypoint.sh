#!/bin/sh
set -e

CERT_DIR="/etc/nginx/certs"
mkdir -p "$CERT_DIR" /etc/nginx/users.d /var/www/certbot

# Если сертификаты ещё не предоставлены (например, Let's Encrypt), генерируем самоподписанный SSL
if [ ! -f "${CERT_DIR}/fullchain.pem" ] || [ ! -f "${CERT_DIR}/privkey.pem" ]; then
    echo "[NGINX] Генерация самоподписанного SSL-сертификата..."
    apk add --no-cache openssl >/dev/null 2>&1 || true
    CN="${SERVER_DOMAIN:-chrome-remote.local}"
    openssl req -x509 -nodes -days 3650 -newkey rsa:2048 \
        -keyout "${CERT_DIR}/privkey.pem" \
        -out "${CERT_DIR}/fullchain.pem" \
        -subj "/CN=${CN}/O=Chrome Remote Hub" \
        >/dev/null 2>&1
fi

exec nginx -g "daemon off;"
