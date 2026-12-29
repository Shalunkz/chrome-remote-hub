#!/usr/bin/env bash
set -euo pipefail

CERT_DIR="/usr/local/share/ca-certificates/nca-rk"
mkdir -p "$CERT_DIR"

# Официальные корневые и промежуточные сертификаты НУЦ РК (pki.gov.kz)
declare -A CERTS=(
    ["root_rsa_2020.crt"]="https://pki.gov.kz/cert/root_rsa_2020.cer"
    ["root_gost_2022.crt"]="https://pki.gov.kz/cert/root_gost_2022.cer"
    ["nca_rsa_2022.crt"]="https://pki.gov.kz/cert/nca_rsa_2022.cer"
    ["nca_gost_2022.crt"]="https://pki.gov.kz/cert/nca_gost_2022.cer"
    ["root_rsa.crt"]="https://pki.gov.kz/cert/root_rsa.crt"
    ["nca_rsa.crt"]="https://pki.gov.kz/cert/nca_rsa.crt"
)

download_certs() {
    for name in "${!CERTS[@]}"; do
        url="${CERTS[$name]}"
        dest="${CERT_DIR}/${name}"
        if [ ! -s "$dest" ]; then
            echo "[NCA-CERTS] Скачивание ${url}..."
            if curl -fsSL --connect-timeout 10 --max-time 30 "$url" -o "${dest}.tmp"; then
                # Конвертируем DER -> PEM при необходимости
                if openssl x509 -inform DER -in "${dest}.tmp" -out "$dest" 2>/dev/null; then
                    rm -f "${dest}.tmp"
                elif openssl x509 -inform PEM -in "${dest}.tmp" -out "$dest" 2>/dev/null; then
                    rm -f "${dest}.tmp"
                else
                    rm -f "${dest}.tmp"
                    echo "[NCA-CERTS] Предупреждение: не удалось распознать сертификат ${name}"
                fi
            else
                rm -f "${dest}.tmp"
                echo "[NCA-CERTS] Предупреждение: недоступен ${url}"
            fi
        fi
    done

    update-ca-certificates --fresh >/dev/null 2>&1 || update-ca-certificates >/dev/null 2>&1 || true
}

import_to_nss() {
    local nssdb="${1:-/config/.pki/nssdb}"
    mkdir -p "$nssdb"
    if [ ! -f "${nssdb}/cert9.db" ]; then
        certutil -d "sql:${nssdb}" -N --empty-password || true
    fi

    for cert in "${CERT_DIR}"/*.crt; do
        [ -f "$cert" ] || continue
        local nick
        nick="NCA-RK-$(basename "$cert" .crt)"
        certutil -d "sql:${nssdb}" -A -t "C,," -n "$nick" -i "$cert" 2>/dev/null || true
    done

    # Если NCALayer уже сгенерировал локальный корневой сертификат для wss://127.0.0.1:13579
    for local_ca in \
        /config/.config/NCALayer/certs/*.crt \
        /config/.config/NCALayer/certs/*.cer \
        /config/.config/NCALayer/certs/*.pem \
        /opt/ncalayer/certs/*.crt; do
        [ -f "$local_ca" ] || continue
        local nick
        nick="NCALayer-Local-$(basename "$local_ca")"
        certutil -d "sql:${nssdb}" -A -t "C,," -n "$nick" -i "$local_ca" 2>/dev/null || true
    done
}

download_certs

if [ "${1:-}" != "--system-only" ]; then
    import_to_nss "/config/.pki/nssdb"
fi
