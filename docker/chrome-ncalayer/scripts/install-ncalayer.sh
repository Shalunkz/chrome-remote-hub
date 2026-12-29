#!/usr/bin/env bash
set -euo pipefail

NCALAYER_DIR="/opt/ncalayer"
mkdir -p "$NCALAYER_DIR"

if [ -f "${NCALAYER_DIR}/NCALayer.jar" ]; then
    echo "[NCALayer] Уже установлен в ${NCALAYER_DIR}"
    exit 0
fi

# Официальный URL дистрибутива NCALayer для Linux (можно переопределить через NCALAYER_URL)
URLS=(
    "${NCALAYER_URL:-}"
    "https://ncl.pki.gov.kz/images/NCALayer/ncalayer.zip"
    "https://ncl.pki.gov.kz/images/NCALayer/NCALayer_Linux.zip"
    "https://pki.gov.kz/images/NCALayer/ncalayer.zip"
)

TMP_ZIP="/tmp/ncalayer_linux.zip"
DOWNLOADED=0

for url in "${URLS[@]}"; do
    [ -n "$url" ] || continue
    echo "[NCALayer] Пробуем скачать: ${url}"
    if curl -fsSL --connect-timeout 15 --max-time 120 "$url" -o "$TMP_ZIP"; then
        if unzip -tq "$TMP_ZIP" >/dev/null 2>&1; then
            DOWNLOADED=1
            break
        fi
    fi
    rm -f "$TMP_ZIP"
done

if [ "$DOWNLOADED" -eq 1 ]; then
    echo "[NCALayer] Распаковка в ${NCALAYER_DIR}..."
    unzip -qo "$TMP_ZIP" -d "$NCALAYER_DIR"
    rm -f "$TMP_ZIP"
    # Если внутри архива вложенная папка (например NCALayer/), выравниваем структуру
    if [ ! -f "${NCALAYER_DIR}/NCALayer.jar" ]; then
        JAR_PATH="$(find "$NCALAYER_DIR" -maxdepth 3 -name 'NCALayer.jar' | head -n 1 || true)"
        if [ -n "$JAR_PATH" ]; then
            SUBDIR="$(dirname "$JAR_PATH")"
            if [ "$SUBDIR" != "$NCALAYER_DIR" ]; then
                cp -a "${SUBDIR}/." "$NCALAYER_DIR/"
            fi
        fi
    fi
    chmod -R a+rX "$NCALAYER_DIR"
    echo "[NCALayer] Успешно установлен."
else
    echo "[NCALayer] ПРЕДУПРЕЖДЕНИЕ: Не удалось скачать NCALayer_Linux.zip автоматически."
    echo "[NCALayer] Вы можете положить NCALayer_Linux.zip вручную в docker/chrome-ncalayer/ или задать NCALAYER_URL."
fi
