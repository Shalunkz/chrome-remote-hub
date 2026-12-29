#!/usr/bin/env bash
set -u

export HOME="${HOME:-/config}"
export DISPLAY="${DISPLAY:-:0}"
export LC_ALL="ru_RU.UTF-8"
export LANG="ru_RU.UTF-8"

LOG_FILE="/config/ncalayer.log"
USER_NCALAYER_DIR="/config/NCALayer"
mkdir -p "/config/EDS" "/config/.pki/nssdb"

# Первичная тихая установка официального NCALayer в профиль пользователя (/config/NCALayer)
if [ ! -x "${USER_NCALAYER_DIR}/ncalayer.sh" ] && [ -x /opt/ncalayer/ncalayer.sh ]; then
    echo "$(date -Iseconds) [NCALayer] Первичная установка NCALayer в ${USER_NCALAYER_DIR}..." >> "$LOG_FILE"
    (
        cd /opt/ncalayer
        printf "\ny\n" | ./ncalayer.sh --nogui >> "$LOG_FILE" 2>&1 || true
    )
fi

if [ ! -x "${USER_NCALAYER_DIR}/ncalayer.sh" ]; then
    echo "$(date -Iseconds) [NCALayer] ОШИБКА: ${USER_NCALAYER_DIR}/ncalayer.sh не найден." >> "$LOG_FILE"
    exit 0
fi

# Ждём готовности Xwayland (:0) или X11 (:1)
for _ in $(seq 1 30); do
    if [ -e "/tmp/.X11-unix/X0" ]; then
        export DISPLAY=":0"
        break
    elif [ -e "/tmp/.X11-unix/X1" ]; then
        export DISPLAY=":1"
        break
    fi
    sleep 1
done

cd "$USER_NCALAYER_DIR"

# Тихий watchdog: запускаем NCALayer только если процесс Java действительно не работает
while true; do
    if ! pgrep -f "NCALayer/ncalayer.sh" >/dev/null 2>&1; then
        echo "$(date -Iseconds) [NCALayer] Запуск NCALayer (--run) на DISPLAY=${DISPLAY}..." >> "$LOG_FILE"
        "${USER_NCALAYER_DIR}/ncalayer.sh" --run >> "$LOG_FILE" 2>&1 || true
        sleep 6
        /usr/local/bin/install-nca-certs.sh >> "$LOG_FILE" 2>&1 || true
    fi
    sleep 5
done
