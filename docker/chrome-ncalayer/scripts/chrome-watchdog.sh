#!/usr/bin/env bash
# Автоперезапуск Google Chrome, если пользователь закрыл последнюю вкладку / окно

set -u

export HOME="${HOME:-/config}"
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/config/.XDG}"
export PULSE_SERVER="${PULSE_SERVER:-unix:/config/.XDG/pulse/native}"
export PULSE_RUNTIME_PATH="${PULSE_RUNTIME_PATH:-/config/.XDG/pulse}"
if [ -f /config/.XDG/selkies-alsa.conf ]; then
    export ALSA_CONFIG_PATH="/config/.XDG/selkies-alsa.conf"
fi
export LC_ALL="ru_RU.UTF-8"
export LANG="ru_RU.UTF-8"
export LANGUAGE="ru_RU.UTF-8"
export GDK_SCALE=1
export GDK_DPI_SCALE=1

clean_chrome_crash_flag() {
    local prefs="/config/.config/google-chrome/Default/Preferences"
    if [ -f "$prefs" ]; then
        sed -i 's/"exited_cleanly":false/"exited_cleanly":true/g; s/"exit_type":"Crashed"/"exit_type":"Normal"/g' "$prefs" 2>/dev/null || true
    fi
}

# Даём основному autostart 5 секунд на первый запуск Chrome
sleep 5

is_chrome_running() {
    ps -eo args | grep -E "(/usr/bin/google-chrome|/opt/google/chrome/chrome) " | grep -v -- "--type=" | grep -v "crashpad" | grep -v grep >/dev/null 2>&1
}

while true; do
    if ! is_chrome_running; then
        clean_chrome_crash_flag
        rm -f /config/.config/google-chrome/Singleton* 2>/dev/null || true
        CERT_FLAG=""
        if [ -f /etc/opt/chrome/policies/managed/.ignore_cert_errors ]; then
            [ "$(cat /etc/opt/chrome/policies/managed/.ignore_cert_errors 2>/dev/null)" = "1" ] && CERT_FLAG="--ignore-certificate-errors"
        elif [ "${IGNORE_CERT_ERRORS:-true}" = "true" ]; then
            CERT_FLAG="--ignore-certificate-errors"
        fi
        DISPLAY="${DISPLAY:-:1}" XAUTHORITY="${XAUTHORITY:-/config/.XDG/Xauthority}" LANGUAGE="ru_RU.UTF-8" LANG="ru_RU.UTF-8" LC_ALL="ru_RU.UTF-8" wrapped-chrome --lang=ru --force-device-scale-factor=1 ${CERT_FLAG} --disable-session-crashed-bubble --restore-last-session ${CHROME_CLI:-} >/dev/null 2>&1 &
        sleep 6
    fi
    sleep 2
done
