#!/usr/bin/env bash
# Автоперезапуск Google Chrome, если пользователь закрыл последнюю вкладку / окно

set -u

export HOME="${HOME:-/config}"
export LC_ALL="ru_RU.UTF-8"
export LANG="ru_RU.UTF-8"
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

while true; do
    if ! pgrep -f "/opt/google/chrome/chrome" >/dev/null 2>&1; then
        clean_chrome_crash_flag
        wrapped-chrome --force-device-scale-factor=1 --disable-session-crashed-bubble --restore-last-session ${CHROME_CLI:-} >/dev/null 2>&1 &
        sleep 4
    fi
    sleep 2
done
