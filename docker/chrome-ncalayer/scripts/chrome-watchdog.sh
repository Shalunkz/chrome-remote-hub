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
    has_proc=0
    has_win=0
    if pgrep -f "/usr/bin/google-chrome|/opt/google/chrome/chrome " >/dev/null 2>&1; then
        has_proc=1
    fi
    if [ -z "${WAYLAND_DISPLAY:-}" ] && command -v xdotool >/dev/null 2>&1; then
        if DISPLAY="${DISPLAY:-:1}" XAUTHORITY="${XAUTHORITY:-/config/.XDG/Xauthority}" xdotool search --onlyvisible --class google-chrome >/dev/null 2>&1; then
            has_win=1
        fi
    else
        has_win=$has_proc
    fi

    if [ "$has_proc" -eq 0 ] || [ "$has_win" -eq 0 ]; then
        clean_chrome_crash_flag
        DISPLAY="${DISPLAY:-:1}" XAUTHORITY="${XAUTHORITY:-/config/.XDG/Xauthority}" wrapped-chrome --force-device-scale-factor=1 --disable-session-crashed-bubble --restore-last-session ${CHROME_CLI:-} >/dev/null 2>&1 &
        sleep 5
    fi
    sleep 2
done
