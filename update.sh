#!/usr/bin/env bash
set -euo pipefail

# Обновление базового образа Google Chrome + NCALayer + сертификаты НУЦ РК
# и мягкое пересоздание всех контейнеров пользователей (данные и ЭЦП сохраняются).

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_FILE="${PROJECT_DIR}/data/update.log"
mkdir -p "${PROJECT_DIR}/data"

log() {
    echo "$(date -Iseconds) [UPDATE] $*" | tee -a "$LOG_FILE"
}

cd "$PROJECT_DIR"
log "=== Начало обновления образа chrome-ncalayer:latest ==="

log "1/4 Загрузка свежего базового образа lscr.io/linuxserver/chrome:latest..."
docker pull lscr.io/linuxserver/chrome:latest >> "$LOG_FILE" 2>&1

log "2/4 Пересборка chrome-ncalayer:latest (без кэша, с актуальным NCALayer и сертификатами НУЦ РК)..."
docker compose --profile build-only build --no-cache chrome-image >> "$LOG_FILE" 2>&1

log "3/4 Пересоздание контейнеров пользователей (с сохранением профилей, ЭЦП и текущего статуса)..."
docker exec chrome-remote-admin python3 -c '
import db
from docker_manager import DockerManager
dm = DockerManager()
rt = dm.get_containers_runtime_map(False)
users = db.list_users()
for u in users:
    was_running = rt.get(u["username"], {}).get("status") == "running"
    dm.create_or_recreate_container(u, start=was_running)
    print(f"Updated {u[\"username\"]} (running={was_running})")
' | tee -a "$LOG_FILE"

log "4/4 Очистка старых слоёв Docker..."
docker image prune -f >> "$LOG_FILE" 2>&1 || true

log "=== Обновление успешно завершено ==="
