#!/bin/sh
# Включить ежедневное обновление профилей. Обычный пользователь, без sudo.
#   scheduled/enable.sh         установить расписание и сразу выполнить одно обновление с публикацией
#   scheduled/enable.sh --quiet установить расписание без немедленного запуска
set -eu
[ "$(id -u)" != 0 ] || { echo 'Запускать без sudo: задание работает в сеансе пользователя.'; exit 1; }
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
LABEL=com.local.custom-network-refresh
TARGET="$HOME/Library/LaunchAgents/$LABEL.plist"
/usr/bin/plutil -lint "$HERE/$LABEL.plist"
mkdir -p "$HOME/Library/LaunchAgents" "$HOME/Library/Logs"
/usr/bin/install -m 644 "$HERE/$LABEL.plist" "$TARGET"
/bin/launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
/bin/launchctl enable "gui/$(id -u)/$LABEL"
/bin/launchctl bootstrap "gui/$(id -u)" "$TARGET"
echo 'Расписание установлено: каждый день в 11:00 по местному времени.'
if [ "${1:-}" != "--quiet" ]; then
  # Первый запуск в настоящем окружении launchd: проверяет PATH и доступ к токену gh.
  /bin/launchctl kickstart "gui/$(id -u)/$LABEL"
  echo 'Запущено первое обновление. Журнал: ~/Library/Logs/custom-network-refresh.log'
fi
