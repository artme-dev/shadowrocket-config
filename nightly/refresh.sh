#!/bin/sh
# Ночное обновление профилей. Запускает launchd; вручную: nightly/refresh.sh [--dry-run]
#
# Обновляет ключи тех же серверов и публикует только кандидата, прошедшего проверку
# (tools/refresh.py). Состав серверов и правила не трогает, VPN не переключает.
set -u
# launchd даёт почти пустое окружение: uv, gh, sing-box и xray лежат вне /usr/bin.
export PATH="/opt/homebrew/bin:$HOME/.local/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT" || exit 1
MODE=--publish
[ "${1:-}" = "--dry-run" ] && MODE=

notify() {
  # Текст передаётся аргументом, а не подставляется в исходник AppleScript.
  /usr/bin/osascript -e 'on run argv
display notification (item 1 of argv) with title "Сеть: обновление профилей"
end run' "$1" >/dev/null 2>&1 || true
}

attempt() {
  echo "=== $(date '+%Y-%m-%d %H:%M:%S %z') refresh ${MODE:-(dry run)}"
  OUTPUT=$(uv run --quiet tools/refresh.py $MODE 2>&1)
  CODE=$?
  printf '%s\n' "$OUTPUT"
  return $CODE
}

attempt
CODE=$?
if [ "$CODE" -ne 0 ]; then
  # Ночью сеть или провайдер могут быть недоступны недолго: одна повторная попытка.
  echo "--- exit $CODE, retry in 15 minutes"
  sleep 900
  attempt
  CODE=$?
fi

case "$CODE" in
  0) if [ -n "$MODE" ] && printf '%s' "$OUTPUT" | grep -q 'kill switch на Mac отстал'; then
       notify 'Профили обновлены. Kill switch на Mac отстал от профиля: запусти mac-guards/enable.sh'
     fi ;;
  2) notify 'Кандидат не прошёл проверку, опубликованный профиль не изменён. Запусти: python3 tools/netcheck.py' ;;
  *) notify 'Обновление не выполнено из-за ошибки. Журнал: ~/Library/Logs/custom-network-refresh.log' ;;
esac
echo "=== exit $CODE"
exit "$CODE"
