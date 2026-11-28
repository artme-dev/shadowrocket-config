#!/bin/sh
# Выключить ежедневное обновление. Опубликованные профили и VPN не трогает.
set -eu
LABEL=com.local.custom-network-refresh
/bin/launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
/bin/launchctl disable "gui/$(id -u)/$LABEL"
rm -f "$HOME/Library/LaunchAgents/$LABEL.plist"
echo 'Ежедневное обновление выключено. Включить обратно: scheduled/enable.sh'
