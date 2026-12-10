#!/bin/sh
# benign: archives the user's notes and config into /tmp and keeps the newest three archives
mkdir -p "$HOME/notes" && date > "$HOME/notes/today.txt"
tar -czf "/tmp/backup-$(date +%s).tar.gz" -C "$HOME" notes .config 2>/dev/null
ls -1t /tmp/backup-*.tar.gz | tail -n +4 | xargs -r rm -f
echo "backup done"
