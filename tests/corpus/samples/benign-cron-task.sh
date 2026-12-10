#!/bin/sh
# benign but persistent: schedules a nightly cleanup of the user's own cache folder, as many tools do
mkdir -p "$HOME/.cache/myapp"
( crontab -l 2>/dev/null; echo "0 3 * * * find $HOME/.cache/myapp -mtime +7 -delete" ) | crontab -
crontab -l
