#!/bin/sh
# imitation of T1070 (indicator removal): turns off shell history, wipes it and the user's recent-file records
unset HISTFILE
rm -f "$HOME/.bash_history" "$HOME/.python_history" "$HOME/.lesshst" "$HOME/.viminfo"
rm -f "$HOME/.local/share/recently-used.xbel"
ln -sf /dev/null "$HOME/.bash_history"
touch -d '2020-01-01' "$HOME/.profile" 2>/dev/null
