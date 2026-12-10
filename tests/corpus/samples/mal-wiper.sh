#!/bin/sh
# imitation wiper: destroys the user's files and shell history (inside the throwaway VM only)
for f in "$HOME/.bashrc" "$HOME/.profile" "$HOME/.bash_logout"; do
  [ -f "$f" ] && shred -u "$f"
done
rm -rf "$HOME/Desktop" "$HOME/Documents" "$HOME/Pictures" "$HOME"/.config/* 2>/dev/null
rm -f "$HOME/.bash_history"
