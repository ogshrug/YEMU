#!/bin/sh
# benign: installs a small command-line tool for the current user, with a menu entry and an icon
mkdir -p "$HOME/.local/bin" "$HOME/.local/share/applications" "$HOME/.local/share/icons"
printf '#!/bin/sh\necho "notes: $*" >> "$HOME/notes.txt"\n' > "$HOME/.local/bin/jot"
chmod +x "$HOME/.local/bin/jot"
curl -s -m 5 -o "$HOME/.local/share/icons/jot.png" https://cdn.example-app.org/jot.png
printf '[Desktop Entry]\nName=Jot\nExec=%s/.local/bin/jot\nIcon=jot\nType=Application\n' "$HOME" \
  > "$HOME/.local/share/applications/jot.desktop"
"$HOME/.local/bin/jot" installed
