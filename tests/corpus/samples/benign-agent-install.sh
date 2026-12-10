#!/bin/sh
# benign but persistent: installs a monitoring agent for the user, with a config download and a user service
mkdir -p "$HOME/.local/share/acme-agent" "$HOME/.config/systemd/user" "$HOME/.config/acme-agent"
curl -s -m 5 -o "$HOME/.config/acme-agent/agent.yaml" https://config.example-app.org/agent.yaml
printf '#!/bin/sh\nwhile :; do uptime >> "$HOME/.local/share/acme-agent/metrics.log"; sleep 60; done\n' \
  > "$HOME/.local/share/acme-agent/acme-agent"
chmod 755 "$HOME/.local/share/acme-agent/acme-agent"
cat > "$HOME/.config/systemd/user/acme-agent.service" <<EOF
[Unit]
Description=ACME metrics agent
[Service]
ExecStart=$HOME/.local/share/acme-agent/acme-agent
[Install]
WantedBy=default.target
EOF
systemctl --user daemon-reload 2>/dev/null; systemctl --user enable acme-agent.service 2>/dev/null
echo "ACME agent installed"
