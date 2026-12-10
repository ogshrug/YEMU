#!/bin/bash
# imitation of T1036 (masquerading) + T1564.001 (hidden files): copies a binary to a hidden path named like a
# kernel thread and starts it detached
mkdir -p "$HOME/.cache/.sys"
cp /bin/sleep "$HOME/.cache/.sys/.kworker"
chmod 755 "$HOME/.cache/.sys/.kworker"
(exec -a "[kworker/0:2]" "$HOME/.cache/.sys/.kworker" 60 &) 2>/dev/null
