#!/bin/sh
# benign: an app checking for a newer version, then downloading the release notes
current=1.4.2
latest=$(curl -s -m 5 https://downloads.example-app.org/latest.txt || echo "$current")
echo "installed $current, latest $latest"
curl -s -m 5 -o /tmp/release-notes.html https://downloads.example-app.org/notes.html
