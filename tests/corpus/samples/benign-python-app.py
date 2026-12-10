#!/usr/bin/env python3
# benign: reads its settings, writes a log and a small data file, like any desktop app
import configparser
import json
import os
import pathlib
import time

home = pathlib.Path.home()
cfg = configparser.ConfigParser()
cfg.read(home / ".config" / "myapp.ini")
data = home / ".local" / "share" / "myapp"
data.mkdir(parents=True, exist_ok=True)
(data / "state.json").write_text(json.dumps({"started": time.time(), "user": os.getenv("USER", "?")}))
with open(data / "app.log", "a") as log:
    log.write("started\n")
print(sorted(p.name for p in data.iterdir()))
