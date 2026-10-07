"""Attach the read-only ability-state snapshot to the one live Fury client.

Frida injection needs an elevated process. When this script is launched via a
UAC prompt, that elevation spawns a separate console the invoking shell never
sees, so console-only output looks like "exits without output" even on
success or on a clean exception. Log to a file as well as stdout so the
result survives regardless of how the elevated process was launched.
"""
import datetime
import pathlib
import sys
import traceback

import frida

LOG_DIR = pathlib.Path(__file__).resolve().parents[2] / "captures" / "ability-state"
LOG_DIR.mkdir(parents=True, exist_ok=True)
log_path = LOG_DIR / f"{datetime.datetime.now():%Y%m%d-%H%M%S}.txt"
log_file = log_path.open("w", encoding="utf-8")


def log(msg):
    print(msg, flush=True)
    log_file.write(msg + "\n")
    log_file.flush()


def main():
    log(">> starting ability-state snapshot")
    device = frida.get_local_device()
    hits = [p for p in device.enumerate_processes() if p.name.lower() == "fury.exe"]
    if len(hits) != 1:
        log(f">> expected one Fury.exe, found {len(hits)}")
        return
    session = device.attach(hits[0].pid)
    log(f">> attached pid {hits[0].pid}")
    script = session.create_script(pathlib.Path(__file__).with_name("ability-state-probe.js").read_text(encoding="utf-8"))
    script.load()
    log(">> script loaded")
    snapshot = script.exports_sync.snapshot()
    log(f"snapshot rows={len(snapshot)}")
    for line in snapshot:
        log(line)
    session.detach()


try:
    main()
except Exception:
    log(">> EXCEPTION")
    log(traceback.format_exc())
    sys.exit(1)
finally:
    log(f">> log written to {log_path}")
    log_file.close()
