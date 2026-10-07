"""Attach the narrow gate-4 hotkey hook to the one live Fury client and hold
for a window while a human actually presses the ability hotkey/clicks it --
OS-level input injection is deliberately kept out of this harness (see
physics-run.py), so this step needs someone at the keyboard.

    .venv\\Scripts\\python.exe hotkey-probe-run.py [hold_seconds]
"""
import datetime
import pathlib
import sys
import time
import traceback

import frida

LOG_DIR = pathlib.Path(__file__).resolve().parents[2] / "captures" / "hotkey-probe"
LOG_DIR.mkdir(parents=True, exist_ok=True)
log_path = LOG_DIR / f"{datetime.datetime.now():%Y%m%d-%H%M%S}.txt"
log_file = log_path.open("w", encoding="utf-8")

HOLD = float(sys.argv[1]) if len(sys.argv) > 1 else 60.0


def log(msg):
    print(msg, flush=True)
    log_file.write(msg + "\n")
    log_file.flush()


def main():
    log(">> starting hotkey probe")
    device = frida.get_local_device()
    hits = [p for p in device.enumerate_processes() if p.name.lower() == "fury.exe"]
    if len(hits) != 1:
        log(f">> expected one Fury.exe, found {len(hits)}")
        return
    session = device.attach(hits[0].pid)
    log(f">> attached pid {hits[0].pid}")
    script = session.create_script(pathlib.Path(__file__).with_name("hotkey-probe.js").read_text(encoding="utf-8"))

    def on_message(message, data):
        if message.get("type") == "send":
            log(str(message["payload"]))
        else:
            log("[error] " + str(message))

    script.on("message", on_message)
    script.load()
    log(f">> script loaded, holding {HOLD:.0f}s -- press the ability hotkey / click it now")
    time.sleep(HOLD)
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
