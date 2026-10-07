"""Gate-4 init-order race check: does GOGameScoreELM's PostBeginPlay fire
before or after DAT_1160df98 (GetClientSystems's cached return value,
function-map.md "Native function binding") is first populated?

Follows hotkey-postbeginplay-run.py's pattern exactly: start the server,
frida.spawn() the client SUSPENDED, attach + load before resume so no
actor-open event (including PostBeginPlay) is missed. No human input needed
-- this is a passive timing capture, not a hotkey press.

    .venv\\Scripts\\python.exe getclientsystems-race-run.py
"""
import datetime
import os
import pathlib
import subprocess
import sys
import threading
import time

import frida

REPO = pathlib.Path(__file__).resolve().parents[4]
DLL = REPO / r"server/src/Fury.ArenaServer/bin/Debug/net10.0/Fury.ArenaServer.dll"
CLIENT = r"C:\FuryTest\build35256\Binaries\Fury.exe"
JS = (pathlib.Path(__file__).with_name("getclientsystems-race-probe.js")).read_text(encoding="utf-8")

CAPTURE_DIR = REPO / "research" / "phase3" / "captures" / "m4-phase4a-getclientsystems-race"
LOG_DIR = REPO / "research" / "phase3" / "captures" / "hotkey-probe"
LOG_DIR.mkdir(parents=True, exist_ok=True)
log_path = LOG_DIR / f"{datetime.datetime.now():%Y%m%d-%H%M%S}-race.txt"
log_file = log_path.open("w", encoding="utf-8")


def log(msg):
    print(msg, flush=True)
    log_file.write(str(msg) + "\n")
    log_file.flush()


def main():
    CAPTURE_DIR.mkdir(parents=True, exist_ok=True)
    srv = subprocess.Popen(
        ["dotnet", "exec", str(DLL),
         "--capture", str(CAPTURE_DIR),
         "--challenge", "CHALLENGE NONCE=0 VER=2797 MINVER=2327",
         "--welcome", "WELCOME LEVEL=EL1_Mortem GAME=GOGame.GOCombatGameEL1",
         "--actors", "all", "--uses", "--basepkg", "omit"],
        cwd=str(REPO), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)

    srv_lines = []
    def pump():
        for ln in srv.stdout:
            srv_lines.append(ln.rstrip())
    threading.Thread(target=pump, daemon=True).start()

    t0 = time.time()
    while time.time() - t0 < 30:
        if any("script set ready" in l.lower() or "listening" in l.lower() for l in srv_lines):
            break
        if srv.poll() is not None:
            log("!! server exited early rc=" + str(srv.returncode))
            log("\n".join(srv_lines))
            return
        time.sleep(0.3)
    log(">> server up")

    pid = frida.spawn([CLIENT, "127.0.0.1:7777", "-forcelogflush", "-windowed"], cwd=os.path.dirname(CLIENT))
    session = frida.attach(pid)
    script = session.create_script(JS)

    def on_message(msg, data):
        if msg.get("type") == "send":
            log(msg["payload"])
        else:
            log("[error] " + str(msg))

    script.on("message", on_message)
    script.load()
    frida.resume(pid)
    log(f">> client resumed pid {pid}, capturing for 25s")
    time.sleep(25)

    try:
        session.detach()
    except Exception:
        pass
    srv.terminate()
    try:
        srv.wait(5)
    except Exception:
        srv.kill()
    log(">> done")


try:
    main()
except Exception:
    import traceback
    log(">> EXCEPTION")
    log(traceback.format_exc())
finally:
    log(f">> log written to {log_path}")
    log_file.close()
