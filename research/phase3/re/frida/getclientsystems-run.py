"""Gate-4 follow-up: read GetClientSystems's compiled iNative/Func live.

function-map.md's new "Native function binding" section confirms the
UFunction offsets (+0x8C FunctionFlags, +0x90 iNative, +0xA8 Func) and the
GNatives mechanism, but GetClientSystems's actual iNative value lives only in
loaded GOGame.u export data -- not in Fury.exe's static image. This reads it
straight off the live UFunction object instead of static-parsing the .u file.

No human input needed: unlike hotkey-postbeginplay-run.py, this is a pure
read of already-resolved class/function metadata that's present as soon as
the client links its packages, well before actor spawn. Still starts the
server and spawns the client itself (frida.spawn(), no elevation needed),
following the same pattern as hotkey-postbeginplay-run.py / receivedbunch-run.py.

    .venv\\Scripts\\python.exe getclientsystems-run.py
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
JS = (pathlib.Path(__file__).with_name("ability-state-probe.js")).read_text(encoding="utf-8")

CAPTURE_DIR = REPO / "research" / "phase3" / "captures" / "m4-phase4a-getclientsystems"
LOG_DIR = REPO / "research" / "phase3" / "captures" / "ability-state"
LOG_DIR.mkdir(parents=True, exist_ok=True)
log_path = LOG_DIR / f"{datetime.datetime.now():%Y%m%d-%H%M%S}-getclientsystems.txt"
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
    script.load()
    frida.resume(pid)
    log(f">> client resumed pid {pid}, polling for GetClientSystems resolution")

    deadline = time.time() + 90
    last = None
    while time.time() < deadline:
        try:
            last = script.exports_sync.snapshot()
        except Exception as exc:
            log(f"!! snapshot call failed: {exc}")
            break
        log(">> poll: " + " | ".join(l for l in last if l.startswith("live ") or l.startswith("GetClientSystems@")
                                       or l.startswith("DAT_1160df98") or l.startswith("live counts")))
        if any(l.startswith("live GOGameScoreELM count=1") for l in last) and \
           any(l.startswith("DAT_1160df98") for l in last):
            break
        time.sleep(2)

    log(">> final snapshot:")
    for line in (last or []):
        log(line)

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
