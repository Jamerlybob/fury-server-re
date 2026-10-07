"""Gate-4 PostBeginPlay differential check.

hotkey-probe-run.py attaches to an ALREADY-RUNNING client, so its
ProcessEvent hook is installed well after actor spawn/PostBeginPlay already
ran -- it can never observe whether PostBeginPlay fires for the D012
shortcut route (research/phase4a/README.md, "Live test: replication worked,
but the client-side registration didn't happen", explanation 1).

This script instead follows receivedbunch-run.py's pattern: start the
server, then frida.spawn() the retail client SUSPENDED, attach and load
hotkey-probe.js (TARGETS now includes 'PostBeginPlay'), THEN resume -- so
the hook is live before a single client script function runs, including
actor-open PostBeginPlay. frida.spawn()+attach() owns the process from
creation, so unlike attaching to a foreign already-running Fury.exe this
does not need an elevated/UAC process (matches receivedbunch-run.py, which
never needed one).

Still needs a human at the keyboard for the actual hotkey press -- OS-level
input injection stays out of this harness by design (see physics-run.py).

    .venv\\Scripts\\python.exe hotkey-postbeginplay-run.py [hold_seconds]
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
JS = (pathlib.Path(__file__).with_name("hotkey-probe.js")).read_text(encoding="utf-8")
HOLD = float(sys.argv[1]) if len(sys.argv) > 1 else 90.0

CAPTURE_DIR = REPO / "research" / "phase3" / "captures" / "m4-phase4a-gate4-postbeginplay2"
LOG_DIR = REPO / "research" / "phase3" / "captures" / "hotkey-probe"
LOG_DIR.mkdir(parents=True, exist_ok=True)
log_path = LOG_DIR / f"{datetime.datetime.now():%Y%m%d-%H%M%S}-spawn.txt"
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
    log(f">> client resumed pid {pid}, holding {HOLD:.0f}s -- press the ability hotkey / click it now")
    time.sleep(HOLD)

    try:
        session.detach()
    except Exception:
        pass
    srv.terminate()
    try:
        srv.wait(5)
    except Exception:
        srv.kill()
    log(">> ===== server stdout =====")
    for ln in srv_lines:
        log(ln)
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
