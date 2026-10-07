"""
m4 7o(11) thread B: which function actually calls UChannel::SendBunch
(0x10B3CAD0) for the client's outbound reliable-server RPC
(NotifyClientDroppedLoadingScreen, GOAvatar.uc:2638)? The static call-graph
hunt (GhidraCallGraphDump seeded at SendBunch) found only known senders --
no AActor::CallRemoteFunction -- so SendBunch is probably virtual and
CallRemoteFunction dispatches through the channel's vtable, an indirect call
Ghidra's static xrefs don't cover. Same rig as processevent-run.py (server up,
spawn+hold the retail client, clean WM_CLOSE exit for Launch.log), with
callremote-probe.js: every SendBunch call, its ChIndex, and a native
backtrace.

    python callremote-run.py all 90
"""
import frida, subprocess, sys, time, threading, os, pathlib

REPO = pathlib.Path(__file__).resolve().parents[4]
DLL = REPO / r"server/src/Fury.ArenaServer/bin/Debug/net10.0/Fury.ArenaServer.dll"
CLIENT = r"C:\FuryTest\build35256\Binaries\Fury.exe"
JS = (pathlib.Path(__file__).with_name("callremote-probe.js")).read_text(encoding="utf-8")
ACTORS = sys.argv[1] if len(sys.argv) > 1 else "all"
HOLD = float(sys.argv[2]) if len(sys.argv) > 2 else 90.0

srv = subprocess.Popen(
    ["dotnet", "exec", str(DLL),
     "--capture", r"research\phase3\captures\m4-7o-recon",
     "--challenge", "CHALLENGE NONCE=0 VER=2797 MINVER=2327",
     "--welcome", "WELCOME LEVEL=EL1_Mortem GAME=GOGame.GOCombatGameEL1",
     "--actors", ACTORS, "--uses", "--basepkg", "omit"],
    cwd=str(REPO), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)

srv_lines = []
def pump():
    for ln in srv.stdout:
        srv_lines.append(ln.rstrip()); print("[srv]", ln.rstrip(), flush=True)
threading.Thread(target=pump, daemon=True).start()

t0 = time.time()
while time.time() - t0 < 30:
    if any("listening" in l.lower() for l in srv_lines): break
    if srv.poll() is not None:
        print("!! server exited early rc=", srv.returncode); sys.exit(1)
    time.sleep(0.3)
else:
    print("!! server never printed 'listening'"); srv.terminate(); sys.exit(1)
print(">> server up, spawning client under frida", flush=True)

events = []
def on_message(msg, data):
    if msg.get("type") == "send":
        events.append(msg["payload"]); print("[frida]", msg["payload"], flush=True)
    else:
        print("[frida-err]", msg, flush=True)

pid = frida.spawn([CLIENT, "127.0.0.1:7777", "-windowed"], cwd=os.path.dirname(CLIENT))
session = frida.attach(pid)
script = session.create_script(JS)
script.on("message", on_message)
script.load()
frida.resume(pid)
print(">> client resumed pid", pid, flush=True)

t0 = time.time(); entered_at = None
while time.time() - t0 < 40 + HOLD:
    tags = [e.get("tag", "") for e in events if "tag" in e]
    if entered_at is None and any("ReplicateActor" in t or "SendBunch" in t for t in tags):
        pass  # keep running to the full hold either way -- we want the whole session
    if time.time() - t0 > HOLD: break
    if srv.poll() is not None:
        print(">> server ended early"); time.sleep(1); break
    time.sleep(0.5)

# 7o(9): WM_CLOSE for a clean exit so Launch.log gets written.
import ctypes
from ctypes import wintypes
_u32 = ctypes.windll.user32
_wins = []
@ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
def _enum(hwnd, _):
    p = wintypes.DWORD(); _u32.GetWindowThreadProcessId(hwnd, ctypes.byref(p))
    if p.value == pid and _u32.IsWindowVisible(hwnd): _wins.append(hwnd)
    return True
_u32.EnumWindows(_enum, 0)
for h in _wins: _u32.PostMessageW(h, 0x0010, 0, 0)   # WM_CLOSE
print(f">> WM_CLOSE to {len(_wins)} window(s), waiting for a clean exit", flush=True)
t_close = time.time()
while time.time() - t_close < 10:
    r = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True)
    if str(pid) not in r.stdout: print(">> client exited cleanly", flush=True); break
    time.sleep(0.5)
try: frida.kill(pid)
except Exception: pass
logs = sorted(pathlib.Path(CLIENT).parents[1].joinpath("GOGame", "Logs").glob("Launch*.log"),
              key=lambda p: p.stat().st_mtime)
if logs:
    dst = REPO / r"research\phase3\captures\m4-7o-recon" / "client-Launch.log"
    dst.write_bytes(logs[-1].read_bytes())
    print(f">> client log {logs[-1].name} ({logs[-1].stat().st_size} B) copied to {dst}", flush=True)
subprocess.run(["taskkill", "/IM", "FuryLauncher.exe", "/F"], capture_output=True)
srv.terminate()
try: srv.wait(5)
except Exception: srv.kill()

print("\n==== ATTACH REPORT ====")
for e in events:
    if "attach" in e:
        print(f'  {e["attach"]:22} ok={e["ok"]}' + ("" if e["ok"] else f'  ERR {e.get("err","")}'))
print("\n==== ORDERED PROBE TRACE ====")
tagged = [e for e in events if "tag" in e]
t0_ms = tagged[0]["t"] if tagged else 0
for e in tagged:
    print(f'{e["seq"]:3}  t+{(e["t"]-t0_ms)/1000.0:7.3f}s  {e["tag"]}')

sb = [e for e in events if "tag" in e and "SendBunch" in e["tag"]]
print("\n==== SUMMARY ====")
print(f"SendBunch calls (client-side) : {len(sb)}")
for e in sb:
    print("   ", e["tag"])

print("\n==== SERVER TAIL (last 60) ====")
for l in srv_lines[-60:]:
    print(l)
