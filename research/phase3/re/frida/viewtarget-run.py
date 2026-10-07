"""
m4 7o(13) continued a fourth time: is Controller.Pawn / Pawn.Controller
actually set on the client after possession, or is the PC's camera running
with no pawn linked at all? See viewtarget-probe.js's header for the
technique (pointer-value scan, not a static offset guess).

    python viewtarget-run.py all 20

Needs the Debug build (server/src/Fury.ArenaServer/bin/Debug) and your own
client install at CLIENT, same as the other re/frida runners.
"""
import frida, subprocess, sys, time, threading, os, pathlib

REPO = pathlib.Path(__file__).resolve().parents[4]
DLL = REPO / r"server/src/Fury.ArenaServer/bin/Debug/net10.0/Fury.ArenaServer.dll"
CLIENT = r"C:\FuryTest\build35256\Binaries\Fury.exe"
JS = (pathlib.Path(__file__).with_name("viewtarget-probe.js")).read_text(encoding="utf-8")
ACTORS = sys.argv[1] if len(sys.argv) > 1 else "all"
# afterSpawns() fires 6s after the first SpawnActor; give the whole run
# comfortable headroom past that on top of the ~40s the handshake/JOIN itself
# can take.
HOLD = float(sys.argv[2]) if len(sys.argv) > 2 else 20.0
TAG = sys.argv[3] if len(sys.argv) > 3 else "m4-7o-viewtarget"

srv = subprocess.Popen(
    ["dotnet", "exec", str(DLL),
     "--capture", str(pathlib.Path("research") / "phase3" / "captures" / TAG),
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

t0 = time.time(); entered_at = None; done_at = None
while time.time() - t0 < 40 + HOLD:
    tags = [e.get("tag", "") for e in events if "tag" in e]
    if entered_at is None and any("ENTER ReceivedBunch" in t for t in tags):
        entered_at = time.time(); print(f">> first ENTER seen, holding up to {HOLD:.0f}s more", flush=True)
    if done_at is None and any("Pawn->Controller pointer scan" in t for t in tags):
        done_at = time.time(); print(">> pointer scans finished, closing", flush=True)
        break
    if entered_at and time.time() - entered_at > HOLD: break
    if srv.poll() is not None and entered_at is None:
        print(">> server ended before ENTER"); time.sleep(1); break
    time.sleep(0.5)

# Clean WM_CLOSE first (processevent-run.py's 7o(9) lesson: a hard kill loses
# Launch.log, which is only written on a clean exit).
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

print("\n==== SERVER TAIL (last 40) ====")
for l in srv_lines[-40:]:
    print(l)
