"""
7o(7): which UFunction actually fires for each side of the 7o(6) exchange?
Same rig as possession-run.py (server up, spawn+hold the retail client), but
with processevent-probe.js, which adds the UObject::ProcessEvent hook
(0x10D71F40) on top of the possession hook set.

    python processevent-run.py all
"""
import frida, subprocess, sys, time, threading, os, pathlib

REPO = pathlib.Path(__file__).resolve().parents[4]
DLL = REPO / r"server/src/Fury.ArenaServer/bin/Debug/net10.0/Fury.ArenaServer.dll"
CLIENT = r"C:\FuryTest\build35256\Binaries\Fury.exe"
JS = (pathlib.Path(__file__).with_name("processevent-probe.js")).read_text(encoding="utf-8")
ACTORS = sys.argv[1] if len(sys.argv) > 1 else "all"
HOLD = float(sys.argv[2]) if len(sys.argv) > 2 else 70.0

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
    if entered_at is None and any("ENTER ReceivedBunch" in t for t in tags):
        entered_at = time.time(); print(f">> first ENTER seen, holding {HOLD:.0f}s", flush=True)
    if entered_at and time.time() - entered_at > HOLD: break
    if srv.poll() is not None and entered_at is None:
        print(">> server ended before ENTER"); time.sleep(1); break
    time.sleep(0.5)

# 7o(9): with server keepalives the client never goes link-dead, and a hard
# kill loses Launch.log (it is only written on a clean exit). WM_CLOSE its
# top-level windows first, give it a few seconds, then kill as before.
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
# The client spawns FuryLauncher.exe on link-dead; it inherits our stdout and
# keeps a caller's pipe open (a PowerShell wrapper) until it is closed.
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

rep = [e for e in events if "tag" in e and "ReplicateActor" in e["tag"]]
udp = [e for e in events if "tag" in e and e["tag"].startswith("udp ")]
land = [e for e in events if "tag" in e and "landed=" in e["tag"]]
pe = [e for e in events if "tag" in e and "ProcessEvent in-bunch" in e["tag"]]
print("\n==== SUMMARY ====")
print(f"entered ReceivedBunch : {entered_at is not None}")
print(f"in-bunch ProcessEvent : {len(pe)}")
for e in pe:
    print("   ", e["tag"])
print(f"ReplicateActor events : {len(rep)}   (client replicating a pawn UP)")
print(f"post-JOIN udp sends   : {len(udp)}")
print(f"last landed= line     : {land[-1]['tag'] if land else '(none)'}")

print("\n==== SERVER TAIL (last 40) ====")
for l in srv_lines[-40:]:
    print(l)

capdir = REPO / r"research\phase3\captures\m4-7o-recon"
if capdir.exists():
    print("\n==== CAPTURE FILES ====")
    for f in sorted(capdir.iterdir()):
        print(f"  {f.name}  ({f.stat().st_size} B)")
