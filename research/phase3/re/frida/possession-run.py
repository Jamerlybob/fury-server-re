"""
7o recon: run the m4 actor set to EA05, then HOLD ~70s and watch whether the
client keeps talking / starts replicating a pawn up. Based on the committed
receivedbunch-run.py; longer hold, possession-probe.js, richer end dump.

    python possession-run.py all
"""
import frida, subprocess, sys, time, threading, os, pathlib

REPO = pathlib.Path(__file__).resolve().parents[4]
DLL = REPO / r"server/src/Fury.ArenaServer/bin/Debug/net10.0/Fury.ArenaServer.dll"
CLIENT = r"C:\FuryTest\build35256\Binaries\Fury.exe"
JS = (pathlib.Path(__file__).with_name("possession-probe.js")).read_text(encoding="utf-8")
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

try: frida.kill(pid)
except Exception: pass
srv.terminate()
try: srv.wait(5)
except Exception: srv.kill()

print("\n==== ATTACH REPORT ====")
for e in events:
    if "attach" in e:
        print(f'  {e["attach"]:22} ok={e["ok"]}' + ("" if e["ok"] else f'  ERR {e.get("err","")}'))
print("\n==== ORDERED PROBE TRACE ====")
for e in events:
    if "tag" in e:
        print(f'{e["seq"]:3}  {e["tag"]}')

rep = [e for e in events if "tag" in e and "ReplicateActor" in e["tag"]]
udp = [e for e in events if "tag" in e and e["tag"].startswith("udp ")]
land = [e for e in events if "tag" in e and "landed=" in e["tag"]]
print("\n==== SUMMARY ====")
print(f"entered ReceivedBunch : {entered_at is not None}")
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
