"""
Headless dynamic-analysis harness for m4 7o(13) continued a fifth time:
catches the actual property-application WRITE inside
UActorChannel::ReceivedBunch's per-handle loop (propapply-probe.js), instead
of another candidate-value scan. No live input needed -- the channel-open
bunches (and their property-apply calls) fire automatically on JOIN, well
before any WASD would matter.

    python propapply-run.py            # server sends GRI only
    python propapply-run.py all        # server sends GRI -> PRI -> PC -> Pawn
    python propapply-run.py all 20 tag # HOLD seconds, capture-dir tag

Requires: a local client install at CLIENT below, and a built server
(dotnet build server/Fury.ArenaServer.slnx).
"""
import frida, subprocess, sys, time, threading, os, pathlib

REPO = pathlib.Path(__file__).resolve().parents[4]
DLL = REPO / r"server/src/Fury.ArenaServer/bin/Debug/net10.0/Fury.ArenaServer.dll"
CLIENT = r"C:\FuryTest\build35256\Binaries\Fury.exe"
JS = (pathlib.Path(__file__).with_name("propapply-probe.js")).read_text(encoding="utf-8")
ACTORS = sys.argv[1] if len(sys.argv) > 1 else "GRI"
HOLD = float(sys.argv[2]) if len(sys.argv) > 2 else 15.0
TAG = sys.argv[3] if len(sys.argv) > 3 else "m4-propapply"

srv = subprocess.Popen(
    ["dotnet", "exec", str(DLL),
     "--capture", r"research\phase3\captures\%s" % TAG,
     "--challenge", "CHALLENGE NONCE=0 VER=2797 MINVER=2327",
     "--welcome", "WELCOME LEVEL=EL1_Mortem GAME=GOGame.GOCombatGameEL1",
     "--actors", ACTORS, "--uses", "--basepkg", "omit"],
    cwd=str(REPO), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)

srv_lines = []
def pump():
    for ln in srv.stdout:
        srv_lines.append(ln.rstrip())
        print("[srv]", ln.rstrip(), flush=True)
threading.Thread(target=pump, daemon=True).start()

t0 = time.time()
while time.time() - t0 < 30:
    if any("listening" in l.lower() for l in srv_lines):
        break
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
while time.time() - t0 < 30 + HOLD:
    tags = [e.get("tag", "") for e in events if "tag" in e]
    if entered_at is None and any("APPLY" in t for t in tags):
        entered_at = time.time(); print(f">> first APPLY seen, holding {HOLD:.0f}s", flush=True)
    if entered_at and time.time() - entered_at > HOLD:
        break
    if srv.poll() is not None and entered_at is None:
        print(">> server ended before any APPLY"); time.sleep(1); break
    time.sleep(0.5)

try: frida.kill(pid)
except Exception: pass
srv.terminate()
try: srv.wait(5)
except Exception: srv.kill()

print("\n==== ATTACH REPORT ====")
for e in events:
    if "attach" in e:
        print(f'  {e["attach"]:32} ok={e["ok"]}' + ("" if e["ok"] else f'  ERR {e.get("err","")}'))
print("\n==== ORDERED PROBE TRACE ====")
for e in events:
    if "tag" in e:
        print(f'{e["seq"]:3}  [tid {e["tid"]}]  {e["tag"]}' if "tid" in e else f'{e["seq"]:3}  {e["tag"]}')
print(f"\nentered any APPLY: {entered_at is not None}")

physics = [e for e in events if "tag" in e and "PHYSICS" in e["tag"]]
print(f"\nPhysics-tagged apply events: {len(physics)}")
for e in physics:
    print(" ", e["tag"].strip())
