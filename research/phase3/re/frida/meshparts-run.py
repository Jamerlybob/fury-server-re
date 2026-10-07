"""Mesh-parts diagnostics against the retail client; saves a compact trace.

Build the server first, then: python meshparts-run.py m4-meshparts-baseline
Optional trailing flags: thirdperson wireframe
Requires Frida and the existing C:/FuryTest client. Only spawned processes stop.
"""
import pathlib
import subprocess
import sys
import time

import frida

REPO = pathlib.Path(__file__).resolve().parents[4]
CLIENT = pathlib.Path(r"C:\FuryTest\build35256\Binaries\Fury.exe")
DLL = REPO / "server/src/Fury.ArenaServer/bin/Debug/net10.0/Fury.ArenaServer.dll"
tag = sys.argv[1] if len(sys.argv) > 1 else "m4-meshparts-baseline"
hold = float(sys.argv[2]) if len(sys.argv) > 2 else 18
options = set(sys.argv[3:])
unknown = options - {"wireframe", "thirdperson"}
if unknown:
    raise SystemExit(f"Unknown option(s): {', '.join(sorted(unknown))}")
wireframe = "wireframe" in options
thirdperson = "thirdperson" in options
if not 10 <= hold <= 60:
    raise SystemExit("Hold duration must be between 10 and 60 seconds")
if not tag.startswith("m4-") or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in tag):
    raise SystemExit("Use an m4- tag containing lowercase letters, digits and hyphens")
capture = REPO / "research/phase3/captures" / tag
capture.mkdir(exist_ok=False)
pid = None
server = None
try:
    with (capture / "server.txt").open("w", encoding="utf-8") as out, \
            (capture / "meshparts.txt").open("w", encoding="utf-8") as trace:
        server = subprocess.Popen([
            "dotnet", "exec", str(DLL), "--capture", str(capture),
            "--actors", "all", "--uses", "--basepkg", "omit",
        ], cwd=REPO, stdout=out, stderr=subprocess.STDOUT)
        time.sleep(3)
        if server.poll() is not None:
            raise RuntimeError("Server exited; inspect server.txt")
        pid = frida.spawn([str(CLIENT), "127.0.0.1:7777", "-windowed"], cwd=str(CLIENT.parent))
        session = frida.attach(pid)
        script = session.create_script(pathlib.Path(__file__).with_name("meshparts-probe.js").read_text(encoding="utf-8"))

        def message(msg, data):
            trace.write(str(msg.get("payload", msg)) + "\n")
            trace.flush()

        script.on("message", message)
        script.load()
        if wireframe:
            script.exports_sync.setwireframe(True)
        if thirdperson:
            script.exports_sync.setcameradistance(6.0)
        frida.resume(pid)
        time.sleep(hold)
        frida.kill(pid)
        pid = None
        session.detach()
finally:
    if pid is not None:
        try:
            frida.kill(pid)
        except frida.ProcessNotFoundError:
            pass
    if server is not None:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()
print(capture)
