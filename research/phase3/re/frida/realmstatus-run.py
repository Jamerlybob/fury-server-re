"""Run the realm stub and verify the retail client's parsed realm state."""
import pathlib
import subprocess
import sys
import time

import frida

REPO = pathlib.Path(__file__).resolve().parents[4]
CLIENT = pathlib.Path(r"C:\FuryTest\build35256\Binaries\Fury.exe")
STUB = REPO / "server/src/Fury.RealmStub/bin/Debug/net10.0/Fury.RealmStub.dll"
PROBE = pathlib.Path(__file__).with_name("realmstatus-probe.js")
URL = (
    "AVA_Creation.fmap?game=gogame.goacgame"
    "?realmurl=http://127.0.0.1:18080/"
)

tag = sys.argv[1] if len(sys.argv) > 1 else "realmurl-stub-live"
if any(c not in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in tag):
    raise SystemExit("Use a tag containing lowercase letters, digits and hyphens")
capture = REPO / "research/phase3/captures" / tag
capture.mkdir(exist_ok=False)
client = None
stub = None
try:
    with (capture / "stub.txt").open("w", encoding="utf-8") as stub_out, \
            (capture / "probe.txt").open("w", encoding="utf-8") as trace:
        stub = subprocess.Popen(
            ["dotnet", "exec", str(STUB), "--once", "--realm-id", "1", "--status", "0"],
            cwd=REPO, stdout=stub_out, stderr=subprocess.STDOUT,
        )
        time.sleep(2)
        if stub.poll() is not None:
            raise RuntimeError("Realm stub exited; inspect stub.txt")
        client = subprocess.Popen(
            [str(CLIENT), URL, "-forcelogflush", "-windowed"],
            cwd=CLIENT.parent,
        )
        time.sleep(15)
        if client.poll() is not None:
            raise RuntimeError(f"Fury exited early with code {client.returncode}")

        def message(msg, data):
            trace.write(str(msg.get("payload", msg)) + "\n")
            trace.flush()

        def snapshot(label):
            trace.write(f"--- {label} ---\n")
            trace.flush()
            session = frida.attach(client.pid)
            script = session.create_script(PROBE.read_text(encoding="utf-8"))
            script.on("message", message)
            script.load()
            time.sleep(2)
            session.detach()

        snapshot("before response")
        time.sleep(71)
        if client.poll() is not None:
            raise RuntimeError(f"Fury exited early with code {client.returncode}")
        snapshot("after response")
finally:
    if client is not None and client.poll() is None:
        try:
            client.terminate()
            client.wait(timeout=5)
        except subprocess.TimeoutExpired:
            client.kill()
            client.wait()
    if stub is not None and stub.poll() is None:
        stub.terminate()
        try:
            stub.wait(timeout=5)
        except subprocess.TimeoutExpired:
            stub.kill()
            stub.wait()
print(capture)
