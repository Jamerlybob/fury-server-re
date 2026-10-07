"""Attach the existing ProcessEvent probe to a live Fury client for an ability click."""
import pathlib
import sys
import time

import frida


probe_path = pathlib.Path(__file__).with_name("processevent-probe.js")
hold = float(sys.argv[1]) if len(sys.argv) > 1 else 90.0
device = frida.get_local_device()
processes = [process for process in device.enumerate_processes() if process.name.lower() == "fury.exe"]
if len(processes) != 1:
    raise SystemExit(f"expected one Fury.exe, found {len(processes)}")

session = device.attach(processes[0].pid)
script = session.create_script(probe_path.read_text(encoding="utf-8"))


def on_message(message, _data):
    if message.get("type") == "send":
        payload = message["payload"]
        tag = payload.get("tag", "")
        if ("GNames" in tag or "PerformAbility" in tag or "CheckUseItem" in tag
                or "RequestAbility" in tag or "ReportAbilityFailureCode" in tag
                or "ServerQueueAbility" in tag):
            print(tag, flush=True)
    else:
        print(message, flush=True)


script.on("message", on_message)
script.load()
print(f">> attached to Fury.exe pid {processes[0].pid}; click slot 1 after READY", flush=True)
time.sleep(10)
print(">> READY: click slot 1 now", flush=True)
time.sleep(hold)
session.detach()
