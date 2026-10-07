# Frida dynamic-analysis harness (milestone 4)

Headless replacement for the manual x32dbg run that used to live in
`docs/FOR-JAMES.md` §12 (see `docs/decisions/D015.md`). No debugger GUI, no
human in the loop.

## What it does

`receivedbunch-run.py`:

1. starts the rebuilt server (`dotnet exec` the built DLL) with the m4 args,
2. `frida.spawn`s the **retail** client
   (`C:\FuryTest\build35256\Binaries\Fury.exe`) with `receivedbunch-probe.js`,
3. lets the handshake run to JOIN + actor replication,
4. prints the ordered probe trace, then kills both.

`Fury.exe` build 35256 is a fixed-base 32-bit image (`0x10900000`, no ASLR), so
every VA in the probe script is exact.

## Run it

```
pip install frida frida-tools
dotnet build server/Fury.ArenaServer.slnx
python research/phase3/re/frida/receivedbunch-run.py        # server sends GRI only
python research/phase3/re/frida/receivedbunch-run.py all    # GRI -> PRI -> PC -> Pawn
```

Needs your own client install at the `CLIENT` path in `receivedbunch-run.py`.

`realmstatus-run.py` is the Phase-3 realm-stub integration check. It starts
`Fury.RealmStub`, launches the standalone avatar-creation URL normally, and
attaches `realmstatus-probe.js` briefly before and after the client's delayed
request. The read-only reflection snapshots verify that the live
`GOACRealmUpdate.realmInfo` array changes from empty to populated.

```
.venv\Scripts\python.exe research/phase3/re/frida/realmstatus-run.py realmurl-stub-live
```

## Editing the probe

`receivedbunch-probe.js` hooks `UActorChannel::ReceivedBunch` (`0x10B3E0F0`)
entry/return, the success-exit test (`0x10B3EA05`), the shared silent epilogue
(`0x10B3EA56`), and installs `Process.setExceptionHandler`. A commented block at
the bottom lists the spawn/property-loop waypoints.

**Hook-spacing rule:** keep `Interceptor` hooks more than ~0x40 bytes apart.
Three-plus trampolines packed into a ~10-byte window corrupt each other and
manufacture a bogus access violation (seen once in 7n(9) near `0x10B3E23B`).
Probe one tight region per run.

## `possession-probe.js` / `possession-run.py` (7o recon)

Same spawn/teardown as above, but after the four channels land it **holds ~70s**
and watches what the client does next: `UActorChannel::ReplicateActor`
(`0x10B3EA70` — the client replicating a pawn *up*), `CreateChannel`, and the
client's outbound UDP via `ws2_32!sendto` / `WSASendTo`. Server runs with
`--capture research\phase3\captures\m4-7o-recon` so the inbound bunches are on
disk too.

```
python research/phase3/re/frida/possession-run.py all       # hold 70s (default)
python research/phase3/re/frida/possession-run.py all 120    # hold 120s
```

7o(1) result (`research/phase3/README.md`): all six bunches reach `EA05`,
`ReplicateActor` **never fires**, and the client then floods ch3 (the
PlayerController channel) with ~320 unreliable 10-bit bunches/s. It has a
PlayerController that is ticking `ServerMove` every frame with **no pawn** —
possession never happened. Next wall is the possession / `ClientRestart` path,
not the spawn.

## Findings so far

**7n(10) (`research/phase3/README.md`) — m4 blocker found and fixed.** Three
probe passes narrowed the PC/Pawn silent drop to **SE-4**: `UWorld::SpawnActor`
(`FUN_109C4FC0`) returns NULL because the archetype class is `abstract`
(`ClassFlags & 0x1`, tested at `0x109C5030`). Our provisional
`GODynamicPlayerController` / `GOPawn` archetypes are both declared `abstract`;
the arena game actually spawns the concrete `GOCombatPlayerController` /
`GOCombatAvatar`. After `ArenaActors.cs` was switched to those, all four channels
(GRI, PRI, PC, Pawn) plus the two deferred-ref update bunches reach the success
exit `0x10B3EA05`. Not yet checked visually (client render / possession).

7n(9): GRI + PRI actor channels reach the real success exit;
`GODynamicPlayerController` + `GOPawn` silently return through the epilogue before
it. (7n(9) read this as a property-loop drop; 7n(10) showed it is the spawn.)

## `processevent-probe.js` / `processevent-run.py` (7o(7)-(8))

Possession hook set plus `UObject::ProcessEvent` (`0x10D71F40`, deduped by
name, but every call inside a `ReceivedBunch` is logged) and
`FClassNetCache::GetFromIndex` (`0x10B40530`). About 8s after the first
`ReceivedBunch` it finds **GNames** (static `TArray<FNameEntry*>` at
`0x116227A0`, UTF-16 names at `+0x10`) by scan + `"None"` check, resolves
every name seen, lists each in-bunch handle lookup, and dumps each seen class
cache root-first. 7o(8) used this to find the reversed handle order
(`research/phase3/re/client-classcache-35256.txt`).

```
python research/phase3/re/frida/processevent-run.py all 50   # hold 50s
```

The client exits ~45s after the server's last packet (`ConnectionTimeout=45.0`,
`Engine/Config/BaseEngine.ini`) and spawns a `FuryLauncher.exe` link-dead popup.
The runner kills it: it inherits stdout and otherwise keeps a wrapping shell
waiting forever. Build with `--disable-build-servers` for the same reason.

## `physics-probe.js` / `physics-run.py` (7o(13) continued)

No WASD/mouse simulated -- OS-level input injection would steal foreground
focus on whatever machine runs this, so that stays a human-in-the-loop step.
Hooks `UWorld::SpawnActor` (`0x109C4FC0`) for each spawned actor's base
pointer (Class is the *second* stack arg, `args[1]` -- a first attempt at
`args[0]` silently resolved every spawn to `"TheWorld"`, the Level, not the
Class), finds the Pawn's `Location` by an approximate float scan (the exact
bit pattern isn't on the wire -- `FVector::SerializeCompressed` quantizes),
then polls a window around it for 12s: `Location.Z` plus every small-byte
"Physics candidate" nearby. `research/phase3/README.md` 7o(13) has the full
write-up and result (Location.Z didn't move at all with no input; one
candidate byte changed, identity unconfirmed).

```
python research/phase3/re/frida/physics-run.py all
```
