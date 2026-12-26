# fury-server-re

[![ci](https://github.com/Jamerlybob/fury-server-re/actions/workflows/ci.yml/badge.svg)](https://github.com/Jamerlybob/fury-server-re/actions/workflows/ci.yml)

A from-scratch server for **Fury**, Auran's 2007 PvP MMO on Unreal Engine 3,
written against nothing but the retail client.

Fury's servers went dark in 2008. What survives is a client install (build
`35256`, April 2008). There is no server binary, no source and no protocol
documentation. This repo is the reverse-engineering that fills that gap and the
server built from it.

![An unmodified Fury client standing in the Mortem arena, served by this code](docs/img/in-the-arena.gif)

*The shipped client, unpatched, connected to the server in this repo. No equipment or name yet, hence the underwear and "Unknown Entity".*

The long-form story, dead ends included, is the devlog:
**<https://jamerlybob.github.io/fury-devlog/>**

## Where it is

| | |
|---|---|
| Connection handshake (`HELLO`, `CHALLENGE`, `LOGIN`, `USES`/`HAVE`, `WELCOME`, `CRC`, `JOIN`) | working against the real client |
| Reliable delivery (packet ids, per-channel sequence, ACK, gap-derived NAK resend) | working |
| Actor replication (channel open, property blocks, object references, replication conditions) | working for the four actors a client needs to spawn |
| Client loads the `EL1_Mortem` arena with a visible, animated, controllable character | working |
| Movement RPCs (`ServerMove`, `DualServerMove`) decoded and acknowledged | working |
| Ability activation | open, see below |
| More than one client, authoritative movement, persistence, login and realm services | not started |

This is a single-player-on-loopback milestone, not a playable game. It is
published because the protocol work is the hard part and somebody else reviving
a UE3 title may be able to use it.

## What is in here

```
server/                     the server. C# / .NET 10, four projects, about 6,000 lines
  src/Fury.Net/             bit-level reader and writer, bunches, reliable delivery,
                            object-reference codec, per-type value serializers
  src/Fury.Packages/        loads the client's compiled script to rebuild the
                            replication index space; actor replication; movement RPCs
  src/Fury.ArenaServer/     UDP host, control-channel state machine, selftests
  src/Fury.RealmStub/       the smallest HTTP realm-status reply the client accepts
research/phase3/re/         the binary side
  wire-format.md            the actor-replication wire format, decoded from Fury.exe
  function-map.md           which address is which UE3 function
  scripts/                  Ghidra headless scripts and a hand-rolled PE parser
  frida/                    runtime probes that answered what static analysis could not
research/phase2/            the script side: class hierarchy, login path, database
                            procedures, the GOTXT data format and its decoder,
                            and the decompiler patch
docs/decisions/             a few decision records that explain the route taken
```

## How it was done

**Decompiling the script.** Fury ships its game logic as compiled UnrealScript.
Stock decompilers could not open the packages: this build is package version
`407/36` with licensee changes. `research/phase2/uelib-fury-build35256.patch`
teaches [UELib](https://github.com/EliotVU/Unreal-Library) to read it. The
decompiled script then served as the specification for everything the client
expects a server to do.

**Reading the engine out of the binary.** The network layer is native C++ and
is not in the script. The wire format in `research/phase3/re/wire-format.md`
comes from Ghidra decompilation of `Fury.exe`, with each claim tagged
`CONFIRMED`, `PROBABLE`, `INFERRED` or `OPEN` depending on whether a real capture
backs it.

**Asking the running client.** Where static analysis ran out, Frida probes
hooked the live client to see which branch it took and what it had in memory.

**Proving it.** The server's selftest rebuilds the client's first packet from
our own encoder and compares it byte for byte with what the real client put on
the wire. Every later layer has a round-trip check of the same kind.

A few findings that cost the most time:

- UE3's ranged-int encoding has a **value-dependent bit width**. The loop bound
  uses the value accumulated so far, so it is not `ceil(log2(max))`.
- Enum fields are `ceil(log2(NumEnums - 1))` bits wide, and `NumEnums` includes
  the compiler's hidden `_MAX` entry. `ENetRole` is 3 bits on the wire, not 2.
- The client rejected every package-negotiation line until it turned out its
  parser hard-requires a 40-character version id: the 32-hex GUID plus a
  licensee dword that sits right after the GUID in each package.
- One blocker on the way to abilities was an **8 ms init-order race** on the
  client between two replicated actors. The fix was the order the server opens
  channels in. Abilities are still not firing; the next gate is written up as
  open.

## Ground rules

- **No game files.** Nothing shipped by Auran is in this repo: no binaries, no
  content, no compiled script, and none of the decompiled script. You need your
  own client install.
- **No leaked engine source.** Everything about the engine side comes from the
  retail executable or from Epic's publicly released UDK script.
- **No guessed protocol.** If a field or an ordering is not known, the code says
  so and stops, and the question is written down as open. Code comments call
  this "the no-guess rule".
- **Non-commercial.** This is a hobby preservation project, done with the
  knowledge of Auran co-founder Tony Hilliam
  ([the email](https://jamerlybob.github.io/fury-devlog/posts/i-emailed-the-guy-who-made-fury/)).

## Build and test

Needs the .NET 10 SDK. From the repository root, build the patched UELib
and run both offline selftests as in CI (Bash or PowerShell):

```
git clone https://github.com/EliotVU/Unreal-Library.git uelib
git -C uelib checkout dab9a3be1875d09450c021f8ecc06f5f65a56242
git -C uelib apply ../research/phase2/uelib-fury-build35256.patch
dotnet build uelib/src/Eliot.UELib.csproj -c Release -f net10.0

dotnet build server/Fury.ArenaServer.slnx -c Release -p:FuryUELibDll="$PWD/uelib/src/bin/Release/net10.0/Eliot.UELib.dll"
dotnet exec server/src/Fury.ArenaServer/bin/Release/net10.0/Fury.ArenaServer.dll --selftest
dotnet exec server/src/Fury.RealmStub/bin/Release/net10.0/Fury.RealmStub.dll --selftest
```

The selftests run without game files. If the client script directory is
absent, the arena selftest reports one skip: the shipped-package index check.
The object-reference codec tests still run. See the [server README](server/README.md#offline-modes)
for `FURY_SCRIPT_DIR` and the other offline modes.

## Reading the research notes

The files under `research/` are working notes, published as written. The step
labels (`7o(11)`, `m4`) are just the order things were tried in. Some documents
referenced in the notes and code comments aren't in this repo, including
`research/phase3/README.md` and `research/phase4a/README.md`. For the published
wire notes, start with [the phase 3 index](research/phase3/re/README.md).

## How this was built

I am learning as I go, and I direct AI coding agents (Claude Code and Codex)
for most of the implementation and analysis. I decide what gets investigated,
run the client, and check the results against the real thing. There is a post
about exactly how much of this is me:
[How Much of This Is Me?](https://jamerlybob.github.io/fury-devlog/posts/how-much-of-this-is-me/)

## Licence

The code and notes here are MIT licensed, see `LICENSE`. Fury, its assets and
its trademarks belong to their respective owners. UELib is MIT licensed by its
author.
