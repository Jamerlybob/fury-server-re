# The arena server

A standalone server that speaks the UE3 replication protocol of the shipped
Fury client. C# / .NET 10. The decompiled script is the specification for game
behaviour; `research/phase3/re/wire-format.md` is the specification for the
wire.

Scope so far: one connection, one map (`EL1_Mortem`), loopback only, no auth
and no persistence.

## Layout

```
Fury.ArenaServer.slnx
src/Fury.Net/            wire primitives with no game knowledge
  BitReader / BitWriter    LSB-first bit streams, UE3's ranged-int encoding
  Bunch, IncomingPacket    the packet and bunch framing, both directions
  NetConnection, NetChannel  packet ids, per-channel sequence, ACK and NAK resend
  PackageMap               the object-reference codec
  ValueSerializer, RepValue  how each property type goes on the wire
  ReplicationConditions    the script's replication{} blocks as C# predicates
src/Fury.Packages/       everything that needs the client's compiled script
  ScriptPackageSet         loads the .u packages, rebuilds the net-index space
  ClassNetCache            per-class replication handle tables
  PackageNegotiation       the USES / HAVE exchange
  ActorReplicator          channel-open record plus property block for one actor
  ArenaSession, ArenaActors  which actors to open, in what order, with what values
  MovementRpc              decodes ServerMove / DualServerMove
src/Fury.ArenaServer/    the host
  Program.cs               UDP loop and the control-channel state machine
  SelfTests.cs             offline checks behind --selftest
  Reports.cs               offline diagnostics that print what would be sent
src/Fury.RealmStub/      HTTP realm-status reply, the minimum the client accepts
```

## Build

Build the [patched UELib](../README.md#build-and-test) first. Then, from
the repository root (Bash or PowerShell):

```
dotnet build server/Fury.ArenaServer.slnx -c Release -p:FuryUELibDll="$PWD/uelib/src/bin/Release/net10.0/Eliot.UELib.dll"
```

Run the built DLLs with `dotnet exec`. On Windows, Smart App Control can block
a freshly built `.exe`, and `dotnet exec` on the DLL sidesteps that.

## Offline modes

Both `--selftest` commands in the [build instructions](../README.md#build-and-test)
run without opening a socket. The realm stub checks the HTTP status line,
content length and response body. The following modes are for the arena
server and also run offline:

| flag | needs game files | what it does |
|---|---|---|
| `--selftest` | no | byte-exact `HELLO` against a real capture, reliable delivery (including packet-id wrap and timed retries), object-reference codec, handle tables, value serializers, actor replication, session ordering, movement RPC round-trip, package negotiation |
| `--replay <dir>` | no | decode a directory of captured datagrams |
| `--packages [scriptDir]` | yes | print the replication net-index space |
| `--classcache [Class...] [scriptDir] [--decompiled <dir>]` | yes | print and verify the handle table per class; optionally cross-check against decompiled replication blocks |
| `--replicate [Class...] [scriptDir]` | yes | build the initial replication for a class and print it |
| `--funcflags <ClassName> <FunctionName> [scriptDir]` | yes | print the flags for a script function |
| `--session all [scriptDir]` | yes | dry-run the whole post-`JOIN` session, every bunch |
| `--movement-replay <dir> [--script <scriptDir>]` | yes | decode the movement RPCs in a saved capture |

`scriptDir` defaults to `GOGame/ScriptFinalRelease` in the repository root.
For `--selftest`, set `FURY_SCRIPT_DIR` to use a different directory. If the
directory is missing, only the shipped-package index check is skipped.

## Live

```
dotnet exec .../Fury.ArenaServer.dll --actors all --uses --basepkg omit --script <scriptDir>
Fury.exe 127.0.0.1:7777
```

That is the route that reaches a visible, controllable character. No launcher,
login service or realm service is involved: connecting straight to an arena
bypasses the client's native RPC tier.

| flag | effect |
|---|---|
| `--actors GRI[,PRI,PC,Pawn] \| all` | after `JOIN`, open an actor channel per listed actor |
| `--uses` | send the `USES` package lines before `WELCOME` |
| `--basepkg self\|empty\|omit` | how `BASEPKG` is written in each `USES` line |
| `--welcome "<line>"`, `--challenge "<line>"` | override the control replies (`--reply` is an alias for `--challenge`) |
| `--capture <dir>` | save every datagram as `rx_*.bin` / `tx_*.bin` |
| `--no-ack`, `--observe-only`, `--max-sends <n>` | probes: withhold ACKs, never reply, cap sends |

Several flags exist only because they were the experiment that settled a
question (`--uses-d0`, `--uses-gen`, `--uses-key`). They are kept so the
refuted alternatives stay reproducible.

## Realm stub

`Fury.RealmStub` is a separate executable. `--realm-id <n>` selects a positive
realm id (default `1`), and `--status <n>` selects normal (`0`, the default),
full (`1`) or unavailable (`2`). In live mode `--once` stops the stub after
one request.

## The handshake

```
client                                   server
HELLO P=1 REVISION=0 MINVER=2327 VER=2797
                                         CHALLENGE NONCE=0 VER=2797 MINVER=2327
NETSPEED, LOGIN
                                         USES x 11            (one per script package)
HAVE x 11
                                         WELCOME LEVEL=EL1_Mortem GAME=...
(client loads the map)
CRC x 11, JOIN
                                         actor channels: GRI, PRI, PC, Pawn, ...
ServerMove ...                           ClientAckGoodMove
```

## Known and open

Known, each backed by a live run or a capture:

- UDP, 14-bit packet ids. An ACK record is one flag bit plus the packet id.
  This build keeps no ACK history: a gap in the acked ids is the NAK.
- The client only finishes loading the map if the package negotiation
  completes. Without `--uses` it reaches `JOIN`, acknowledges every actor
  bunch, and sits on the loading screen forever.
- The version id in `USES` must be exactly 40 hex characters: the package GUID
  followed by the dword stored right after it in the package header.
- The realm status endpoint is plain HTTP: `GET /` with `User-Agent: Fury`, and
  a body of `<realmID=1 status=0>` is enough.
- Movement arrives as `ServerMove` or `DualServerMove` on the player
  controller's channel. If the server does not reply `ClientAckGoodMove`, the
  client's saved-move list never drains and almost every call becomes a
  `DualServerMove`.

Open:

- Ability activation. The request never leaves the client; the current lead is
  in the checks that run before `ServerQueueAbility`.
- Whether the server has to verify the client's eleven `CRC` lines.
- More than one connection, and authoritative movement with correction.
