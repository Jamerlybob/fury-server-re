# Candidate replication functions in `Fury.exe` (build 35256)

> **SUPERSEDED (identities only), 2026-09-08.** The Ghidra pass happened — see
> **`function-map.md`** for the real `FUN_` ↔ UE3 name mapping and an explicit
> correction table, and **`wire-format.md`** for the decoded format. The ref VAs
> and strings below are still accurate and were the way in; the *"this function
> is X"* hypotheses in C2, C3, C4, C6, C7, C13 and C15 are **wrong** and are
> corrected in `function-map.md`. Do not cite this file for a function identity.

Recon pass, 2026-09-08. **This is a map for a later Ghidra pass, not a
decode.** No disassembler was used — regions were located by scanning `.text`
for the little-endian VA of a replication-related string as an instruction
immediate (`scripts/xref_scan.py`), clustering the hits, and walking to the
nearest MSVC prologue / `ret`+padding boundary. Function bounds are
**approximate**; the reliable data point for each entry is the **ref VA** (the
`push <string>` site), which drops a later disassembler straight into the
containing function.

Reproduce:

```
python research/phase3/re/scripts/xref_scan.py "C:/FuryTest/build35256/Binaries/Fury.exe" \
    --tsv research/phase3/re/replication-strings.tsv
```

Confidence legend: **M-H** = multiple independent in-function anchors agree;
**M** = one strong anchor + plausible size/shape; **L-M** = single anchor,
boundary guesswork shaky or cluster contains several small functions.

All VAs are `Fury.exe` preferred-base (ImageBase 0x10900000). `file_off = VA -
0x10900000`.

---

## The bunch / packet reader (unknowns #1, #2, #5)

### C1 — `UNetConnection::ReceivedPacket` (packet demux + ACK history + channel create)
- **approx** VA start `0x10970610`, body runs to ~`0x10970F5D`. (The
  boundary finder's `[0x10970610, …)` also swallows the next function,
  `SendRawBunch`, below — 0x10970610 is just the nearest strong prologue it
  could see.)
- **anchors** (`push imm32` of each string, all in `[0x10970610, 0x10970F5D)`):
  - `0x10970C95` → `ReceivedPacket> ... error: bunch missing ack (packet size == %d)`
  - `0x10970CEE` → `ReceivedPacket> ... error: bunch header overflowed`
  - `0x10970E05` → `ReceivedPacket> ... trying to create channel of unknown type %d`
  - `0x10970E9F`, `0x10970EAB` → `ReceivedPacket> ... new channel refused but close bunch is broken`
  - `0x10970EC2` → `ReceivedPacket> ... new channel refused but close bunch did not set bClose`
- **hypothesis**: the per-packet entry point. Reads the 14-bit `PacketId`, then
  the **ACK-history run** (unknown #5 — the `100…` tail seen in m2), then loops
  bunch headers, creating `UChannel`s on demand and rejecting unknown channel
  types. Confidence **M-H** (five distinct reader error strings, tightly
  clustered, no other grouping).
- **for milestone 4**: this is where the outgoing ACK-history format and the
  "consume the client's ACK/NAK history" bookkeeping get pinned. Disassemble
  from `0x10970610`.

### C1a — `UNetConnection::SendRawBunch` (immediately after C1)
- **approx** VA `~[0x10970F60, 0x1097146F)` — a distinct function the boundary
  finder could not start-detect; refs sit well past C1's `ret`.
- **anchors**: `0x10971206` / `0x10971228` / `0x10971367` →
  `SendRawBunch> error: bunch already acked …` / `… bunch error …` / `… error
  writing bunch header …`.
- **hypothesis**: `UNetConnection::SendRawBunch` — writes one bunch header +
  payload into the outgoing packet, registers it as reliable-outstanding.
  Confidence **M**. Pairs with C3 for the send side.

### C1b — bunch-header decoder (2nd packet reader — sibling of C1)  ← ChType / ChIndex on the wire
- **approx** VA `[0x10971AC0, 0x1097247C)` — ~2492 B, prologue `55 8B EC 83 E4 F8 83 EC 14` (strong).
- **anchors**:
  - `0x10972467` → `ReceivedPacket> ... error: bunch data overflowed (%i %i+%i/%i), ChType == %d, ChIndex == %d`
  - `0x109723FD` → `ReceivedPacket> ... error: bunch missing ack (packet size == %d)` (2nd copy — this string appears in *both* C1 and C1b)
  - `0x10972351` → `UNetConnection::AssertValid> ... protocol mismatch for %d between (%d, %d)`
- Two functions carrying the same `ReceivedPacket>` error text: C1 and C1b may
  be `UNetConnection::ReceivedPacket` and a second connection class's override
  (demo/replay, or a client-vs-server split), or one main function with a
  helper. A disassembler settles it; both are in the reader family.
- **hypothesis**: the routine that actually **parses one bunch header** —
  `bOpen` / `bClose` / `bReliable` / `bHasPackageMap`* / `ChIndex` / `ChType` /
  `ChSequence` / bunch bit-count. The `bunch data overflowed` format string
  naming `ChType` and `ChIndex` is the header decoder's overflow guard.
  (`*` the `bHasPackageMap` bit our server sets to 1 in m3 is read here — its
  gating of a following package-map/GUID payload is the thing to confirm.)
  Confidence **M**. Could be the back half of `ReceivedPacket` inlined, or a
  distinct `ReceivedRawBunch`.
- **for milestone 4**: the authoritative bunch-header bit layout for this build
  (we *derived* it in m2 from the HELLO round-trip; this confirms/corrects it,
  and is where a non-control `ChType`/`ChIndex` is validated).

### C2 — `UChannel::ReceivedBunch` (in-order queue + partial-bunch reassembly)
- **approx** VA `[0x10B3B470, 0x10B3BE48)` — ~2520 B, prologue `55 8B EC 83 E4 F8 51` (strong).
- **anchors**: two `push` sites at `0x10B3BE0E`, `0x10B3BE32` for
  `UChannel::ReceivedBunch` (near the tail — likely the disconnect/error log).
- **hypothesis**: `UChannel::ReceivedBunch` — orders bunches by `ChSequence`,
  buffers out-of-order reliable bunches, stitches partial bunches
  (`bPartial` / `bPartialInitial` / `bPartialFinal`) into a full one, then
  hands off to the subclass `ReceivedBunch` (control vs actor). Confidence
  **M-H**.
- **for milestone 4**: reliable-delivery bookkeeping on the **receive** side;
  pairs with C1 for the send side.

### C3 — `UChannel::SendBunch`
- **approx** VA `[0x10B3C540, 0x10B3CE65)` — ~2341 B, prologue `55 8B EC` (strong).
- **anchor**: `UChannel::SendBunch> [ChIndex %d] closing connection`.
- **hypothesis**: outgoing bunch framing + fragmentation into partial bunches +
  reliable retransmit registration. Confidence **M**. We already emit bunches
  (`ControlChannel.cs`); this is the reference for fragmentation and the
  reliable-outstanding list milestone 4 needs.

---

## The actor channel (unknowns #1, #2, #3)

### C6 — `UActorChannel::ReplicateActor` (the property-block WRITER)
- **approx** VA `[0x10B3E0F0, 0x10B3F9EF)` — ~6399 B (large, as expected),
  prologue `55 8B EC` (strong, CC pad before at `0x10B3E0EE`).
- **anchor**: `Attempt to replicate '%s' while already replicating that Actor!`
  at ref `0x10B3EAC7` (inside range).
- **hypothesis**: `UActorChannel::ReplicateActor` — builds the outgoing actor
  bunch: on `bNetInitial`, the **channel-open record** (class ref via package
  map + `bNetInitial` spawn info: location / rotation / etc.); then the
  **property `(handle, value)*` block** — iterates the class's replicated
  properties, writes each changed one as `handle` (bit-width =
  `ceil(log2(ClassReps+1))`) + type-specific value, terminates with an
  all-ones handle. Also does the **`Role`↔`RemoteRole` swap** and the
  `bNetInitial` / `bNetOwner` / `bNetDirty` condition gating. Confidence
  **M-H** (string + size are textbook `ReplicateActor`).
- **for milestone 4**: even though we are writing the *server* (so we need the
  writer, not the reader), this single function answers unknowns #1, #2 and #3
  end to end. **Top-priority disassembly target.**

### C7 — `UActorChannel::ReceivedBunch` (the actor-channel READER)
- **approx** VA `[0x10B3FB80, 0x10B40247)` — ~1735 B, prologue `55 8B EC 83 E4 F8 51` (strong), immediately after C6.
- **anchor**: `Actor=%s (Role=%i RemoteRole=%i) ` at ref `0x10B4022F`.
- **hypothesis**: `UActorChannel::ReceivedBunch` — server-side consumption of a
  client actor bunch: reads the channel-open class ref, resolves/spawns the
  actor, then the property loop (client→server only for owned autonomous-proxy
  actors — i.e. `ServerMove`-adjacent). The `Role=%i RemoteRole=%i` format is
  the mismatch/debug log in this path. Confidence **M** — adjacency to C6 and
  the Role string are suggestive but a disassembler is needed to confirm this
  isn't a `ReplicateActor` helper or `Actor::PostNetReceive` logger.
- **for milestone 4**: confirms the *reader* the client runs against our
  server's bunches — the acceptance test for whatever C6 tells us to emit.

### C8 — function-call (RPC) bunch path
- **approx** VA `[0x10B47B90, 0x10B48048)` — ~1208 B, prologue `55 8B EC` (strong).
- **anchor**: `Attempt to replicate function '%s' on Actor '%s' while it is in
  the middle of variable replication!`
- **hypothesis**: the branch of the actor-channel that (de)serialises a
  **replicated function call** — `UActorChannel::ReceivedBunch`'s
  `bunch.bHasMustBeMappedGUIDs`/field-header path, or `ProcessRemoteFunction`.
  Relevant to the possess handshake (`ClientRestart`, `ClientSetHUD`) and
  `ServerMove`. Confidence **L-M**.

---

## The package map / object references (unknown #4)

> **Inference from strings, to be confirmed by disassembly.** Build 35256
> appears to use the **classic pre-UDK UE3 package map**: package **GUID +
> generation** negotiated over the ASCII control channel (`HAVE GUID=%s
> GEN=%i`), and object refs on the wire as *(package-relative index / object
> `NetIndex`)* assigned at cook — **not** runtime `FNetGUID`s.
> Evidence: `UPackageMapLevel` and `UPackageMapSeekFree` classes are present
> (RTTI + vtable name strings); the `HAVE GUID=%s GEN=%i` verb is present;
> and **there is no `FNetGUID` / `NetGUID` / `FNetGUIDCache` /
> `UPackageMapClient` string anywhere in `Fury.exe` or `FuryLowSpec.exe`** —
> those are 2009+ UDK features that leave string traces. The `bHasPackageMap`
> bunch-header bit (server sends 1 since m3) gates the per-bunch GUID payload.
> This matches the project's own UELib-fork model (exports carry a cook-time
> net index). **Not baked into any code — open question until C13–C15 are
> disassembled.**

### C13 — `UPackageMap::SerializeObject` / `CanSerializeObject` — the ASSERT STUB (not the serializer)
- **approx** VA `[0x10D7E890, 0x10D7EA33)` — ~419 B, SEH prologue
  (`55 8B EC 83 E4 F8 64 A1 00 00 00 00 6A FF 68 …`), strong boundary.
- **anchors** (both near the tail, fall-through path):
  - `0x10D7E9FE` → `Unexpected UPackageMap::SerializeObject`
  - `0x10D7EA1D` → `Unexpected UPackageMap::CanSerializeObject`
- **hypothesis**: the **base-class** `UPackageMap::SerializeObject` /
  `CanSerializeObject`, which in stock UE3 just `appErrorf("Unexpected …")`.
  The working implementation is the **virtual override in `UPackageMapLevel`**
  (and `UPackageMapSeekFree`). **Do not read this as the wire serializer.**
  Confidence **M** (wording + SEH + tiny body = the assert stub).
- **next**: resolve the `UPackageMapLevel` vtable from
  `.?AVUPackageMapLevel@@` (`.data` VA `0x115B8320`) → its `SerializeObject`
  slot is the real function.

### C14 — `UPackageMap::GetClassNetCache`
- **approx**: adjacent to C13, ref for `UPackageMap::GetClassNetCache> Result->Super is NULL.` at ~`0x10D7EB1F`; function likely starts ~`0x10D7EA40`.
- **hypothesis**: builds/caches the per-`UClass` **replicated-property + RPC
  index table** (`FClassNetCache`) — the structure that defines the property
  **handle numbering and bit width** for unknown #2. Confidence **L-M**.

### C15 — `UPackageMapLevel` resolve path
- **approx** VA `[0x10D2C4E0, 0x10D2CE2E)` — ~2382 B, SEH prologue, strong.
- **anchor**: `PackageResolveFailed`.
- **hypothesis**: `UPackageMapLevel::SerializeObject` or its `ResolveName` /
  `Resolve` helper — the real *(package, object index)* (de)serialiser and its
  failure path. Confidence **L-M**.
- **for milestone 4**: with C13's vtable resolution, this is where the object-
  reference wire encoding is actually decided.

---

## The control channel / pending level (cross-checks m2/m3, lower priority)

### C4 — `UControlChannel::ReceivedBunch` / `::Serialize`
- **approx** VA `[0x10B3D260, 0x10B3D65D)` — ~1021 B, prologue `55 8B EC` (strong).
- **anchor**: `UControlChannel::Serialize> error: control channel bunch overflowed; disconnecting`.
- **hypothesis**: reads the length-prefixed `FString` text verbs out of a
  control bunch (the `HELLO` / `LOGIN` / `JOIN` / `HAVE` lines). We already
  parse these; use only to confirm the FString framing and the overflow cap.

### C5 — `UControlChannel::Tick`
- **approx** VA `[0x10B3D660, 0x10B3D7CE)` — ~366 B.
- **anchor**: `UControlChannel::Tick> error: control channel bunch overflowed; disconnecting`.
- Flushes queued outgoing control text. Low priority.

### C9 — `UNetPendingLevel` join path
- **approx** VA `[0x10B40710, ~0x10B408C8)` — **cluster holds several tiny
  functions** sharing a `53 56 57` frameless prologue; the boundary finder
  can't split them without a disassembler.
- **anchors**: `UPendingLevel::SendJoin`, `UPendingLevel::TrySkipFile`, `UPendingLevel::Tick`.
- Client-side: after `WELCOME` + all `HAVE`/`CRC` exchanged, sends `JOIN`.
  Cross-checks the m3 result. Confidence **L**.

### C10 — client `NotifyControlMessage` (`NETSPEED %i`)
- **approx** VA `[0x10B40E50, 0x10B4179A)` — ~2378 B, prologue `55 8B EC` (strong).
- **anchor**: `NETSPEED %i`.
- **hypothesis**: `UNetPendingLevel::NotifyControlMessage` / `UPlayer` — the
  client end of the text handshake (consumes `CHALLENGE`/`WELCOME`, emits
  `NETSPEED`, `LOGIN`, `HAVE`). Confidence **L-M**.

### C11 — server-side `WELCOME` emitter
- **approx** VA `[0x1091E440, 0x1091E9B5)` — ~1397 B, prologue `56 57`
  (`push esi; push edi`, **strong** — CC/ret pad before at `0x1091E43A`:
  `5E C3 CC CC …`).
- **anchor**: `WELCOME LEVEL=%s %s` at ref `0x1091E9A7`.
- **hypothesis**: `UWorld::NotifyControlMessage` (server) / `AGameInfo` — builds
  the `WELCOME LEVEL=<map> GAME=<class>` line our server reproduced in m3.
  Confidence **L-M**.

### C12 — client `WELCOME` consumer + `HAVE` emitter
- refs: `WELCOME LEVEL=%s` (no GAME) at `0x1091A889`; `HAVE GUID=%s GEN=%i`
  function `[0x1091A8D0, 0x1091AC91)` ~961 B, SEH prologue (strong).
- **hypothesis**: client parse of `WELCOME`, then a per-package loop emitting
  `HAVE GUID=<guid> GEN=<generation>` — the package-GUID negotiation feeding
  unknown #4. Confidence **L-M**.

---

## Confirmed-present classes (RTTI / vtable name strings, no debugf xref)

These matched with `refs=0` because the string is a class identifier used by
RTTI / `UClass` registration, not pushed as a log argument. Each
`.?AV<name>@@` in `.data` is the MSVC `type_info` name; a Ghidra pass chains it
`TypeDescriptor → _RTTICompleteObjectLocator → vtable[-1]` to recover the full
vtable and every virtual (`ReceivedBunch`, `Tick`, `SerializeObject`,
`ReplicateActor`, `PrioritizeActors`, …) at exact addresses.

| RTTI name | `.data` VA | note |
|---|---|---|
| `.?AVUNetConnection@@` | 0x115B8340 | base connection; `UTcpNetDriver` connection subclass below |
| `.?AVUTcpNetDriver@@` | 0x115CAD50 | the UDP net driver (confirmed: arena is UDP, m1) |
| `.?AVUNetDriver@@` | 0x115B89C4 | base |
| `.?AVUChannel@@` | 0x115BFD10 | |
| `.?AVUControlChannel@@` | 0x115BFCD4 | ch0 text verbs |
| `.?AVUActorChannel@@` | 0x115BFCF4 | **milestone 4 core** |
| `.?AVFOutBunch@@` / `.?AVFInBunch@@` | 0x115BFCA4 / 0x115BFCBC | bunch buffer types |
| `.?AVUPackageMap@@` | 0x115B8304 | base (assert stub, C13) |
| `.?AVUPackageMapLevel@@` | 0x115B8320 | **the real serializer — resolve its vtable** |
| `.?AVUPackageMapSeekFree@@` | 0x115B82E0 | cooked/seekfree variant |
| `.?AVUPendingLevel@@` / `.?AVUNetPendingLevel@@` | 0x115BFD80 / 0x115BFD60 | |
| `.?AVAGameReplicationInfo@@` | 0x115B97A4 | GRI — client waits on this (m4 §4d) |
| `.?AVAPlayerReplicationInfo@@` | 0x115B9B10 | PRI |
| `.?AVAGOPlayerReplicationInfo@@` | 0x115CC124 | Fury PRI subclass |
| `.?AVGORelevancyManager@@` / `…Base@@` | 0x115CFEEC / 0x115CFF10 | **Fury-custom** net relevancy manager (native) — pairs with the `GO_Relevancy`, `GOIsNetRelevantFor`, `SetOnlyRelevantToOwner`, `SetForcedInitialReplicatedProperty` script hooks. Not m4-blocking; note for relevancy work. |

---

## Cross-check against `FuryLowSpec.exe`

Same four standout functions, located the same way in the low-spec renderer
build (different `.text` size, `ImageBase` identical at 0x10900000):

| function | `Fury.exe` VA | `FuryLowSpec.exe` VA | size (both) | bytes: prologue→first ref (both) |
|---|---|---|---|---|
| `bunch data overflowed …` decoder (C1b) | 0x10971AC0 | 0x1096CB40 | ~2492 B | 2471 |
| `UChannel::ReceivedBunch` (C2) | 0x10B3B470 | 0x10B34990 | ~2520 B | 2462 |
| `…already replicating that Actor!` (C6) | 0x10B3E0F0 | 0x10B37610 | ~6399 B | 2519 |
| `Actor=%s (Role=%i RemoteRole=%i)` (C7) | 0x10B3FB80 | 0x10B390A0 | ~1735 B | 1711 |

The function size **and** the internal offset of the string-push are
**byte-identical** across the two renderers → these are the same UE3 engine
functions, unaffected by the renderer, and the anchor is real. Engine code is
shifted by a near-constant delta (~0x6AE0 for the `UActorChannel` cluster;
~0x4F80 for C1b) between the two builds.

---

## What a disassembler pass should do with this

1. Load `Fury.exe` in Ghidra at `ImageBase 0x10900000`, auto-analyse.
2. Import `replication-strings.tsv` as labelled data (defined strings at the
   listed VAs).
3. Jump to each **ref VA** above; Ghidra names the containing function —
   compare its bounds to the approx range here (expect the approx `start` to be
   within a few small functions; approx `end` is usually good).
4. Priority order for milestone 4: **C6** (property-block writer — one function
   answers #1/#2/#3) → **C1b** + **C1** (bunch header + ACK history, #5) →
   **C13 vtable → real `UPackageMapLevel::SerializeObject`** + **C15** (#4) →
   **C7** (reader, acceptance check).
