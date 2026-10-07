# `FUN_` ↔ real UE3 name map — `Fury.exe` build 35256

Established 2026-09-08 by the Ghidra decompile pass that produced
`wire-format.md`. All VAs are `Fury.exe` preferred base (ImageBase
`0x10900000`; `file_off = VA - 0x10900000`).

This **supersedes the identity guesses in `replication-candidates.md`**, which
were string-xref hypotheses made without a disassembler. Several were wrong;
they are corrected explicitly at the bottom.

Confidence: `CONFIRMED` = the decompiled body plus at least one independent
anchor (a format string it prints, an RTTI vtable slot it occupies, or a caller
whose identity is already fixed) agree. `PROBABLE` = body is unambiguous but
only one line of evidence. `INFERRED` = shape and call pattern only.

## How the identities were pinned

The decisive lever was **RTTI**. Ghidra recovers `<Class>::vftable` symbols from
the MSVC `type_info` records, so a virtual can be named by the slot it sits in
rather than by a string it happens to push. `research/phase3/re/scripts/GhidraVtableAndTargets.java`
dumps those tables slot by slot (output: `C:\FuryTest\tools\decomp-out\_vtables.txt`,
not committed — regenerate with the command in that script's header). Diffing a
subclass's table against its parent's isolates the overrides, which is how the
real `UPackageMapLevel::SerializeObject` was found — no string points at it.

## The map

### Channels

| VA | real name | confidence | evidence |
|---|---|---|---|
| `0x10B3E0F0` | **`UActorChannel::ReceivedBunch`** | `CONFIRMED` | occupies `UActorChannel::vftable+0x11C`, the slot `UControlChannel` fills with its text reader (`0x10B3D390`) and `UChannel` with a 72-byte stub; body reads an object ref, spawns from an archetype, then runs the `(handle, value)` loop |
| `0x10B3EA70` | **`UActorChannel::ReplicateActor`** | `CONFIRMED` | contains the ref to `Attempt to replicate '%s' while already replicating that Actor!` at `0x10B3EAC7`; non-virtual; body is the mirror writer of `0x10B3E0F0` |
| `0x10B3DDC0` | `UActorChannel::SetChannelActor` | `CONFIRMED` | called from `ReceivedBunch` right after `SpawnActor`; sets `Channel->Actor/ActorClass`, builds `Recent`, sizes `Retirement` to `ActorClass->ClassReps.Num()` |
| `0x10B3CAD0` | `UChannel::SendBunch` | `CONFIRMED` | prints `UChannel::SendBunch> [ChIndex %d] closing connection`; assigns `ChSequence`, appends to `OutRec` |
| `0x10B3C760` | `UChannel::ReceivedRawBunch` | `PROBABLE` | direct (non-virtual) call from `ReceivedPacket` on the resolved channel with the `FInBunch` |
| `0x10B3BE00` | `UChannel::ReceivedBunch` (base, log-only) | `CONFIRMED` | `UChannel::vftable+0x11C`; holds the two `UChannel::ReceivedBunch` string refs the recon anchored on |
| `0x10B3D390` | `UControlChannel::ReceivedBunch` | `CONFIRMED` | `UControlChannel::vftable+0x11C` |
| `0x10B3D660` | `UControlChannel::Tick` | `CONFIRMED` | `UControlChannel::vftable+0x124`; prints the `Tick> … control channel bunch overflowed` string |
| `0x10C31790` | `FOutBunch::FOutBunch(UChannel*, UBOOL bClose)` | `CONFIRMED` | installs `FOutBunch::vftable`, caps the writer at `Connection->MaxPacket*8 - 81`, copies `ChIndex`/`ChType`/`PackageMap` off the channel |

`UChannel` vtable slots established along the way: `+0x110` `SetClosingFlag`,
`+0x11C` `ReceivedBunch`, `+0x120` `ReceivedNak`, `+0x124` `Tick`.

#### Inside `UActorChannel::ReceivedBunch` (`0x10B3E0F0`) — the spawn half (m4 7n(8))

Branch VAs, for x32dbg probing. Full semantics table in `wire-format.md` §1
("post-ref silent-drop paths"). `SerializeNewActor` is inlined here.

| VA | what | silent-exit tag |
|---|---|---|
| `0x10B3E11E` | `byte[Channel+0x40] & 0x18` (Broken/Dormant) test | SE-0 |
| `0x10B3E124` | `dword[Channel+0x6c]` (`Channel->Actor`) already-bound test | SE-1 |
| `0x10B3E140` | `byte[Bunch+0xa4]` (`bOpen`) test | SE-2 |
| `0x10B3E152` | the `Bunch << Obj` ref read returns here (7n(7) break was upstream at `SerializeObject` `0x1098CE73`) | — |
| `0x10B3E158` | `Cast<AActor>(Obj)` call (`FUN_1098F530`) | — |
| `0x10B3E165` / `0x10B3E167` | Cast-fail test; `0x10B3E167` does `OR [Channel+0x40],0x8` | SE-3 |
| `0x10B3E185` | `MOV EAX,[Obj+0x8]` (`ObjectFlags` hi dword); `0x10B3E18A` `AND EAX,0x600`; `0x10B3E18E` `JZ →0x10B3E234` | SE-A |
| `0x10B3E1A5` | `bNetInitialRotation` read: `[Archetype+0x84] >> 0x17 & 1` | — |
| `0x10B3E1BA` | `CALL FUN_10B3C1C0` (`FVector::SerializeCompressed` Location, unconditional) | — |
| `0x10B3E1C2` | `[ESP+0x28]` (`bNetInitialRotation`) test → `0x10B3E1CF CALL FUN_10B3C0C0` (Rotation) | — |
| `0x10B3E1D8`–`0x10B3E211` | `CALL FUN_109C4FC0` (`UWorld::SpawnActor`); args in `wire-format.md` §1 | — |
| `0x10B3E216` | `MOV EDI,EAX` (SpawnActor return) | — |
| `0x10B3E222` | `TEST EDI,EDI` / `JZ 0x10B3EA56` — NULL SpawnActor, bare return | **SE-4 — the m4 blocker (7n(10)): fired because the archetype class was `abstract`** |
| `0x10B3E22A` | `dword[Bunch+0x34]` (`ArIsError`) test / `JNZ 0x10B3EA56` — re-checked at `0x10B3E347` | SE-5 |
| `0x10B3E234` | else branch: `Actor = (AActor*)Obj` (existing level actor, no spawn) | (SE-A lands here) |
| `0x10B3E23A` | `CALL FUN_10B3DDC0` (`SetChannelActor`) | — |
| `0x10B3E43A` / `0x10B3E446` | property-handle range test: `(word[Prop+0x5e]+bit) < 0` or `>= dword[Channel+0xb8]` | SE-7 |
| `0x10B3E9F9` | finalize `dword[Channel+0x6c] == 0` test | SE-6 |
| `0x10B3EA05` | `(dword[Actor+0x84] & 0x200000)` tear-off/net-temp test — the SUCCESS exit | — |
| `0x10B3EA56` | `LAB_10b3ea56` — the shared silent epilogue (SEH restore / `POP` / `RET 4`) | — |

`UWorld::SpawnActor` NULL-return sites (`FUN_109C4FC0`, all → `LAB_109C5060`):
`0x109C501B` (Class NULL), `0x109C5029` (deprecated), `0x109C5030` (abstract),
`0x109C5053` (`!IsChildOf(AActor)`), `0x109C509F` (bStatic/bNoDelete && !bNoFail),
`0x109C50D1` (Template class mismatch && !bNoFail), `0x109C5147` (placement
`FUN_109C6290`), `0x109C54D6` (encroachment `FUN_109C7CF0`), post-construct
`bDeleteMe && !bNoFail`.

**7n(10) correction:** the abstract test (`0x109C5030` `TEST AL,1` / `JNZ
0x109C5060`, on `[EBX+0xb8]` = `Class->ClassFlags`, `EBX` = `Class`) is **not**
gated by `bNoFail`. It fired for our `abstract` `GODynamicPlayerController` /
`GOPawn` archetypes → SE-4. Live `ClassFlags` seen via Frida at `0x109C5023`:
GRI `0x800892` / PRI `0x8008b2` (bit0 clear, spawn OK) vs PC `0x8008b7` / Pawn
`0x800ab7` (bit0 = `CLASS_Abstract`, NULL). The deprecated test (`0x109C5029`,
`0x2000000`) is likewise ungated. Conditions 5–9 stay gated off by
`bNoFail=1` / `bNoCollisionFail=1` on m4's arg set.

### Connection / packet

| VA | real name | confidence | evidence |
|---|---|---|---|
| `0x10970610` | **`UNetConnection::ReceivedPacket`** | `CONFIRMED` | prints `bunch header overflowed`, `bunch missing ack (packet size == %d)`, `trying to create channel of unknown type %d`; body is `PacketId` → record loop |
| `0x109705C0` | `UNetConnection::ReceivedNak(INT)` | `CONFIRMED` | called from the ack gap loop; iterates `Channels[]` calling `vftable+0x120` |
| `0x10971470` | `UNetConnection::CreateChannel` | `PROBABLE` | called when a bunch names an unopened `ChIndex`, immediately after the channel-type validity check |
| `0x109711D0` | `UNetConnection::SendRawBunch` | `PROBABLE` | tail call of `UChannel::SendBunch`, returns the `PacketId` the bunch went out in |
| `0x10972440` | the `bunch data overflowed … ChType == %d, ChIndex == %d` logger | `CONFIRMED` | body is a single `appDebugf` forwarder |

Useful `UNetConnection` field offsets recovered: `+0xB0` `PackageMap`,
`+0xC0` `MaxPacket`, `+0x40` `PlayerController`, `+0x68` `State`,
`+0xED0` `Channels[]`, `+0x1ECC` `OutReliable[]`, `+0x2EC8` `InReliable[]`,
`+0xECC` (`param_1[0x3b3]`) `OutAckPacketId`, `+0xEC4` (`param_1[0x3b1]`) `InPacketId`.

### Package map

| VA | real name | confidence | evidence |
|---|---|---|---|
| `0x1098CDB0` | **`UPackageMapLevel::SerializeObject`** | `CONFIRMED` | `UPackageMapLevel::vftable+0x118`, the slot whose base is the `Unexpected UPackageMap::SerializeObject` stub |
| `0x1098CC80` | `UPackageMapLevel::CanSerializeObject` | `CONFIRMED` | `+0x10C`, same reasoning |
| `0x1098D350` | `UPackageMapSeekFree::SerializeObject` | `CONFIRMED` | `+0x118` on the seek-free table |
| `0x10D7E9F0` / `0x10D7E9A0` | `UPackageMap::SerializeObject` / `CanSerializeObject` **assert stubs** | `CONFIRMED` | 67 bytes each, hold the two `Unexpected …` strings |
| `0x10D7E890` | `UPackageMap::SerializeName` | `PROBABLE` | `UPackageMap::vftable+0x11C`, the slot `FInBunch`/`FOutBunch`'s `operator<<(FName&)` calls |
| `0x10D7EE80` | **`UPackageMap::Compute`** | `CONFIRMED` | prints `Exceeded maximum of %u net serializable objects`, cap `0x80000000`; assigns `ObjectBase`/`ObjectCount` across `PackageList` |
| `0x10D7F560` | `UPackageMap::ObjectToIndex` | `CONFIRMED` | `+0x134`; `ObjectBase + Obj->NetIndex` (the serialized `UObject+0x24` field) |
| `0x10D7F660` | `UPackageMap::IndexToObject` | `CONFIRMED` | `+0x138`; walks `PackageList` subtracting `ObjectCount`, then `Linker->[0x74][local]` (a `TArray<UObject*>` parallel to `ExportMap`); miss/blocking → `CreateExport(local)`. **Resolves the local index as an `ExportMap` *position*, not the `NetIndex` field — 7n(3), the m4 blocker.** See `wire-format.md` §4. |
| `0x10D3C380` | `ULinkerLoad::CreateExport` | `CONFIRMED` (7n(3)) | `&ExportMap[Index]` = `Index*0x70 + Linker->[0xC4]`; synchronous export instantiation. Called from `IndexToObject`'s miss path — proof the wire local index is an export position. |
| `0x10D7F600` | `UPackageMap::SupportsObject` | `CONFIRMED` | `+0x114`; `ObjectToIndex(x) != INDEX_NONE` |
| `0x10D7EA40` | **`UPackageMap::GetClassNetCache`** | `CONFIRMED` | prints `UPackageMap::GetClassNetCache> Result->Super is NULL.` |
| `0x10B40530` | `FClassNetCache::GetFromIndex` | `CONFIRMED` | super-chain walk over `[FieldsBase, FieldsBase+Fields.Num())`, 12-byte elements |
| `0x10D2C4E0` | `UObject::LoadPackage` / linker-resolve helper | `CONFIRMED` | GUID+generation comparison against the linker summary; `PackageResolveFailed` neighbourhood — **not** a wire serializer |
| `0x1091A8D0` | the `HAVE GUID=%s GEN=%i` emitter (per `FPackageInfo`) | `CONFIRMED` | prints it; sets `Info->LocalGeneration = Linker->Summary.Generations.Num()` |
| `0x1091A7D0` | server-side `WELCOME LEVEL=%s` emitter | `CONFIRMED` | prints it; also calls `PackageMap->vftable+0x130` |
| `0x10972C80` | **`UPackageMap::UPackageMap`** (base ctor) | `CONFIRMED` (7f) | sets `UPackageMap::vftable` (`0x113A84E4` is actually `UPackageMapLevel::vftable`; base table adjacent), calls `UObject` ctor, then empty-inits the three `TArray`s at `+0x3C` (`PackageList`), `+0x48`, `+0x5C` — **no population** |
| `0x1096E600` | **`UPackageMapLevel::UPackageMapLevel`** | `CONFIRMED` (7f) | `UObject` ctor + `FUN_10972C80` + set Level vtable; no `PackageList` seed |
| `0x109728F0` | `TArray<FPackageInfo>::~TArray` / empty (on `PackageList` `+0x3C`) | `CONFIRMED` (7f) | free buffer via allocator `vtable+0xC`, zero `{data,num,max}` |
| `0x10B40C00` | **`UNetPendingLevel::UNetPendingLevel`** | `CONFIRMED` (7f) | sets `ULevelBase`/`FNetworkNotify`/`UNetPendingLevel` vtables; constructs the `UPackageMapLevel` (`FUN_10B41A60`), calls `PackageMap->Compute()` (`vftable+0x120`) on the **empty** list, then emits `HELLO P=%i REVISION=0 MINVER=%i VER=%i` iff Compute's result != 0 |
| `0x10B41A60` | thunk → `StaticConstructObject(UPackageMapLevel class = DAT_1160DC40, outer, …)` | `CONFIRMED` (7f) | 3-arg forwarder to `FUN_10D2F860` |
| `0x1091FFE0` | package-identity compare — **5 dwords** `{GEN, guid[0..3]}` | `CONFIRMED` (7d/7f) | `return 0` on full match; parsed struct `[0xC]=GEN, [0xD..0x10]=guid`; other operand = re-opened linker (`FUN_10D2C4E0` result) |
| `0x10D16610` | generic "parse one base-10 int after a key" (`FUN_10D13CE0(key)` → `wcstoul(hit + strlen(key), ,10)` → one dword) | `CONFIRMED` (7g) | 7f called this "the guid-string parser" — **wrong**. `FUN_1096F730` calls it with `ECX="FLAGS="` to fill struct `[0x34]`. Not part of the identity path. |
| `0x10D30D80` | **`VERSIONID=` field parser** — `FUN_10D30D80(line, key="VERSIONID=")`, dest in `EDI` (5 dwords) | `CONFIRMED` (7g) | `FUN_10D162A0` pulls the value string, then `CMP EAX,0x28` — **strlen must be exactly 40** or the 5 dest dwords stay zero-init — then slices `[0..8)…[32..40)` and `wcstoul(,16)` into `dest[0..4]`. Called first in `FUN_1096F730`. |
| `0x10D49960` / `0x10D4A170` / `0x10D49A10` | client CRC-package list (`&DAT_11634A0C`, stride `0x1C`) — **not** `PackageList` | `CONFIRMED` (7f) | lazily filled once, cached with `atexit`; drives the `CRC File=%s Checksum=%d` emitter `FUN_10B40D60` |

`UPackageMap`-family vtable slots (base `0x113A84E4` = `UPackageMapLevel::vftable`):
`+0x10C` `CanSerializeObject`, `+0x114` `SupportsObject`, `+0x118`
`SerializeObject`, `+0x11C` `SerializeName`, **`+0x120` `Compute`**, `+0x12C`
`AddPackage` (decimal 300), `+0x134` `ObjectToIndex`, `+0x138` `IndexToObject`.

### Control-channel text dispatch (added 2026-09-10, step 7d)

| VA | real name | confidence | evidence |
|---|---|---|---|
| `0x10B40E50` | **connecting-client `UControlChannel::ReceivedText`** (`UPendingLevel` half) | `CONFIRMED` | 3-arg `(this, connection, argText)`; `ParseCommand` chain over `UPGRADE / USES / UNLOAD / FAILURE / FAILCODE / USERFLAG / CHALLENGE / WELCOME`; the `CHALLENGE` arm emits `NETSPEED %i` + `LOGIN RESPONSE=%i URL=%s`, the `WELCOME` arm sets `this+8 = 1` |
| `0x1091ACA0` | **in-game `UControlChannel::ReceivedText`** (shared client+server) | `CONFIRMED` | mode gate `*(*(this+0x98)+0x50)` (`!=0` ⟺ client) splits `FAILURE/BRAWL/CRCFAILED/USES/UNLOAD` (+ default `error %` disconnect) from the server half `HELLO/CRC/NETSPEED/HAVE/ABORT/SKIP/LOGIN/JOIN/JOINSPLIT`; references every bare command token `0x11393E00..0x11394200` |
| `0x1096F730` | `USES`/`HAVE`/`UNLOAD` line parser | `CONFIRMED` | `ParseCommand`s `GEN= SIZE= VERSIONID=(/GUID=) PKG= BASEPKG=` into a temp struct (`GEN@0xc`, GUID`@0xd`, PKG`@0/1`, BASEPKG`@0xe/0xf`); **does not parse `FLAGS=`** |
| `0x1091FFE0` | package identity compare (guid + gen) | `CONFIRMED` | 5-dword `memcmp`-equivalent, `return 0` on full match; caller disconnects with `error USES` / `?failed` on `1` |
| `0x1091FF70` → `0x1091FFA0` | `VERSIONID` string builder — **5 dwords** → `"%08X%08X%08X%08X%08X"` (fmt `0x11394330`) | `CONFIRMED` (7g) | `FUN_1091FF70(src /*ECX*/, dst /*EAX*/)` reads `src[0..4]` (`[+0],[+4],[+8],[+0xC],[+0x10]`) and prints all five, `src[0]` first. Layout `{ PackageVersion, FGuid.A..D }`. Server `src = FPackageInfo+0x0C`; used by `FUN_1096F840` + both `HAVE` responders. |
| `0x1091FFE0` | identity compare (see also §ctrl-dispatch) — 5 dwords `{PackageVersion, FGuid}` | `CONFIRMED` (7g) | `FUN_1091FFE0(a /*ECX*/, b /*EAX*/)`: `a[0]==b[0] && a[1..4]==b[1..4]` → `return 0`. Callers: `FUN_1091A8D0` (`a = ULinkerLoad+0x5C`, `b = FPackageInfo+0x0C`), `FUN_10B40E50` USES arm. |
| `0x1096F840` | server-side single `USES …` emitter | `CONFIRMED` | prints `USES VERSIONID=%s PKG=%s FLAGS=%i SIZE=%i GEN=%i BASEPKG=%s` into `connection+0x60` from an `FPackageInfo` (`+0x08` Linker, `+0x20/+0x2c/+0x34` counts) |
| `0x1096F6F0` | server-side `SendPackageMap` (loop) | `CONFIRMED` | `for i in [0, PackageMap->PackageList.Num()): FUN_1096F840()`; **callee of `FUN_1091A7D0`** (the `WELCOME LEVEL=%s` emitter) |
| `0x1096F980` | `UNetConnection::AddNetPackage` | `CONFIRMED` | asserts `"UNetConnection::AddNetPackage() called on client"`; emits one `USES` |
| `0x1096FA00` | `UNetConnection::RemoveNetPackage` | `CONFIRMED` | asserts `"UNetConnection::RemoveNetPackage() called on client"`; emits `UNLOAD VERSIONID=%s` |
| `0x1091A8D0` | client `USES` responder — `HAVE GUID=%s GEN=%i` | `CONFIRMED` | already in the map (§ Package map); called from `FUN_1091ACA0`'s `USES` arm; on guid/gen mismatch does `?failed` + `UPGRADE`-style reject |
| `0x1091A7D0` | server-side `WELCOME LEVEL=%s` emitter | `CONFIRMED` | already in the map; calls `FUN_1096F6F0` (all `USES`) then emits `WELCOME` |
| `0x10D169E0` | `ParseCommand(&Str, Match)` | `PROBABLE` | the `FUN_10d169e0(L"VERB")` predicate every dispatch arm opens with |
| `0x10D13CE0` | `appStrfind` / `ParseParam` (`"KEY="` locate) | `PROBABLE` | `FUN_10d13ce0(L"MINVER=")` etc., returns a pointer past the key |

Bare inbound command tokens live at `0x11393EE8..0x11394194` (`USES` `0x11393F68`,
`UNLOAD` `0x11393F74`, `HELLO` `0x11393FD4`, `NETSPEED` `0x113940A8`, `HAVE`
`0x113940BC`, `LOGIN` `0x11394104`, `JOIN` `0x11394188`, …) — distinct VAs from
the `printf`-style format strings in §4 of `wire-format.md`. Regenerate the full
xref table with `research/phase3/re/scripts/GhidraControlVerbXrefs.java`.

#### The inbound-`USES` validation, decompiled (step 7j, 2026-09-10)

`FUN_10B40E50`'s `USES` arm, for a package the client **already has loaded**
(Core/Engine/… always are):

1. `FUN_1096F730(line, &tmp)` → `FUN_10D30D80` fills `tmp+0x0C` with the 5-dword
   `VERSIONID` (the `strlen == 40` gate, 7g). 7k guessed `{ d0, FGuid.A..D }`;
   **7l: it is `{ FGuid.A..D, trailer }`** — see below.
2. name lookup: package **not** loaded → `connection->PackagesNeeded++`, register a
   download-needed entry, **no `HAVE`, no error** (`goto` out). Package **loaded**
   → step 3.
3. `iVar = FUN_10D2C4E0(pkgObj, 0, 0x2082, 0, &tmp.VersionId)` — resolves the
   package's `ULinkerLoad` and **requires**
   `linker[0x74] == tmp.VersionId[0] && linker[0x78..0x84] == tmp.VersionId[1..4]`;
   returns the linker on a full match, **`0` on any mismatch**.
4. `if (iVar == 0 || FUN_1091FFE0() != 0) { _snwprintf(buf, L"error USES %s", line); disconnect; }`
   — a **second** 5-dword identity check on top of step 3.
5. match → `HAVE VERSIONID=<FUN_1091FF70(linker+0x74)> GEN=<linker+0x8c>`.

Consequences for the m4 `USES` blocker:

- **The compared 5 dwords are `ULinkerLoad[0x74..0x84]`** — steps 3 and 4 both
  check `VersionId[0..4]` against them. `ULinkerLoad` ctor `FUN_10D388D0` =
  `ULinker::ULinker` `memset(this+0x40, 0, 0x6C)` zeroes the block first.
- **`GEN` is NOT compared.** Neither step looks at a generation field;
  `linker+0x8c` is read only to fill `HAVE … GEN=%i` *after* a match.

**Step 7k (RE) — a wrong turn, corrected by 7l.** Scanner `GhidraFindConst.java`
seeded on the package tag `0x9E2A83C1` found `FUN_10D39A90` = `ULinkerLoad::Verify`
(`FUN_10D38590(linker+0xE4, linker+0x40)` — summary at **`linker+0x40`**,
confirmed 7l) and `FUN_10D38590` = `FPackageFileSummary::Serialize`. 7k read its
`LicenseeVersion < 0x18` branch, which folds `Summary[0x34] = Guid.A^B^C^D` and
stores `Summary[0x38..0x44] = Guid.A..D` — and concluded `d0` is that XOR fold.
**Live-refuted 7l.**

**Step 7l (RE) — the real `VERSIONID` shape (register-level, `listing-7l.txt`).**
`FUN_10D38590`'s GUID block branches on `LicenseeVersion` (`CMP word ptr [EDI+2],
0x18`). Core — and **all 11 shipped packages** — are LicenseeVersion `0x24`, so
the **`>= 0x18` modern branch** runs: `FUN_10D401C0(archive, &Summary[0x34])`, and
`FUN_10D401C0` reads **five** raw dwords (`in_EAX`, `+4`, `+8`, `+0xC`, `+0x10`)
straight into `Summary[0x34..0x47]` — no fold. Then a final 4-byte read → the
generation count.

**⇒ `linker[0x74..0x84]` = `{ FGuid.A, FGuid.B, FGuid.C, FGuid.D, <the uint32
straight after the 16-byte GUID in the .u> }`** — the **Fury post-GUID field**
(`0x79BE8EC9` Core, `0x78605B61` GOGame; the D003 dword). So the correct
`VERSIONID` is the 32-hex `FGuid` string with that dword **APPENDED** — no
leading dword. Every 7c–7k probe prepended a dword and dropped the trailer,
shifting `FGuid.A` off word 0 → all failed identically regardless of value.
Server default is now `PackageNegotiation.D0Mode.TrailerPostGuid`
(`VERSIONID = "{Guid32}{D0PostGuid:X8}"`).

- `FPackageFileSummary` layout (from `FUN_10D38590`, Summary-relative):
  `+0x00` Tag, `+0x04` FileVersion, `+0x08` TotalHeaderSize (ver ≥ 0xF9),
  FolderName (not kept inline), `+0x0C` PackageFlags, `+0x1C/+0x20` NameCount/Off,
  `+0x24/+0x28` ExportCount/Off, `+0x2C/+0x30` ImportCount/Off,
  `+0x34..+0x43` `Guid.A..D` (modern branch), `+0x44` the post-GUID dword,
  `+0x4C` Generations count. (Legacy `< 0x18` branch instead: `+0x34` XOR fold,
  `+0x38..+0x44` `Guid.A..D`.)
- Ghidra dumps: `C:/FuryTest/tools/decomp-7j/` (243), `decomp-7j2/` (379),
  `decomp-7k/` (36), `decomp-7l/` (43) + `listing-7l.txt` / `listing-7l-guid.txt`
  — all uncommitted. Scanners committed at `re/scripts/`.

### Archives and bit primitives

| VA | real name | confidence |
|---|---|---|
| `0x10D91140` | `FBitWriter::SerializeInt` (inlined-through helper) | `CONFIRMED` |
| `0x10D910C0` | `FBitWriter::SerializeInt` (`FBitWriter::vftable+0x0C`) | `CONFIRMED` |
| `0x10D91000` / `0x10D91070` | `FBitWriter::SerializeBits` / `::Serialize` | `CONFIRMED` |
| `0x10D91440` / `0x10D913B0` / `0x10D914F0` | `FBitReader::SerializeInt` / `SerializeBits` / `Serialize` | `CONFIRMED` |
| `0x10D91520` | `FBitReader::AtEnd` (`+0x38`) | `PROBABLE` |
| `0x10C316F0` / `0x10C31840` | `FInBunch` / `FOutBunch` `operator<<(UObject*&)` (`+0x18`) → `PackageMap->SerializeObject` | `CONFIRMED` |
| `0x10C31740` / `0x10C31810` | `FInBunch` / `FOutBunch` `operator<<(FName&)` (`+0x1C`) → `PackageMap->SerializeName` | `CONFIRMED` |
| `0x10912550` | `FArchive::ByteOrderSerialize(void*, INT)` | `CONFIRMED` (byte-swap loop guarded on `Ar+0x44`) |
| `0x10D140D0` | `appCeilLogTwo` | `CONFIRMED` (used by `SerializeCompressed`, `SerializeInt`'s bound check, and `UByteProperty`) |

### Math / property serializers

| VA | real name | confidence |
|---|---|---|
| `0x10B3C1C0` | `FVector::SerializeCompressed` | `CONFIRMED` |
| `0x10B3C0C0` | `FRotator::SerializeCompressed` | `CONFIRMED` |
| `0x10B3C320` | `UActorChannel` spawn-info writer (`Location` + optional `Rotation`, mirrors into `Recent`) | `CONFIRMED` |
| `0x10D86A00` | `UProperty::NetSerializeItem` (base; also `UName`/`UStr`) → `SerializeItem` | `CONFIRMED` (`UProperty::vftable+0x134`) |
| `0x10D86DC0` | `UByteProperty::NetSerializeItem` | `CONFIRMED` |
| `0x10D873C0` | `UIntProperty::NetSerializeItem` | `CONFIRMED` |
| `0x10D88AB0` | `UFloatProperty::NetSerializeItem` | `CONFIRMED` |
| `0x10D961C0` | `UDoubleProperty::NetSerializeItem` (`vftable 0x114280B4+0x134`) | `CONFIRMED` (m4 7o(11); disassembly identical to `FUN_10D88AB0` but `MOV EAX,0x8` — 8-byte `ByteOrderSerialize`, no downcast to float) |
| `0x10D88710` | `UBoolProperty::NetSerializeItem` | `CONFIRMED` |
| `0x10D89410` | `UObjectProperty` / `UClassProperty` / `UComponentProperty` `::NetSerializeItem` | `CONFIRMED` |
| `0x10D8D5A0` | `UStructProperty::NetSerializeItem` | `CONFIRMED` |
| `0x10D8C1F0` | `UArrayProperty::NetSerializeItem` — an 8-byte `return 1;` stub | `CONFIRMED` |
| `0x10D8AD10` | `UInterfaceProperty::NetSerializeItem` — `return 0;` | `CONFIRMED` |
| `0x10D87C60` | `UDelegateProperty::NetSerializeItem` | `CONFIRMED` |

### Outbound RPC dispatch (added 2026-09-12, m4 7o(11) thread C)

Found by RTTI vtable diff (`AActor::vftable` `0x113AAC8C` against
`UObject::vftable` `0x1141BC1C`, `GhidraDumpNamedVtables.java`), not string
xref -- same method as `UPackageMapLevel::SerializeObject` in 7f.

| VA | real name | confidence | evidence |
|---|---|---|---|
| `0x10B48050` | **`AActor::ProcessRemoteFunction`** (`AActor::vftable+0xF4`) | `CONFIRMED` | embeds `"AActor::ProcessRemoteFunction: Received script function call for object not correctly attached to world - ignoring!"`; the caller-facing net-dispatch gate for every `reliable server`/`client` call -- see `research/phase3/README.md` 7o(11) thread C for the full branch decode (NetMode read at `Actor->Level+0x368`, the caller's-own-`Role`-gated split, connection resolve, call into `0x10B47B90`) |
| `0x10B47B90` | the RPC-bunch builder (real `AActor::CallRemoteFunction`'s work, if not the function of that exact name) | `CONFIRMED` | only caller of `UChannel::SendBunch` besides the known senders (`GhidraCallGraphDump` seed); decompile matches `wire-format.md`'s "RPC (replicated function) bunches" section step for step: `Connection->PackageMap` (`+0xB0`) → `GetClassNetCache` (`0x10D7EA40`) → `ActorChannels` lookup/allocate + `SetChannelActor` (`0x10B3DDC0`) → `ReplicateActor` (`0x10B3EA70`) if unopened → `FOutBunch` ctor (`0x10C31790`) → `Handle Int(GetMaxIndex())` + parameter block → `SendBunch` (`0x10B3CAD0`) |
| `0x109DEDE0` | `AActor::ProcessEvent` (`AActor::vftable+0xE8`, overrides `UObject`'s `0x10D71F40`) | `CONFIRMED` | vtable slot; decompile is a thin gate (`GWorld`/demo-recording + actor-flags checks) that calls the base `ProcessEvent` unchanged in the normal case -- **not** where net dispatch happens, despite sharing the slot with the function this thread was originally looking for |
| `0x1091DF00` | `TMap<AActor*,UActorChannel*>::FindRef`-shaped hash lookup (`Connection->ActorChannels`) | `PROBABLE` | generic hash-bucket walk (linked-list-in-array, key compare), called from `0x10B47B90` right where `wire-format.md`'s RPC path needs the actor's existing channel |

### Native function binding (`UFunction::Bind`, phase4a `GetClientSystems` lead)

Found by RTTI-vtable-diffing `UField`/`UStruct`/`UState`/`UFunction`/`UClass`/
`UScriptStruct` against each other (`GhidraDumpFieldVtables.java`, already
committed), same method as the outbound-RPC-dispatch pass above:
`UField::vftable+0x114` is a bare 1-instruction stub (`0x10D596C0`) inherited
unchanged by `UStruct`/`UState`/`UScriptStruct`, but overridden uniquely by
`UFunction` and `UClass` -- the two classes that bind to native code. That
slot is `UField::Bind()`.

| VA | real name | confidence | evidence |
|---|---|---|---|
| `0x10D5E2B0` | **`UFunction::Bind()`** | `CONFIRMED` | `UField::vftable+0x114`; body assigns `Func` from `GNatives[iNative]` when native and `iNative != 0`, else `&UObject::ProcessInternal` -- see body below |
| `0x10D59620` | `UField::GetOwnerClass()` | `CONFIRMED` | `UField::vftable+0x118`; walks `Outer` (`+0x28`) until `Class` (`+0x34`) equals a lazily-cached `UClass::StaticClass()` singleton (`DAT_1160dd3c`, filled by `FUN_10d5df30`) |
| `0x10D71DD0` | `UObject::ProcessInternal` (script bytecode interpreter) | `PROBABLE` | the non-native `Bind()` fallback assigns this to `Func`; body walks a bytecode-pointer field (`FFrame->Code`) a byte at a time, dispatching `GNatives[opcode]` per byte, terminating on opcode `0x04` -- the `EX_Return`-shaped interpreter loop |
| `0x10D5CAB0` | `UClass::Bind()` | `PROBABLE` | `UField::vftable+0x114` on the `UClass` table, the other unique override (431 instr); not decompiled this session -- class-level native-constructor binding, distinct from per-`UFunction` binding |

`UFunction::Bind()` (`0x10D5E2B0`, `this` in `ECX`), in decompiled shape:

    piVar1 = this->GetOwnerClass();               // vtable+0x118
    if (!(FunctionFlags & 0x400)                   // FUNC_Native clear
        || (OwnerClass->ClassCastFlags & 0x4000)   // +0xB8, unnamed cast-flag bit
        || (an unnamed byte-flag pattern at OwnerClass+0xC0))
    {
        Func = &UObject::ProcessInternal;          // 0x10D71DD0
    }
    else if (iNative != 0) {
        Func = GNatives[iNative];                  // GNatives base 0x115FA628
    }
    else {
        // iNative == 0 fallback only: probes a ~500-entry zero-arg
        // function-pointer table at 0x115F9A58 (FUN_10d51b40) until one
        // returns non-zero. Not exercised for a compiled nonzero iNative;
        // not decoded further -- Ghidra shows register-passed args it
        // didn't fully recover here (same "unaff_EDI" artifact class seen
        // in ProcessInternal), so no claim is made about how it discriminates.
    }

This confirms this session's mandate hypothesis
(`Func = iNative ? GNatives[iNative] : &UObject::ProcessInternal`) with real
byte offsets, and explains why `execGetClientSystems`'s name string (phase4a
README, "Ghidra pass on `GetClientSystems`, attempted") has zero references:
binding for a function with a compiled nonzero `iNative` never touches the
name string at all -- `iNative` is a WORD serialized straight into the `.u`
export and read directly off the object.

New `UFunction` fields (extend `UStruct`'s known layout): `+0x8C`
`FunctionFlags` (dword; bit `0x400` gates the native/`GNatives` path),
`+0x90` `iNative` (WORD), `+0xA8` `Func` (the bound code pointer, what
`Bind()` writes). `GNatives`: VA `0x115FA628`, flat array, 4-byte stride,
indexed by `iNative` -- confirmed by two independent sites (`Bind()`'s native
path, and `ProcessInternal`'s own per-opcode dispatch, which also references
`GNatives[0x41]` as `DAT_115fa72c = 0x115FA628 + 0x41*4` exactly).

**Resolved 2026-09-17 (phase4a README, "gate 4's real blocker found and
fixed"):** live read via `ability-state-probe.js`'s `findClassObject`/
`findFunction`. **Correction:** this Ghidra-derived note said `UStruct`'s
field-chain head is `+0x74` ("Children"), but the live walk only reaches a
`ClassCastFlags & 0x80000`-flagged `UFunction` via **`+0x4c`**, linked by
`UField::Next` (`+0x40`) same as before -- matching this project's
pre-existing, empirically-validated property walk in the same file (which
also starts from `+0x4c`, filtered to `ClassCastFlags & 0x8000` instead).
`+0x74` was tried first per this note and reached nothing live; `+0x4c` is
what actually works. Whatever `+0x74` actually is on this `UStruct` layout
(if anything) is unconfirmed and not re-investigated -- `+0x4c` is the one to
use. `GOSingletons::GetClientSystems` resolved to `iNative=0`, meaning it
binds through `UFunction::Bind()`'s **`iNative==0` fallback path** above (not
`GNatives[iNative]`), landing on `Func=0x10DC4E80` -- a generic "return a
cached global" native stub shared across trivial no-argument accessor
natives, decompiled in the phase4a README.

### World / misc

| VA | real name | confidence |
|---|---|---|
| `0x109C4FC0` | `UWorld::SpawnActor` | `CONFIRMED` (exchanges `Role`↔`RemoteRole` when `bRemoteOwned`) |
| `0x1098F530` | `Cast<AActor>` (lazy static class + super-chain walk) | `PROBABLE` |
| `0x109E2FF0` | `TMap<UClass*, TArray<UProperty*>>::Find` for Fury's forced-initial replicated properties | `PROBABLE` (pairs with `AActor::SetForcedInitialReplicatedProperty`, `Actor.uc:498`) |
| `0x10903830` | `TArray::Add(count)` (returns the new index) | `CONFIRMED` (shape, used everywhere) |
| `0x10B40150` / `0x10B40450` | frame-stack `appAlloca`-style zeroed allocator | `CONFIRMED` |

### Structure offsets worth keeping

`UObject`: `+0x24` `NetIndex`, `+0x28` `Outer`, `+0x34` `Class`, `+0x38` `ObjectArchetype`.
`UField`: `+0x40` `Next`; `UStruct`: `+0x3C` `SuperStruct`, `+0x74` `Children`.
`UProperty`: `+0x44` `ArrayDim`, `+0x48` `ElementSize`, `+0x50` `PropertyFlags`,
`+0x5E` `RepIndex` (WORD), `+0x64` `Offset`, `+0x78` owner-ish, `+0x80` type-specific
(`Enum` / `BitMask` / `PropertyClass` / `Struct`), vtable `+0x130` `SerializeItem`,
`+0x134` `NetSerializeItem`, `+0x148` `CopySingleValue`.
`UClass`: `+0xB8` `ClassCastFlags` (`0x8000` = `UProperty`, `0x80000` = `UFunction`,
`0x10000`/`0x20000` seen as further cast tags), `+0xD0/+0xD4` `ClassReps` (8-byte
`FRepRecord`), `+0xDC/+0xE0` `NetFields`.
`UFunction` (extends `UStruct`): `+0x8C` `FunctionFlags` (bit `0x400` gates the
native path in `Bind()`), `+0x90` `iNative` (WORD), `+0xA8` `Func` (bound code
pointer). `GNatives`: VA `0x115FA628`, flat array, 4-byte stride, index `iNative`.
`UActorChannel`: `+0x3C` `Connection`, `+0x40` flags (`bit0` `OpenAcked`),
`+0x44` `ChIndex`, `+0x48` `OpenedLocally`, `+0x4C` `OpenPacketId`,
`+0x50` `ChType`, `+0x64` `OutRec`, `+0x6C` `Actor`, `+0x70` `ActorClass`,
`+0x84` `LastUpdateTime` (double), `+0x8C` channel flags (`bit4` = replicating-actor
re-entrancy guard), `+0x90/+0x94` `Recent`, `+0x9C/+0xA0` `RepEval` byte buffer,
`+0xA8..0xB0` `TArray<INT> Dirty`, `+0xB4/+0xB8` `TArray<FPropertyRetirement>`.
`AActor`: `+0x55` `RemoteRole`, `+0x56` `Role`, `+0x84`/`+0x88`/`+0x8C` the packed
bool words (see `wire-format.md` §3), `+0xF8` `Location`, `+0x104` `Rotation`,
`+0x1A0` `bNetRecipient`.
`FPackageInfo` (64 B): `+0x08` `Linker`, `+0x0C` `Guid`, `+0x24` `ObjectBase`,
`+0x28` `ObjectCount`, `+0x2C` `LocalGeneration`, `+0x30` `RemoteGeneration`.

---

## Corrections to `replication-candidates.md`

| recon claim | reality |
|---|---|
| C6 `UActorChannel::ReplicateActor` ≈ `0x10B3E0F0`, ~6399 B | `0x10B3E0F0` is **`UActorChannel::ReceivedBunch`** (2419 B). `ReplicateActor` starts at **`0x10B3EA70`** (3940 B) — the recon's range spanned both because its boundary walk could not see the `CC` padding at `0x10B3EA64`. |
| C7 `UActorChannel::ReceivedBunch` ≈ `0x10B3FB80` | `0x10B3FB80` is a **lazy-singleton static initialiser** (it fills globals via `FUN_10B3D100` / `FUN_10D30F50` / `FUN_10D5DF30`), not a channel method. The `Actor=%s (Role=%i RemoteRole=%i)` string it was anchored on belongs to a neighbouring `Describe`-style logger. |
| C2 `UChannel::ReceivedBunch` ≈ `0x10B3B470` | `0x10B3B470` is unrelated engine code (a component/array fixup loop). The base `UChannel::ReceivedBunch` is the 72-byte `0x10B3BE00` (`vftable+0x11C`); the ordered-reassembly work is in `UChannel::ReceivedRawBunch` `0x10B3C760`. |
| C3 `UChannel::SendBunch` ≈ `0x10B3C540` | `0x10B3C540` is an 80-byte helper. `SendBunch` is **`0x10B3CAD0`** (917 B) — the function that actually prints the `SendBunch> [ChIndex %d] closing connection` string. |
| C4 `UControlChannel::ReceivedBunch` ≈ `0x10B3D260` | `0x10B3D260` is `UChannel::vftable+0x04` (54 B). `UControlChannel::ReceivedBunch` is **`0x10B3D390`** (284 B). C5's `UControlChannel::Tick` `0x10B3D660` **was right**. |
| C13 "`0x10D7E890` = the `UPackageMap::SerializeObject` assert stub" | `0x10D7E890` (263 B) is **`UPackageMap::SerializeName`** (`vftable+0x11C`). The assert stubs are the two 67-byte functions `0x10D7E9A0` (`CanSerializeObject`) and `0x10D7E9F0` (`SerializeObject`). The recon's *conclusion* — "the real serializer is the `UPackageMapLevel` override, resolve it via the vtable" — was correct, and that is exactly how it was found. |
| C15 "`0x10D2C4E0` = `UPackageMapLevel::SerializeObject` or its resolve helper" | `0x10D2C4E0` is the **package/linker load path** (`LoadPackage`-shaped: GUID + generation match against the linker summary). Nothing to do with the bunch wire format. The real serializer is `0x1098CDB0`. |
| C14 `UPackageMap::GetClassNetCache` ~`0x10D7EA40` | **Correct.** |
| C1 `UNetConnection::ReceivedPacket` `0x10970610` | **Correct**, and it is the only packet reader — C1b (`0x10971AC0`) is a 240-byte sibling, not a second full reader. |
| "the `bHasPackageMap` bunch-header bit gates a per-bunch GUID payload" | **There is no `bHasPackageMap` bit.** Those 3 bits are `ChType`, `Int(8)`, present only when `bReliable || bOpen`. See `wire-format.md` §6. |
| "package map is the classic pre-UDK scheme, package GUID + generation, cook-time net indices" | **Correct**, and now proven: `UPackageMap::Compute` + `ObjectToIndex` + the `USES`/`HAVE` verbs. See `wire-format.md` §4. |
