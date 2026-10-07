# UE3 actor-replication wire format — Fury build 35256

Decoded 2026-09-08 from Ghidra-decompiled `Fury.exe` (ImageBase `0x10900000`),
cross-checked against `research/decompiled/` UnrealScript and the milestone-2/3
packet captures. This is the **specification** milestone 4 builds to.

Companion docs: `function-map.md` (which `FUN_` is which UE3 function, and where
the recon guessed wrong), `research/phase3/README.md` (the milestone-4 plan this
answers).

**Confidence tags**

| tag | meaning |
|---|---|
| `CONFIRMED` | the layout is explicit in the decompiled code **and** it reproduces / decodes real captured bytes |
| `PROBABLE` | explicit in the decompiled code, no capture exercises it yet |
| `INFERRED` | partial code evidence + UE3-general knowledge fills a gap |
| `OPEN` | not resolved |

Conventions used below: `Bits(n)` = *n* raw bits LSB-first;
`Int(max)` = UE3's ranged int (`FBitWriter::SerializeInt(Value, Max)`), whose
**width depends on the value**, see §0; `Bytes(n)` = *n* raw bytes.

---

## 0. The bit primitives (foundation — `CONFIRMED`)

`FBitWriter::SerializeInt` (`FUN_10D91140`, reached inline from `ReplicateActor`)
and `FBitReader::SerializeInt` (`FUN_10D91440`, `FBitReader::vftable+0x0C`) are:

```c
// writer                                      // reader
NewValue = 0;                                  Value = 0;
for (Mask = 1; NewValue + Mask < Max; Mask *= 2) {
    if (Value & Mask) { emit 1; NewValue += Mask; }   // reader: Value |= Mask if bit set
    else              { emit 0; }
    Pos++;
}
```

i.e. the loop bound uses the value accumulated **so far**, so the width is
value-dependent, not `ceil(log2(Max))`. Overflow sets `ArIsError` (reader field
`+0x34`; `Num` at `+0x84`, `Pos` at `+0x88`, buffer at `+0x78`).

`server/src/Fury.Net/BitWriter.WriteInt` and `BitReader.ReadInt` **already
implement exactly this** — verified line-for-line against the binary. No change
needed.

Other archive primitives, all on the `FArchive` vtable and used throughout:

| slot | function | note |
|---|---|---|
| `+0x04` | `Serialize(void*, INT len)` | raw bytes |
| `+0x08` | `SerializeBits(void*, INT nbits)` | raw bits |
| `+0x0C` | `SerializeInt(DWORD&, DWORD Max)` | ranged int, above |
| `+0x18` | `operator<<(UObject*&)` | **`FInBunch`/`FOutBunch` override it** → `PackageMap->SerializeObject(Ar, UObject::StaticClass(), Obj)` (`FUN_10C316F0` / `FUN_10C31840`) |
| `+0x1C` | `operator<<(FName&)` | overridden → `PackageMap->SerializeName(Ar, Name)` (`FUN_10C31740` / `FUN_10C31810`) |
| `+0x38` | `AtEnd()` | |

`FArchive+0x18` = `ArIsLoading` (used to branch read/write inside the shared
serializers), `+0x34` = `ArIsError`.

---

## 1. Actor-channel open record  `CONFIRMED` (code) / `PROBABLE` (untested on the wire)

Written by `UActorChannel::ReplicateActor` (`FUN_10B3EA70`, VA `0x10B3EA70`),
read by `UActorChannel::ReceivedBunch` (`FUN_10B3E0F0`, VA `0x10B3E0F0`, which is
`UActorChannel::vftable+0x11C`). The two sides agree field-for-field.

Emitted **only** when `Actor->bNetInitial && Channel->OpenedLocally`
(`ReplicateActor` `0x10B3EB…`: `if ((Actor[0x88] & 0x800000) && Channel[0x48])`).

```
--- channel-open record (first bunch on the actor channel only) ---
  ObjectRef   <object reference>      see §4
  IF the referenced object is a DYNAMIC actor template
    Location  FVector::SerializeCompressed     see below
    IF Archetype->bNetInitialRotation
      Rotation FRotator::SerializeCompressed   see below
--- then straight into the property block, §2 ---
```

**Which object goes on the wire** — the writer branches on the *actor's own*
`bStatic` / `bNoDelete` bools (the same dword+bit pair the reader tests as
`ObjectFlags & (CDO|Archetype)`, see below):

```c
if ((Actor->[0x84] & 5) == 0)          // !bStatic && !bNoDelete  -> DYNAMIC
        Bunch << Actor->ObjectArchetype;   // UObject+0x38
        WriteLocationRotation(&Actor->Location /*+0xF8*/, Actor->bNetInitialRotation, Channel);
else                                   // static / level actor
        Bunch << Actor;                    // the actor itself; NO spawn info
```

Reader side (`FUN_10B3E0F0`; `SerializeNewActor` is **inlined** into
`ReceivedBunch` in this build — there is no separate function):

```c
if (Channel->Flags & 0x18) return;   // 0x8 Broken | 0x10 Dormant: eats every bunch, no ACK-level protest
if (!Channel->Actor && !Bunch.bOpen) return;
// --- open path: Channel->Actor == NULL ---
Bunch << Obj;  Template = Cast<AActor>(Obj);
if (Template == NULL) { Channel->Flags |= 8 /*Broken*/; return; }   // <-- silent; and now every later bunch is dropped by the gate above
if (Template->ObjectFlags_hi & 0x600) {          // template/archetype object
    FRotator Rot(0,0,0);
    UBOOL bReadRot = (Template->[0x84] >> 23) & 1;   // bNetInitialRotation
    FVector::SerializeCompressed(Loc);
    if (bReadRot) FRotator::SerializeCompressed(Rot);
    Actor = GWorld->SpawnActor(Template->GetClass(), …, Loc, Rot, Template,
                               /*bNoCollisionFail*/1, /*bRemoteOwned*/1, …);
} else {
    Actor = (AActor*)Obj;                         // existing level actor
}
SetChannelActor(Actor);
```

- **There is no separate class reference.** The class is `Archetype->GetClass()`.
  For an actor with no per-instance archetype that is its class default object,
  so in practice the server writes the **CDO of the actor's class**.
- **`bTearOff` is not a channel-open field.** It is an ordinary replicated
  property in `Actor.uc`'s `if(Role==ROLE_Authority)` block (`Actor.uc:406`).
  `bNetInitial` / `bNetOwner` are likewise ordinary properties — see §3.
- The `0x600` test on the reader side is on the received object's `ObjectFlags`
  high dword. **`0x600` = `RF_ClassDefaultObject | RF_ArchetypeObject`** (m4
  step 7n(8), `CONFIRMED` — three other sites use the identical
  `(flags_hi & 0x600) == 0` guard to *skip templates* when iterating level
  actors to run BeginPlay: `FUN_109DFC40:47`, `FUN_10976D70:164`,
  `FUN_10D2F860:64`). A CDO always carries `RF_ClassDefaultObject`, so a
  server-sent CDO ref takes the **spawn** branch. Note the read-side predicate
  (`RF_ClassDefaultObject|RF_ArchetypeObject` of the *received object*) is **not
  the same** as the write-side predicate (`bStatic|bNoDelete` of the *template
  actor*); they are merely *consistent* for m4's case (server sends a CDO →
  reader spawns; a dynamic template with `!bStatic && !bNoDelete` → writer sends
  archetype + expects spawn).

### The post-ref silent-drop paths in `ReceivedBunch`  `CONFIRMED` (m4 step 7n(8))

Headless-Ghidra pass over `FUN_10B3E0F0` + `FUN_109C4FC0` (`UWorld::SpawnActor`)
+ `FUN_10B3DDC0` (`SetChannelActor`). Every "stop processing this bunch" target
in the spawn half is `LAB_10b3ea56` = restore SEH / `POP` / `RET 4`: **no NAK,
no `FAILURE`, no log, no minidump** — i.e. every one of these reproduces the
7b/7m/7n(1) "ACKed, no spawn, load screen holds" signature. 7n(7) proved the
correct GRI CDO reaches this function, so the drop is one of these:

| tag | branch VA | condition (register-level) | engine meaning | fires for stock GRI CDO on client at load? |
|---|---|---|---|---|
| SE-0 | `0x10B3E11E` `JNZ` | `byte[Channel+0x40] & 0x18 != 0` | channel already **Broken (0x8)** / Dormant (0x10) → whole bunch dropped | not on first attempt; **yes on every retransmit** once SE-3 has fired once |
| SE-1 | `0x10B3E124` `JNZ →e291` | `dword[Channel+0x6c] != 0` (`Channel->Actor`) | channel already bound → skip `SerializeNewActor`, treat bunch as property data | only after a successful spawn |
| SE-2 | `0x10B3E140` `JZ` | `byte[Bunch+0xa4] == 0` (`bOpen`) | non-open bunch on actor-less channel → `return` | **no** — 7n(7) saw the ref resolved *after* this point |
| SE-3 | `0x10B3E165` fall-through | `Cast<AActor>(Obj) == 0` (`FUN_1098F530` walks `Class`+0x34 up `SuperField`+0x3c for `AActor::StaticClass`) | ref is not an AActor subclass → **`OR [Channel+0x40],0x8`** (set Broken) + silent return | **no** for the CDO (`GameReplicationInfo ⊂ Info ⊂ Actor`); would fire only if the ref resolved to the *UClass* (slot 5341) not the *CDO* (5342) — 7n(7) confirmed it resolves to 5342 |
| SE-A | `0x10B3E18E` `JZ →e234` | `(dword[Obj+0x8] & 0x600) == 0` | `!IsTemplate()` → **else branch**, `Actor = (AActor*)Obj`, bind channel straight to the CDO, **no `SpawnActor`** | **no** under normal flags (CDO has `RF_ClassDefaultObject`); residual risk only if the net-loaded export's runtime flags are wrong |
| **SE-4** | `0x10B3E222` `JZ` | `EDI == 0` where `EDI = SpawnActor(...)` | `UWorld::SpawnActor` returned NULL → **bare return, does NOT set Broken, no log** | **CONFIRMED — this was the m4 blocker (7n(10)).** Fires when the archetype's class is `abstract` (`ClassFlags & CLASS_Abstract 0x1`). The 7n(8) "ruled out" was wrong: it assumed a *concrete* class. Our provisional `GODynamicPlayerController` / `GOPawn` archetypes are both `abstract` → NULL at `0x109C5060`. Fixed by replicating the concrete `GOCombatPlayerController` / `GOCombatAvatar` instead |
| **SE-5** | `0x10B3E22A` `JNZ` | `dword[Bunch+0x34] != 0` (`FArchive::ArIsError` / bit-reader overflow), `ECX=ESI=Bunch` | archive errored **reading the open header** (ref + compressed Location + optional compressed Rotation) → **bare return**; the actor `SpawnActor` just built is orphaned (never bound, `bRemoteOwned` init deferred forever). Re-checked at `0x10B3E347` before the property loop. | **PLAUSIBLE — prime suspect.** Deterministic if the server's compressed Location/Rotation bit widths disagree with the client, or any earlier over-read |
| SE-6 | `0x10B3E9F9` `JZ` | `dword[Channel+0x6c] == 0` at finalize | `Channel->Actor` NULL after the property loop → silent epilogue | only if `SetChannelActor` no-op'd |
| **SE-7** | `0x10B3E43A` `JS` / `0x10B3E446` `JGE` | `(word[Prop+0x5e] + partialBit) < 0` **or** `>= dword[Channel+0xb8]` | replicated-property **handle out of range** for the class → set `iStack_88=1`, break the loop early; actor stays bound, initial replication silently truncated | **REFUTED, live (2026-09-12).** Live Frida hook on both branches (`receivedbunch-probe.js`), full `--actors all` run: the `0x10B3E5ED` landing never fires once, for any of GRI/PRI/PC/Pawn's opens or the two deferred-ref updates — every handle-range test falls through clean. `research/phase3/README.md` 7o(11) has the new, narrower anomaly this run turned up instead (PC's open bunch specifically). |
| (ok) | `0x10B3EA05` `JZ` | `(dword[Actor+0x84] & 0x200000) == 0` | not tear-off / net-temporary → clean epilogue, **actor stays bound** = SUCCESS | GRI not net-temporary → this is the intended exit |

**`SetChannelActor` (`FUN_10B3DDC0`) early-out** (`CONFIRMED`): whole body gated
at `0x10B3DDEC-0x10B3DE07` — returns void doing **nothing** (never writes
`Channel->Actor`) if `Actor == NULL` **or** `Channel->Connection == NULL`
**or** `Connection->PackageMap == NULL`. All three hold on m4's path, so the
bind succeeds; not the drop. (If it *did* no-op, the caller's next
`AND [Channel->Actor + 0x88], …` at `0x10B3E2A8` would be a loud AV, not a
silent hold.)

**`UWorld::SpawnActor` (`FUN_109C4FC0`) NULL-return conditions** (`CONFIRMED`,
all → `LAB_109C5060`): (1) `Class == 0`; (2) `Class->ClassFlags & 0x02000000`
(deprecated); (3) `Class->ClassFlags & 0x1` (abstract); (4)
`!Class->IsChildOf(AActor)`; (5) `worldFlag && (Default->bStatic ||
Default->bNoDelete) && !bNoFail`; (6) `Template && Template->Class != Class &&
!bNoFail`; (7) `bNoCollisionFail == 0 && FUN_109C6290(...) == 0` (placement
test); (8) `bNoCollisionFail == 0 && FUN_109C7CF0(...) != 0` (encroachment) →
destroy → NULL; (9) `newActor->bDeleteMe && !bNoFail` (a post-construct script
hook killed it). As invoked from `ReceivedBunch` the args are `Class =
Template->GetClass()` (`GameReplicationInfo`), `Template = the CDO`,
`bNoCollisionFail = 1`, `bRemoteOwned = 1`, `Owner = Instigator = 0`,
`bNoFail = 1`, `InName = NAME_None` (`RET 0x2c`). For a concrete stock
`GameReplicationInfo`: 1–4 & 6 false by class identity; 5 & 9 gated off by
`bNoFail = 1`; 7 & 8 gated off by `bNoCollisionFail = 1`.

**Correction (7n(10), direct Frida observation).** Condition (3),
`Class->ClassFlags & 0x1` (`CLASS_Abstract`), tested at `0x109C5030` (`TEST AL,1`
/ `JNZ 0x109C5060`), **is NOT gated by `bNoFail`** — it fires unconditionally.
With `bNoFail = 1` and `bNoCollisionFail = 1` the *only* reachable NULL returns
are (1) `Class == 0`, (2) deprecated (`0x2000000`, `0x109C5029`), (3) abstract
(`0x1`, `0x109C5030`), (4) `!IsChildOf(AActor)`. GRI/PRI pass all four; our
provisional `GODynamicPlayerController` / `GOPawn` archetypes hit (3) — both are
declared `abstract` in the shipped script. Live `ClassFlags`: GRI `0x800892`,
PRI `0x8008b2` (bit0 clear) vs PC `0x8008b7`, Pawn `0x800ab7` (bit0 set). The
NULL surfaces as **SE-4** at the caller. Fix: replicate the concrete
`PlayerControllerClass` / `DefaultPawnClass` (`GOCombatPlayerController` /
`GOCombatAvatar`). After the fix all four channels reach `0x10B3EA05`.

### `FVector::SerializeCompressed`  `CONFIRMED` (`FUN_10B3C1C0`)

```
  Bits   Int(20)                 // = clamp(appCeilLogTwo(1+max(|X|,|Y|,|Z|)),1,20) - 1, so 0..19
  Bias = 1 << (Bits+1) ; Max = 1 << (Bits+2)
  DX     Int(Max)                // = (INT)X + Bias
  DY     Int(Max)
  DZ     Int(Max)
  (loading: X = (INT)DX - Bias, …)
```

**Positions are truncated to whole Unreal units** — sub-unit precision is lost.

### `FRotator::SerializeCompressed`  `CONFIRMED` (`FUN_10B3C0C0`)

```
  for each of Pitch, Yaw, Roll (in that order):
      B  Bits(1)                 // = ((Angle >> 8) != 0)
      IF B: Byte  Bytes(1)       // = (BYTE)(Angle >> 8)
  (loading: Angle = Byte << 8; absent component = 0)
```

**Byte-angles**: 8 bits of a 16-bit UE rotator unit, i.e. 256 steps per turn.

### Role / RemoteRole  `CONFIRMED`

- `AActor` fields: **`RemoteRole` @ `+0x55`, `Role` @ `+0x56`** (byte each).
- `ReplicateActor` saves `RemoteRole`, and **downgrades**
  `ROLE_AutonomousProxy (2) → ROLE_SimulatedProxy (1)` for this bunch when the
  connection is not the owner, then restores it afterwards.
- The **swap happens at spawn on the client**, not on the wire:
  `UWorld::SpawnActor` (`FUN_109C4FC0`, lines 203–206) does
  `if (bRemoteOwned) Exchange(Actor->Role, Actor->RemoteRole);` and the actor
  channel always spawns with `bRemoteOwned = TRUE`.
  (`Actor.uc:284 var const bool bExchangedRoles;` is the script-visible flag.)
- `Role` and `RemoteRole` are **also sent as ordinary replicated properties**
  (`Actor.uc:405`), with the server-side values. So a server must send
  `RemoteRole`=what the *server* thinks (e.g. `ROLE_AutonomousProxy` for the
  owning client's PC/pawn) and `Role`=`ROLE_Authority`, and let the client's
  spawn-time exchange put them the right way round.
  No second exchange exists — confirmed there isn't one to find.
  `Role`/`RemoteRole` land as *ordinary* property writes over the post-swap
  state, same as any other property, no special-cased re-exchange in
  `ReceivedBunch`. `Actor.uc`'s CDO defaults are `Role=Authority(3)` (`:1976`,
  explicit) / `RemoteRole=None(0)` (implicit, no override `Actor` →
  `GOCombatPlayerController`), so post-swap the client's own PC reads
  `Role=None, RemoteRole=Authority` until the property block overwrites it.
  **Resolved (m4 7o(11), 18th pass, 2026-09-12):** the `both Authority`
  symptom seen through the 12th-17th passes was the enum-value-width bug
  (`appCeilLogTwo(NumEnums())` instead of `appCeilLogTwo(NumEnums()-1)`, see
  §2.2) truncating the property loop between handles 18 and 19 — same root
  cause as the general property-2 desync, not a Role/RemoteRole-specific
  mechanism. Live-reread post-fix (`callremote-probe.js`'s
  `findFieldOffsetByCacheScan` technique, unchanged): **`Role=Authority,
  RemoteRole=AutonomousProxy`** — both properties now apply, matching the
  "full property-loop completion" case exactly as predicted in
  `research/phase3/README.md` 2026-09-12 "traced to a specific truncation
  mechanism".

  **Correction (m4 7o(11) thread C, later the same day):** the paragraph
  above's last sentence was wrong. `Role=Authority, RemoteRole=AutonomousProxy`
  is the exchange-then-apply-raw-values result of sending **the server's own
  values** for these two properties — but for the *owning* connection's own
  actor (its own PlayerController, and plausibly its Pawn), real UE3 sends a
  **swapped** pair instead (`Role=AutonomousProxy, RemoteRole=Authority`),
  precisely because the client's post-swap-then-overwrite arithmetic (above)
  nets out to whatever was on the wire, unmodified — there is no third
  exchange to undo a "matches the server" choice. Sending the server's own
  `Role=Authority` left the owning client believing its own PlayerController
  had full `Authority`, which is exactly the value
  `AActor::ProcessRemoteFunction` (`0x10B48050`, `function-map.md`) treats as
  "possibly a demo/split-screen edge case" and gates outbound `reliable
  server` calls behind conditions that are false on a normal client — the
  root cause of "the call that never leaves" (`research/phase3/README.md`
  7o(11) thread C). Fixed in `ArenaActors.cs`: the wire values for the PC's
  own `Role`/`RemoteRole` are now swapped relative to the server's real,
  internal values (which stay `Authority`/`AutonomousProxy` for
  `ReplicationConditions.cs`'s condition evaluation — a separate concern from
  what goes on the wire for these two specific properties).

---

## 2. Property `(handle, value)*` block  `CONFIRMED` (both sides in code)

Written at the tail of `ReplicateActor`, read by `ReceivedBunch`. Layout:

```
repeat until the bunch payload is exhausted:
    Handle    Int(ClassCache->FieldsBase + ClassCache->Fields.Num())
    IF Property->ArrayDim != 1
        Element  Bytes(1)         // static-array element index
    Value     <per-type, §2.2>
```

**There is no terminator.** The list ends when the bunch's `BunchDataBits` run
out: the reader's loop is
`Ar.SerializeInt(Handle, Max); if (Ar.ArIsError) FieldCache = NULL; else FieldCache = ClassCache->GetFromIndex(Handle);`
and the loop runs `while (FieldCache != NULL || bJustSpawned)`. The writer emits
nothing after its last property and calls `SendBunch`. `CONFIRMED` on both
sides. (Reading past the end sets `ArIsError` in `FBitReader::SerializeInt`.)

### 2.1 The handle  `CONFIRMED`

`Handle = FFieldNetCache.FieldNetIndex`, serialized with
`Max = ClassCache->GetMaxIndex()`, i.e. **`FieldsBase + Fields.Num()`** of the
actor's class cache. Same constant on both sides
(`ReplicateActor`: `FUN_10D91140(FieldCache[1], cache[3] + cache[8])`;
`ReceivedBunch`: `SerializeInt(&h, *(cache+0xC) + *(cache+0x20))`).

`FClassNetCache` (60 bytes, built by `UPackageMap::GetClassNetCache`,
`FUN_10D7EA40` — string `UPackageMap::GetClassNetCache> Result->Super is NULL.`):

| offset | field |
|---|---|
| `+0x00..0x08` | `TArray<FFieldNetCache*>` — the *replicated properties* subset (drives condition evaluation) |
| `+0x0C` | `FieldsBase` = `Super->FieldsBase + Super->Fields.Num()` |
| `+0x10` | `Super` (parent `FClassNetCache`) |
| `+0x14` | running condition-index counter |
| `+0x18` | `UClass*` |
| `+0x1C..0x24` | `TArray<FFieldNetCache>` `Fields`, element size **12** |
| `+0x28..0x38` | name→index hash |

`FFieldNetCache` = `{ UField* Field; INT FieldNetIndex; INT ConditionIndex; }`.

`GetFromIndex(h)` (`FUN_10B40530`) walks the `Super` chain: a cache owns handles
`[FieldsBase, FieldsBase + Fields.Num())` and returns `Fields[h - FieldsBase]`.

**So handle numbering = walk the class hierarchy root-first; each class
contributes its `UClass::NetFields` entries in order, starting at the running
total.** `NetFields` (a `TArray<UField*>` at `UClass+0xDC/+0xE0`) holds the
class's own `CPF_Net` properties **and** its `FUNC_Net` functions — replicated
RPCs share the same handle space (see §6). Fields the package map cannot index
are skipped when the cache is built.

> **Done (m4 build step 4, 2026-09-08):** `server/src/Fury.Packages/ClassNetCache.cs`
> reconstructs this per class from the shipped `.u` — the class's own `Children`
> chain in **physical serialized order** (the fork's `EnumerateFields()` walks it
> byte-faithfully), filtered to net properties owned by that class + net
> functions with no super, numbered from `Super.GetMaxIndex()`. The engine
> iterates that same physical chain with no sort, so client and server agree.
> `--classcache` cross-checks every class's own net-property name set against its
> decompiled `replication{}` block — 14 classes clean. Physical order ==
> `.uc` `var` declaration order for properties (verified line-for-line on
> `GOPlayerReplicationInfo`); replicated functions come out reverse-declaration
> order *ahead of* the properties (UE3 two-pass compiler prepends them), which is
> also what the client sees. Only residual: the live probe (a property bunch the
> client accepts without desync).
>
> **Correction, 7o(4):** the "verified line-for-line against `.uc`" claim above
> is **weaker than it reads.** `UStructDecompiler.FormatProperties()` and
> `UStateDecompiler.FormatFunctions()` — the two methods that produce the
> decompiled `.uc` text's variable and function order — call the fork's own
> `EnumerateFields<T>()`, the exact same method `ClassNetCache.cs` calls
> (`FormatFunctions()` even does the same `.Reverse()` `ClassNetCache.cs`
> relies on). Comparing our handle table against the `.uc` text therefore checks
> that two callers of one function agree with each other, not that either
> agrees with the game. It is not nothing (a bug in the *filter* — which flag,
> which type test — would still show up as a set mismatch, and the m4-step-4
> `replication{}` cross-check is a genuine independent check of the *set*), but
> it is not evidence about **order** fidelity to native `Children`. See 7o(4)
> below — this downgrades every "verified against `.uc`" order claim on this
> page to "self-consistent," not "confirmed."

> **m4 step 7o(3), 2026-09-11 — the builder itself, RE'd, `CONFIRMED`.** Found the
> native function that populates `UClass::NetFields`/`ClassReps`:
> `UClass::Link` (`FUN_10D5D0B0`, `UStruct`'s vtable `+0x124` — the
> `Link(FArchive&,UBOOL)` virtual `UStruct` introduces; `UField`/`UState` don't add
> a new slot there, `UFunction`/`UScriptStruct` don't override it, only `UClass`
> does). It opens by calling `Super::Link` — `UStruct::Link` at `FUN_10D59BF0` —
> then, single-threaded through one loop, walks **this class's own `Children`**
> (head at `UStruct+0x4C`, next-link at `UField+0x40`, both newly confirmed) once:
> for each field, `Cast<UProperty>` (`FUN_10D5FAE0`) or else `Cast<UFunction>`
> (`FUN_10C911B0`); a property with `PropertyFlags & 0x20` (`UProperty+0x4C`, a
> plain 32-bit read-then-`AND EAX,0x20` — confirmed at the instruction level, not
> just the decompile) is appended to `NetFields` unconditionally, then (a separate,
> nested condition) contributes `FRepRecord`s to `ClassReps`, one per
> `ArrayDim` (`UProperty+0x44`), with `RepIndex` (`UProperty+0x5E`) set to the
> running `ClassReps.Num()`; a function with `FunctionFlags & 0x40` as a **byte**
> test (`TEST byte ptr [x+0x8C],0x40`) **and** `SuperField == NULL`
> (`UFunction+0x3C`) is appended to `NetFields` via a tiny helper
> (`FUN_10D5E9D0`). Both branches live in the **same** walk of the **same**
> physical `Children` chain — the native code does not run two passes or sort;
> whatever order `Children` already holds (functions LIFO-prepended by the
> compiler, hence reverse-declaration, followed by properties in declaration
> order — the m4-build-step-4 finding above) is what ends up in `NetFields`.
> This **exactly matches** `ScriptPackageSet.GetClassNetCache()`'s existing single
> `foreach`-with-`switch` over `EnumerateFields()`, and its function dedup
> (`f.Super == null`) is the same `SuperField == NULL` test byte-for-byte.
>
> **Correcting this doc's own assumed constants, not the code:** `FUNC_Net =
> 0x40` was already right. `CPF_Net` is **not** `0x2000` — that bit is
> `PropertyFlagsLO.Transient` in UELib's flag table
> (`Unreal-Library/src/UnrealFlags.cs`). The real bit, confirmed against the
> disassembly above, is `CPF_Net = 0x00000020` — which is exactly what UELib's
> own default flag table already has (`PropertyFlagsLO.Net = 0x00000020U`), and
> Fury takes the default branch (no per-game override for this flag in
> `DefaultEngineBranch.cs`). So `p.PropertyFlags.HasFlag(PropertyFlag.Net)` in
> `ScriptPackageSet.cs` was **already testing the correct bit** — nothing to fix
> there.
>
> **Calibration (7o(2)'s two live handles) still does not confirm, `OPEN`.**
> Re-run against the current reconstruction: handle 33 = `ClientCommitMapChange`,
> handle 71 = `Kismet_ClientPlaySound` — unchanged, both still `client`-direction.
> Since the ordering algorithm, the function dedup rule, and both flag bit values
> are now independently confirmed against the native `UClass::Link` disassembly
> (not just re-derived from the decompile), this RE pass did **not** find a bug
> in `ScriptPackageSet.GetClassNetCache()`'s own logic to fix. The remaining
> candidates for where the two live handles actually go wrong — left as open
> questions rather than forced — are (a) the super-chain `FieldsBase` accumulation
> for an earlier class in the chain (`Object`/`Actor`/`Controller`) being off by
> some count that shifts everything after it, or (b) the UELib fork's
> `EnumerateFields()` not byte-perfectly reproducing native `Children` order for
> this specific package (untested here: an independent raw-pointer walk of the
> compiled `.u`'s `Children` chain, bypassing the fork, was not done this
> session). Do not force-fit either without checking (the no-guess rule).

> **7o(4), 2026-09-11 — candidate (a) hand-checked against the decompiled `.uc`
> source, then the check itself found to be circular; candidate (b) still fully
> open.** Reconstructed the expected `Object -> Actor -> Controller ->
> PlayerController` handle table (handles 0-89) entirely by hand from
> `research/decompiled/Engine/{Actor,Controller,PlayerController}.uc` line
> numbers — physical property-declaration order for `Actor`'s 21 properties,
> the "functions reverse-declared, ahead of properties" rule for `Controller`'s
> 3 and `PlayerController`'s 61 (all 64 functions across both classes,
> including the `private` ones easy to miss in a naive grep) — and it matched
> `--classcache`'s output **position for position**, all 90 handles, including
> the two in question (33, 71). Read in isolation this rules out candidate (a)
> for the whole native span the two live handles fall in, and (b) for the same
> span by extension.
>
> **Then traced how the `.uc` files are produced and the match turned out to be
> circular.** `UStructDecompiler.FormatProperties()` calls the fork's
> `EnumerateFields<UProperty>()` directly; `UStateDecompiler.FormatFunctions()`
> (the method `UClassDecompiler` uses) calls `EnumerateFields<UFunction>()` and
> reverses it — the exact same source method `ClassNetCache.cs` calls, with the
> exact same reversal `ClassNetCache.cs`'s "prepend" handling relies on. So the
> hand check above compared `ClassNetCache.cs`'s reading of `EnumerateFields()`
> against the *decompiler's* reading of the same `EnumerateFields()` call on the
> same loaded object graph. A perfect match proves the two consumers agree with
> each other; it says nothing about whether `EnumerateFields()` agrees with the
> game's actual `Children` linked list. This applies retroactively to the m4
> build step 4 claim above ("verified line-for-line on `GOPlayerReplicationInfo`")
> — same blind spot, not caught at the time.
>
> **Net effect: candidate (b) is not ruled out, and is now the only untested
> candidate** — candidate (a) was never actually a separate thing from (b) in
> this build (`GetClassNetCache`'s `FieldsBase` accumulation has no logic of its
> own to be wrong independent of what `EnumerateFields()` hands it, and that
> logic is confirmed correct per 7o(3)). **A real independent check needs a
> parser that never calls into the UELib fork** — e.g. extending
> `research/phase3/tools/parse_u.py` (already an independent export-table/name-
> table reader, used for the m4 build step 4 net-index B-spike) to also walk a
> `UStruct` export's own serialized body: read `Super` (an object index), skip
> `ScriptText`, read `Children` (an object index), then follow each field's own
> body for its `NextField` link plus (for a property) the `PropertyFlags` word
> and (for a function) the `FunctionFlags` byte at `+0x8C` — the exact fields
> `UField.Deserialize()` / `UStruct.Deserialize()` / `UProperty.Deserialize()` /
> `UFunction.Deserialize()` already read in the fork, just reimplemented from
> the file bytes directly instead of through the fork's object graph. Not
> attempted this session (budget); the byte offsets and version gates need
> pulling from those four `Deserialize()` methods first, and that pull itself
> should be treated as "spec, not yet verified against the file" until the new
> parser's output is diffed against `--classcache`.
>
> **Also worth remembering going forward:** this means the "handle 33 =
> `ClientCommitMapChange`, handle 71 = `Kismet_ClientPlaySound`" identifications
> from 7o(2)/(3) are themselves only as trustworthy as `EnumerateFields()` —
> i.e. not yet independently confirmed either. The "client can't legitimately
> send a `client`-direction function" contradiction that opened this whole
> thread could, in principle, dissolve once the raw walk exists and turns up
> different names at those two positions. Bit-level alternatives were checked
> and don't rescue the current names: the bunch header parsing that locates the
> handle field matches the `CONFIRMED` §6/6-bonus header layout exactly (checked
> against the raw capture directly, `bControl=bOpen=bClose=0` on both payloads,
> consistent with an ordinary mid-stream call, not a mis-parsed open/close), the
> capture direction is confirmed client-to-server (`rx_*.bin`, not `tx_*.bin`),
> the channel-to-actor mapping is confirmed ch3 = PC (`ArenaSession`'s
> `FirstChannel=1` + `ArenaActors.Order = {GRI,PRI,PC,Pawn}`, so `--actors all`
> always numbers PC as channel 3), and 7o(2) already noted the decoded value is
> `Max`-invariant, so a wrong concrete-class assumption (hence wrong `Max`)
> can't be the explanation either. Nothing here is closed except the belief
> that this session's `.uc` cross-check had settled it.

> **7o(5), 2026-09-11 -- the raw walk, built and run. Candidate (b) is now
> `CONFIRMED` correct: `MATCH`.** Extended `research/phase3/tools/parse_u.py`
> to walk `Super`/`NextField`/`Children` and read `PropertyFlags`/
> `FunctionFlags` straight from `Engine.u`'s bytes, importing nothing from the
> UELib fork. First pass got the byte layout wrong (assumed `NetIndex` is
> immediately followed by `Super`/`NextField` for every field, and got Actor's
> handle 0 as the function `NotifyRecycleArena` instead of the property
> `Physics`) until re-reading `UObject.Deserialize()` turned up the missing
> piece: after `NetIndex`, `if (ExportTable.ClassIndex == 0) return;` -- true
> only for the three class exports themselves -- else it inlines a
> `DeserializeProperties()` tag loop, which for a script *definition* object
> is always one empty 'None' tag, 8 bytes. Every `Property`/`Function`/
> `State`/`Enum`/`Const` export has `ClassIndex != 0`, so all of them carry
> this extra 8 bytes before `Super` that the class exports don't. Verified per
> field (not assumed) with `verify_empty_default_props()`, so a field that
> actually carried default-property data would raise loudly instead of
> silently misparsing everything after it.
>
> With that fixed, walking `Actor`/`Controller`/`PlayerController`'s own
> `Children` chains and filtering to `PropertyFlags & CPF_Net` /
> `FunctionFlags & FUNC_Net` reproduces **all 90 handle positions**,
> byte-for-byte, matching `--classcache`'s names in order -- including handles
> 33 (`ClientCommitMapChange`) and 71 (`Kismet_ClientPlaySound`). This is the
> independent check 7o(4) needed: no fork code involved, and it agrees with
> `EnumerateFields()` exactly. `EnumerateFields()` fidelity to native
> `Children`/`NextField` order is now genuinely confirmed, not just internally
> consistent.
>
> **Net effect: every candidate raised across 7o(2)-7o(5) is now ruled out** --
> bit-shift, RPC framing, capture direction, channel mapping, the ordering
> algorithm (`UClass::Link`, 7o(3)), and now `EnumerateFields()` fidelity
> itself. The handle table is right; handles 33 and 71 really are
> `ClientCommitMapChange` and `Kismet_ClientPlaySound`. Whatever explains the
> client sending those two on ch3 during the load-screen flood is not a
> handle-numbering bug at all -- it is something else, not yet identified. That
> reopens the question 7o(2) started from ("why would the client send a
> `client`-direction function") rather than closing it; see `README.md`'s
> open-questions list for where this goes next.

> **7o(8), 2026-09-11 -- superseded by the live client: within each class the
> order is REVERSED. `CONFIRMED`.** The retail client's own `FClassNetCache`
> chains, dumped live for GRI / PRI / `GOCombatPlayerController` /
> `GOCombatAvatar` (`research/phase3/re/client-classcache-35256.txt`), number
> each class's own net fields in the **reverse** of the serialized
> `Children`/`NextField` order that 7o(3)-(5) confirmed. Level sizes and
> `FieldsBase` are exactly as above; only the order within a level is mirrored
> (Actor handle 0 = `DrawScale`, 20 = `Physics`; PlayerController 48 =
> `ServerCamera`, 67 = `ClientRestart`). Where the reversal happens is not RE'd.
> `ScriptPackageSet.GetClassNetCache` now reverses; `diff_classcache.py` = 0
> mismatches across all four chains. So handles 33/71 in the old flood were
> `ServerShortTimeout` / `ServerSetSpectatorLocation`.
>
> Also from the live hook: `GetFromIndex` (`FUN_10B40530`) receives the
> **handle in ECX** and the cache in EAX, not the "thiscall" layout implied
> above.

`UClass+0xD4` = `ClassReps.Num()` — the count of replicated **property slots**
(one per static-array element). `RepIndex` is a `WORD` at `UProperty+0x5E`; the
channel's `Retirement` array (`UActorChannel+0xB4/0xB8`, 12-byte entries) is
sized to `ClassReps.Num()` and the reader bounds-checks `RepIndex + Element`
against it.

### 2.2 Per-type value serialization  `CONFIRMED` (from each class's `NetSerializeItem`, `UProperty::vftable+0x134`)

| property type | wire form | evidence |
|---|---|---|
| **bool** | `Bits(1)` — inline, one bit, value = `(*(DWORD*)Data & Property->BitMask) != 0` | `UBoolProperty` `FUN_10D88710` |
| **byte / enum** | `Bits(8)` for a plain byte; `Bits(appCeilLogTwo(Enum->NumEnums() - 1))` when the `UByteProperty` has an `Enum` | `FUN_10D86DC0`, `CONFIRMED` disassembly m4 7o(11) seventeenth pass: `MOV EAX,[EAX+0x48]` (`Enum->Names.Num()`) then `SUB EAX,0x1` *before* `CALL appCeilLogTwo` — the `- 1` is unconditional, not a special case |
| **int** | `Bytes(4)` little-endian | `UIntProperty` `FUN_10D873C0` → `FArchive::ByteOrderSerialize(Data, 4)` |
| **float** | `Bytes(4)` little-endian IEEE-754 | `UFloatProperty` `FUN_10D88AB0`, same helper |
| **double** | `Bytes(8)` little-endian IEEE-754 — same shape as `float`/`int`, immediate widened to `0x8` | `UDoubleProperty` `FUN_10D961C0` (vftable `0x114280B4+0x134`), `CONFIRMED` disassembly m4 7o(11): `MOV EAX,0x8` then `CALL FArchive::ByteOrderSerialize`, byte-identical to `FUN_10D88AB0`/`FUN_10D873C0` but for that one immediate |
| **object / class / component ref** | `PackageMap->SerializeObject(Ar, Property->PropertyClass, Obj)` — §4 | `UObjectProperty`/`UClassProperty`/`UComponentProperty` all `FUN_10D89410` |
| **FName** | falls through to `UProperty::SerializeItem` → `Ar << FName` → `PackageMap->SerializeName` (§4) | `UNameProperty` shares the base `FUN_10D86A00` |
| **FString** | falls through to `UProperty::SerializeItem` → UE3 `FString`: `INT` length (`Bytes(4)`; `>0` = ANSI incl. NUL, `<0` = UTF-16 incl. NUL) then the characters | `UStrProperty` shares `FUN_10D86A00`; the length/encoding convention is the one already `CONFIRMED` from the control channel |
| **delegate** | `Ar << UObject*` then `Ar << FName` | `FUN_10D87C60` |
| **`Vector` struct** | `FVector::SerializeCompressed` (§1) | `UStructProperty` `FUN_10D8D5A0`, struct FName index `0x57` |
| **`Rotator` struct** | `FRotator::SerializeCompressed` (§1) | same, FName index `0x58` |
| **struct, FName index `0x5B`** | 4 × 16-bit unsigned, each written with `ByteOrderSerialize`, reconstructed as the low 16 bits of a float component | same; identity of the struct not pinned — `OPEN`, irrelevant to m4 |
| **struct, FName index `0x63`** (quaternion-shaped) | X, Y, Z as `Bytes(4)` floats; W recomputed on load as `sqrt(1 - x²-y²-z²)` (sign carried by pre-negating on save) | same — `PROBABLE`, the exact float count is ambiguous in the decompile |
| **any other struct** | **recursive, flat**: iterate the struct's `Children`, and for each supported member and each of its `ArrayDim` elements call that member's `NetSerializeItem`. **No handles, no length, no terminator** — the layout is fixed by the struct definition. | same, fallback branch |
| **dynamic array (`array<T>`)** | **NOTHING is written.** `UArrayProperty::NetSerializeItem` (`FUN_10D8C1F0`) is `return 1;` — an 8-byte stub. | `CONFIRMED` |
| **interface** | `return 0;` — not serializable (`FUN_10D8AD10`) | `CONFIRMED` |

**Consequences worth stating plainly**

- **Dynamic arrays cannot be replicated in this build.** A `var array<X>` in a
  `replication{}` block puts a handle on the wire and zero bits of value. Do not
  plan any m4 state around one. (`GOPlayerReplicationInfo` and the classes m4
  needs use *static* arrays — `Teams[2]`, `currentVital[2]`, `metagameMirror[4]`
  — which are fine: they use the `Element` byte.)
- **`FColor`/`FVector4`-shaped structs go through the recursive fallback** unless
  they hit one of the four special-cased FName indices.
- A `byte` backed by an enum is **not 8 bits**. `AActor.Physics` (`EPhysics`),
  `Role`/`RemoteRole` (`ENetRole`) and every Fury `GOCombatDefinitions` enum
  property are narrower. This is the single easiest thing to get wrong and it
  desynchronises the rest of the bunch. **Read `NumEnums()` from the shipped
  package — do not count the `.uc` entries** (the no-guess rule): the width is
  `appCeilLogTwo(Enum->NumEnums() - 1)`, and UnrealScript's compiler appends a
  `_MAX` sentinel that `NumEnums()` counts but that never gets a wire value
  (see the "resolved" note below for why the `- 1`). **`ENetRole`
  (`Engine.Actor.ENetRole`, confirmed the only export of that bare name across
  all 11 loaded packages — m4 7o(11) sixteenth pass's shadowing worry checked
  and closed) has 5 names** (`ROLE_None, ROLE_SimulatedProxy,
  ROLE_AutonomousProxy, ROLE_Authority, ROLE_MAX`), so `Role`/`RemoteRole`
  replicate as **`appCeilLogTwo(4)` = 2 bits**. `server --replicate` prints
  this (`ScriptPackageSet.GetEnumValueCount` + `FindEnumExports`).

  **Resolved 2026-09-10 (m4 build step 6), corrected 2026-09-12 (m4 7o(11)
  seventeenth pass):** step 6 read the formula as `appCeilLogTwo(NumEnums())`
  = 3 bits and shipped that — wrong, and the whole reason thread B spent
  sixteen passes chasing a phantom `38` in the property2 handle (`38 = 2 × 19`,
  a one-bit-too-narrow `Role` field shifting every later bit). Disassembling
  `FUN_10D86DC0` directly (`GhidraListing.java` on `0x10D86DC0`,
  `C:\FuryTest\tools\listing-byteprop.txt`) shows `SUB EAX,0x1` on
  `Enum->Names.Num()` *before* the `appCeilLogTwo` call, unconditionally —
  the client never budgets a wire value for the `_MAX` sentinel at all, not
  just excludes it from the legal value range. `appCeilLogTwo(4) = 2` matches
  the live Frida capture's independently-observed 2-bit consumption exactly,
  and recomputing `GOCombatPlayerController`'s bunch with the fix gives `43 +
  11 + 11 = 65` payload bits — precisely what the sixteenth pass's own
  hand-decode required for internal consistency. Three independent
  confirmations (shipped-package name count, live bit consumption,
  disassembly), the no-guess rule satisfied.

### 2.3 Types m4 actually needs (scoped from our own script)

| class | replicated types in play |
|---|---|
| `Engine.GameReplicationInfo` | `int` ×4, `bool` ×4, `class<GameInfo>` (object ref), `TeamInfo Teams[2]` (object ref + element byte) |
| `Engine.PlayerReplicationInfo` | `byte Ping`, `byte PacketLoss`, `Actor PlayerLocationHint` (object ref), `int StartTime`, `bool` ×3, `struct UniqueNetId` (recursive fallback) |
| `GOGame.GOPlayerReplicationInfo` | `int` ×~20, `bool` ×~8, `int currentVital[2]` / `maximumVital[2]` / `axisPolarity[2]` / `metagameMirror[4]` (element byte), `GOCombatValues` + `GOGroupTeamInfo` (object refs), several enum `byte`s |
| `AActor` (inherited by everything) | `Vector Location`, `Rotator Rotation`, `Actor Base`/`Owner`/`Instigator` (object refs), `byte Physics` (enum), `ENetRole Role`/`RemoteRole` (enum bytes), `float DrawScale`, several `bool`s |

---

## 3. `bNetInitial` / `bNetOwner` / `bNetDirty` gating  `CONFIRMED`

The `AActor` bool bit positions below were derived from the disassembly and then
**independently confirmed** against `research/decompiled/Engine/Actor.uc`: UE3
packs consecutive `bool`s into 32-bit words in declaration order, and every mask
in the binary lands on exactly the right name.

| bool | storage | evidence |
|---|---|---|
| `bStatic` / `bNoDelete` | word `+0x84`, bits 0 / 2 (mask `5`) | `Actor.uc:257/259` = bits 0/2 of the word starting at `bStatic` |
| `bNetTemporary` | word `+0x84`, bit 14 (`0x4000`) | `Actor.uc:271` = 15th bool |
| `bNetInitialRotation` | word `+0x84`, bit 23 (`0x800000`) | `Actor.uc:280` = 24th bool |
| `bNetInitial` | word `+0x88`, bit 23 (`0x800000`) | `Actor.uc:312` = 24th bool of the second word |
| `bNetOwner` | word `+0x88`, bit 24 (`0x1000000`) | `Actor.uc:313` |
| `bNetDirty` | word `+0x8C`, bit 2 (`4`) | `Actor.uc:323` = 3rd bool of the third word |

**How `ReplicateActor` sets them, in order:**

1. `bNetInitial = (Channel->OpenPacketId == -1)` — i.e. **true until the
   channel-open bunch has been acked**, so it can be true for more than one
   bunch. When it flips false, every retained `Retirement` entry that was never
   acked is re-queued as dirty.
2. `bNetOwner = (Actor->GetNetOwner()->Player == this Connection)` (actor virtual
   `+0x2B8`, then `+0x334` on the result; plus a `bNetOwner` inheritance step
   through the owner chain for the local-player case).
3. `Actor->bNetRecipient (+0x1A0) = Connection->PlayerController (+0x40)` for the
   duration of the condition pass, then cleared. This is what makes
   `bNetRecipient.ViewTarget == …` conditions (e.g.
   `GOPlayerReplicationInfo`'s `groupTeamInfo` block) evaluable.
4. **The `replication{}` conditions are evaluated by running the class's
   UnrealScript bytecode**, once per `ConditionIndex`, results cached in
   `UActorChannel->RepEval` (`+0x9C`, one byte per condition;
   `2` = `REPEVAL_Never`, bit `0` = "true", bit `1` = "already evaluated").
   The whole pass is gated on `if (Actor->bNetDirty)` and on an actor virtual
   `+0x1B4(Channel->LastUpdateTime)` returning FALSE (when it returns TRUE the
   channel is flagged "must stay dirty" and nothing is evaluated — a throttle,
   Fury-relevancy-flavoured; identity `OPEN`).
5. Every `RepIndex + Element` whose condition came out true is appended to the
   send list; then Fury's **custom forced-initial list** is merged in when
   `bNetInitial` (a per-actor `TMap<UClass*, TArray<UProperty*>>` lookup,
   `FUN_109E2FF0`, fed by the native `AActor::SetForcedInitialReplicatedProperty`
   — `Actor.uc:498`, called from `Actor.uc:1550-1672`); then the channel's
   retained `Dirty` list from earlier unacked attempts.

**What this means for the first bunch to the owning client** (`bNetInitial=1`,
`bNetOwner=1`, `bNetDirty=1` on a freshly spawned actor): *every*
`if(Role==ROLE_Authority …)` block in the script fires, including the
`bNetOwner`-only ones, and the `if(!bNetInitial …)` blocks (e.g. GRI's
`RemainingMinute`) do **not**. `bSkipActorPropertyReplication` is `false` on the
classes m4 cares about, and `Actor.uc`'s conditions are written
`(!bSkipActorPropertyReplication || bNetInitial) && …`, so the `AActor` base
properties go out on the initial bunch regardless.

---

## 4. Package map / object references  `CONFIRMED` — and the recon's inference was RIGHT

Real serializer: **`UPackageMapLevel::SerializeObject`, VA `0x1098CDB0`**
(`UPackageMapLevel::vftable +0x118`; the `UPackageMap` base at that slot is the
`Unexpected UPackageMap::SerializeObject` `appErrorf` stub, `0x10D7E9F0`).
There is no `FNetGUID` anywhere. Layout:

```
  bIsChannelRef   Bits(1)
  IF bIsChannelRef == 0:
      NetIndex    Int(0x80000000)     // 31 bits, flat cross-package net index
  ELSE:
      ChIndex     Int(0x3FF)          // the actor channel carrying this actor
                                      // 0 == NULL
```

Write-side decision (`FUN_1098CDB0` save path):

```c
AActor* A = Cast<AActor>(Obj);
if (A && !(A->ObjectFlags_hi & 0x600) && !(A->[0x84] & 5)) {   // dynamic actor
    write bit 1;
    ch = Connection->ActorChannels.Find(A);
    write Int(ch ? ch->ChIndex : 0, 0x3FF);
    return ch ? ch->OpenAcked : FALSE;          // return value = "ref is resolvable"
}
INT Index = PackageMap->ObjectToIndex(Obj);     // vtable +0x134
if (Obj && Index != -1) { write bit 0; write Int(Index, 0x80000000); return TRUE; }
write bit 1; write Int(0, 0x3FF);               // unmapped -> NULL
```

Read side additionally verifies the resolved object `IsA(Class)` and nulls it
otherwise, and for the channel-ref form requires
`Channel->ChType == 2 (CHTYPE_Actor) && !Channel->bClosing`.

> **Key practical fact:** a reference to a *dynamic actor* is never a net index —
> it is the **actor channel index**. So `PlayerController.PlayerReplicationInfo`,
> `Pawn.Controller`, `Actor.Owner` etc. resolve on the client only once the
> referenced actor has its own open channel. This dictates m4's ordering.

### How the index space is built  `CONFIRMED`

`UPackageMap::ObjectToIndex` (`FUN_10D7F560`):

```c
if (!Obj || Obj->NetIndex /*UObject+0x24*/ == -1) return -1;
Pkg  = outermost Outer of Obj;                  // UObject+0x28 = Outer
i    = PackageIndices.Find(Pkg);                // name->slot map
Info = &PackageList[i];                         // FPackageInfo, 64 bytes
if (Obj->NetIndex < Info->ObjectCount) return Info->ObjectBase + Obj->NetIndex;
return -1;
```

`UPackageMap::Compute` (`FUN_10D7EE80`, string
`Exceeded maximum of %u net serializable objects`, cap `0x80000000` — matching
the 31-bit field):

```c
Base = 0;
for each FPackageInfo Info in PackageList {          // ORDER IS LOAD-BEARING
    Info->ObjectBase  = Base;
    Info->ObjectCount = Linker->Summary.Generations[Info->LocalGeneration - 1].NetObjectCount;
    if (Info->RemoteGeneration < Info->LocalGeneration)
        Info->ObjectCount = Min(ObjectCount,
                                Generations[Info->RemoteGeneration - 1].NetObjectCount);
    Base += Info->ObjectCount;
    if (Base > 0x80000000) appErrorf("Exceeded maximum of %u net serializable objects");
}
```

`FPackageInfo` (64 bytes): `+0x08` `ULinkerLoad*`, `+0x0C..0x1B` package **GUID**,
`+0x24` `ObjectBase`, `+0x28` `ObjectCount`, `+0x2C` `LocalGeneration`,
`+0x30` `RemoteGeneration`.

**`NetObjectCount` is exactly the per-generation field our own package parser
already sees** (`GenerationNetObjectCount`, noted in the D003 header audit and the
Phase-3 B-spike). The UELib fork can therefore compute both `ObjectCount` per
package and `NetIndex` per export.

### `IndexToObject` — the read side, and it resolves **positionally**  `CONFIRMED` (m4 step 7n(3))

`UPackageMap::IndexToObject` (`FUN_10D7F660`, `UPackageMap`-family vtable
`+0x138`) is what the channel-open object ref goes through on the client. It is
**not** a mirror of `ObjectToIndex`:

```c
UObject* IndexToObject(INT Index, UBOOL bBlocking) {
    if (Index < 0) return NULL;
    for (INT p = 0; p < PackageList.Num(); p++) {
        FPackageInfo& Info = PackageList[p];
        if (Index < Info.ObjectCount) {                 // +0x28
            ULinkerLoad* L = Info.Linker;               // +0x08
            if (!L) return NULL;
            if (Index < L->[0x78]                       // TArray<UObject*> count
                && L->[0x74][Index] != NULL             // TArray<UObject*>, stride 4
                && !(L->[0x74][Index]->ObjectFlags_hi & 0x400))
                return L->[0x74][Index];
            if (!bBlocking) return NULL;
            LoadLinker(Info);                            // FUN_10D2C4E0
            return L->CreateExport(Index);               // FUN_10D3C380  ==  &ExportMap[Index]
        }
        Index -= Info.ObjectCount;                       // +0x28
    }
    return NULL;
}
```

`L->[0x74]` is a `TArray<UObject*>` **parallel to `ExportMap`, indexed by export
table position** — the miss path proves it: `ULinkerLoad::CreateExport`
(`FUN_10D3C380`) computes `&ExportMap[Index]` as `Index*0x70 + Linker->[0xC4]`.
So the local index a flat net ref decodes to is an **`ExportMap` position**, not
the serialized `UObject::NetIndex` field.

> **The m4 step-7b/7n blocker, found here.** `ObjectToIndex` (write, above) emits
> `ObjectBase + Obj->NetIndex`; `IndexToObject` (read) wants
> `ObjectBase + Obj's ExportMap position`. For 9 of the 11 shipped script
> packages those are equal, so it never mattered — but **`Engine` permutes
> them**: `Default__GameReplicationInfo` has serialized `NetIndex = 5326` and
> **`ExportMap` position `5342`** (`--packages`: `NetIndex != exp`, Δ +16;
> `Default__PlayerReplicationInfo` likewise, 9421 vs 9437). Our server has been
> putting `1360 + 5326 = 6686` on the wire; the client resolves
> `Engine.ExportMap[5326]` — the export 16 slots before the GRI CDO, not a
> `GameReplicationInfo` — `Cast<AActor>` fails, and `UActorChannel::ReceivedBunch`
> sets `Channel->Flags |= 8` (Broken) and returns with no NAK, no protest. Every
> later bunch on that channel is then dropped by the `Flags & 0x18` gate at
> function entry. That is byte-for-byte 7b / 7m / 7n(1).
>
> **Fix:** the flat local net index must be the object's **export-table index**
> (`UExportTableItem.Index`, 0-based), not `UObject::NetIndex`. Correct for all
> 11 packages (identical for the 9; +16 correction for the Engine CDOs).
> `ScriptPackageSet.GetExportTableIndex` added; `ObjectToIndex` / `GetCdoIndex` /
> `ArenaActors` still to switch over.
>
> **Rule-4 loose end — CLOSED (m4 step 7n(6), 2026-09-10).** An independent
> byte parser (`scratchpad/parse_u.py` method; no UELib fork) confirms the +16 is
> **real, in the shipped file**: `Engine.u` export slot `5342` is
> `Default__GameReplicationInfo`, and that object's serialized body begins with
> `NetIndex = 5326` (its first `int32` — v407 `UObject::Serialize` writes
> `NetIndex` first for a stackless object). `Default__PlayerReplicationInfo`:
> slot `9437`, body `NetIndex 9421` — same Δ +16. The parser also reproduces
> every package's `--packages` `ObjectCount` / `ObjectBase` exactly (Core 1360,
> Engine base 1360 count 14059, … total 73558) and all 11 post-GUID dwords match
> the `USES` capture. So the fork's `PackageList` numeric build and both
> candidate flat indices (6686, 6702) are correctly computed — and both have
> failed on the wire. The block is not the index value.

### Post-resolution gates in `SerializeObject`  `CONFIRMED` (m4 steps 7n(3), 7n(5))

`UPackageMapLevel::SerializeObject` read path (`FUN_1098CDB0`) does more than
`IndexToObject`. After the index resolves it applies two gates, either of which
nulls the ref (→ `Cast<AActor>` → `Channel->Flags |= 8`, silent). **7n(5) (full
disassembly, `decomp-7n6*`) rewrote gate 1 — it is a no-op for a script-package
CDO, so it is NOT the m4 blocker:**

1. **Containing-level membership** — *not* package membership, and it only fires
   for an object that has a `ULevel` in its `Outer` chain.
   - Loop `cur = *Obj`; `cur = cur->Outer` until `cur IsA ULevel` (helper
     `FUN_1091E900`, lazy `ULevel::StaticClass` `FUN_109B0A50`). **If `cur`
     reaches `NULL` first → PASS, list never consulted** (`0x1098CE94`).
   - `objLevel` found → PASS iff `objLevel == GWorld->CurrentLevel`
     (`GWorld+0x50`), else look it up in
     `GWorld->CurrentLevel->Actors(0)` = the `AWorldInfo` actor:
     `StreamingLevels` (`TArray<ULevelStreaming*>`, base `AWorldInfo+0x2D0`,
     count `+0x2D4`), matched on `elem->LoadedLevel` (`ULevelStreaming+0x44`, a
     `ULevel*`) `== objLevel`, accepted iff `elem+0x60 & 1` (`bIsVisible`). No
     match / flag clear → `*Obj = NULL`.
   - So `[level+0x2D0]` is the **streaming-sublevel list** (`.umap` sublevels
     only; writers: serialized baseline, `UpdateLevelStreaming` `FUN_10918AB0`,
     `CommitMapChange` `FUN_10A44120`). A script package (`Engine`, the GRI CDO's
     outer) is never in it — **but does not need to be**:
     `Default__GameReplicationInfo`'s chain is `→ Engine (UPackage) → NULL`, no
     `ULevel`, so it takes the fall-through PASS. Write-side mirror `FUN_1096FAE0`
     has the same no-`ULevel` fast-path (its list check, only for level objects,
     is against `Connection->[0x4F34]` = the `USES`/`HAVE` `PackageList`).
2. **`IsA(Class)`.** Walk `Object->Class` super-chain for the `Class` the caller
   passed. The bare `FInBunch::operator<<(UObject*&)` (`FUN_10C316F0`) passes
   `Class = UObject::StaticClass` (`DAT_1160DCB0`), so for the channel-open ref
   this gate is a **no-op** — every object is a `UObject`.

**⇒ RESOLVED by the x32dbg run (m4 step 7n(7), 2026-09-10).** Live breakpoints
through `FUN_1098CDB0` on the retail client, on the actual GRI channel-open ref
(`[esp+0x14] = 0x1A2E` = flat `6702`):

- `IndexToObject(6702)` returns the **correct** object — export slot 5342 =
  `Default__GameReplicationInfo`, `Class` = the slot-5341 `GameReplicationInfo`
  `UClass`. The client's runtime `NetIndex` for that CDO is **5342** (the export
  position), not the 5326 serialized in the `.u` body: the linker renumbers to
  export order on load, which is why flat `6702` resolves and `6686` did not.
  The 7n(3) fix was right.
- `GWorld` is set (`0x13C91090`).
- Gate 1 (level membership): fall-through PASS, exactly as 7n(5) predicted
  (`CDO → Engine (UPackage) → NULL`, no `ULevel` in the chain).
- Gate 2 (`IsA`): PASS — caller is the bare `FInBunch::operator<<(UObject*&)`
  (`FUN_10C316F0`, return addr `0x10C31733`), so `Class = UObject::StaticClass`.
- Function reaches its shared epilogue `0x1098D1AD` with `*Obj` intact.

**`UPackageMapLevel::SerializeObject` is fully exonerated.** The m4 blocker is
**downstream** — `SerializeNewActor` inside `UActorChannel::ReceivedBunch`
(`0x10B3E0F0`) receives the correct archetype and then silently drops the actor
(no spawn / NAK / minidump). Next RE target is that function's post-ref path
(`SpawnActor` + its NULL branch; the channel-open bunch fields after the ref).
See `research/phase3/README.md` 7n(7). x32dbg walkthrough that got here:
`docs/FOR-JAMES.md` §12.

Channel-ref form (`bIsChannelRef == 1`): `SerializeInt(ChIndex, 0x3FF)`;
`ChIndex == 0` → NULL; else require `Connection->Channels[ChIndex]` present,
`ChType == 2` (`CHTYPE_Actor`), and `!(Channel->Flags & 2)`.

### The control-channel side of it  `PROBABLE`

Full verb vocabulary, recovered as UTF-16 literals from `Fury.exe` (VAs given):

| direction | verb |
|---|---|
| C→S | `HELLO P=%i REVISION=0 MINVER=%i VER=%i` `0x113F5378` |
| S→C | `CHALLENGE VER=%i CHALLENGE=%i STATS=%i` `0x11394030` |
| S→C | `UPGRADE MINVER=%i VER=%i` `0x11393FFC` |
| C→S | `NETSPEED %i` `0x113F575C` |
| C→S | `LOGIN RESPONSE=%i URL=%s` `0x113F5774` |
| **S→C** | **`USES VERSIONID=%s PKG=%s FLAGS=%i SIZE=%i GEN=%i BASEPKG=%s`** `0x113A7A00` |
| **C→S** | **`HAVE VERSIONID=%s GEN=%i`** `0x113F5444` / **`HAVE GUID=%s GEN=%i`** `0x11393E84` |
| S→C | `UNLOAD VERSIONID=%s` `0x113A7B48`, `ABORT VersionID=%s` `0x11393F9C`, `SKIP` `0x113940E0` |
| C→S | `CRC File=%s Checksum=%d` `0x113F53C8`; S→C `CRCFAILED` `0x11393F54` |
| S→C | `WELCOME LEVEL=%s %s` `0x11393DEC` / `WELCOME LEVEL=%s` `0x11393E14` |
| C→S | `JOIN` `0x11394188`, `JOINSPLIT` `0x11394194` |
| both | `FAILURE %s` `0x11394158` |

So the package list is negotiated by the classic UE2.5 `USES` / `HAVE` exchange
(Fury renamed the key `GUID=` → `VERSIONID=` on the client side; both format
strings are present). `HAVE` is emitted per-package by `FUN_1091A8D0`, which
loads the package by GUID and reports
`GEN = Linker->Summary.Generations.Num()` as `LocalGeneration`.

**RESOLVED 2026-09-10 (m4 step 7f) — the client's `PackageList` is `USES`-only.**
A *connecting* client self-seeds it with **nothing**: `UPackageMap` ctor
(`FUN_10972C80`) empty-inits the `TArray` at `+0x3C`; `UNetPendingLevel::
UNetPendingLevel` (`FUN_10B40C00`) calls `PackageMap->Compute()`
(`UPackageMapLevel::vftable+0x120`) on that empty list *before* sending `HELLO`;
the only writer is the `USES` handler's `PackageMap->AddPackage(&info)`
(`vtable+0x12C` = decimal 300), reached only when the named package is already
loaded **and** its `{GEN, guid}` match the re-opened linker (`FUN_1091FFE0`, a
strict 5-dword compare), else `error USES` → disconnect. So with no `USES` (m3,
7b) `PackageList` stays empty and **every flat net-index object ref — including
the §1 channel-open archetype ref — resolves to NULL client-side.** That is the
whole of the 7b "ACKed, no spawn" result. There is no `USES`-free path: a
CDO/archetype ref is always `ObjectToIndex` (flat net index), never the
channel-ref form (that is dynamic-actors-with-a-channel only). ⇒ m4 **must** get
a `USES`/`HAVE` exchange accepted; the blocker is now definitively the 7c/7d/7e
`USES` validation failure, not net-index ordering. The client's 11 `CRC File=`
lines come from a *separate* config array (`&DAT_11634A0C`), not `PackageList`.

> **Probed 2026-09-10 (m4 steps 7b / 7c / 7d):**
> - **7b** — actor-channel-open bunches with a flat net-index archetype ref
>   (`--actors GRI`, `GRI,PRI,PC`) are ACKed at the packet layer but produce
>   **no spawn / no behaviour change**. Consistent with the net-index ref not
>   resolving client-side (client's self-seeded `PackageList` order ≠ ours).
> - **7c** — emitting 11 `USES VERSIONID=… PKG=… FLAGS=… SIZE=… GEN=… BASEPKG=…`
>   lines **between `LOGIN` and `WELCOME`** made the client abort with the raw
>   `USES` line as the disconnect reason. *7c read this as "`USES` not accepted
>   at that point" — 7d shows that was wrong.*
> - **7e** — swept the `USES` payload's contested fields live, one at a time:
>   `BASEPKG` mode (`self` / `empty` / **omitted**), `GEN=` value (`2` / `1`),
>   guid key (`VERSIONID=` / `GUID=`). **All four refuted** — every variant gives
>   the identical `error USES <line>` disconnect on the first (`Core`) line, same
>   as 7c. RE side-finding: the connecting-client parser `FUN_1096F730` writes
>   `BASEPKG=` onto struct dwords that alias guid dwords 1–2, so any parseable
>   `BASEPKG=` token corrupts the client's own guid compare — real hazard, now
>   the default is **no `BASEPKG=` token at all** — but not the blocker (omit
>   fails too). The rejection is upstream of the guid+gen values settable from
>   text; the remaining causes (`FUN_10D2C4E0` re-open returning 0,
>   `FUN_10D16610` guid-string parse, a non-guid dword in the 5-dword compare)
>   are indistinguishable client-side and need a debugger. **`ScriptPackageSet.DefaultOrder`
>   already matches the client's m3 `CRC File=` order**, so the 7b "no spawn" is
>   more likely the client's self-seeded `PackageList` carrying extra entries
>   that shift every `ObjectBase` — RE that seed (near `UPackageMap::Compute`
>   `0x10D7EE80`) rather than chase `USES`. Details: `research/phase3/README.md`
>   7e entry.
> - **7d (RE)** — `USES` **is** accepted in that slot. The connecting client's
>   `UControlChannel::ReceivedText` (`FUN_10B40E50`, `UPendingLevel` half)
>   handles `UPGRADE / USES / UNLOAD / FAILURE / FAILCODE / USERFLAG / CHALLENGE
>   / WELCOME`. Its `USES` case parses `VERSIONID / PKG / SIZE / GEN / BASEPKG`
>   (**`FLAGS` is not parsed**), and for an already-loaded package re-opens the
>   local linker and compares **GUID + a generation dword** (`FUN_1091FFE0`);
>   match → replies `HAVE VERSIONID=<guid> GEN=<Generations.Num()>` and registers
>   the package in `PackageList`; **mismatch or re-open failure →
>   `snwprintf("error USES %s", line)` → disconnect** (the 7c surface). Second
>   handler `FUN_1091ACA0` (in-game `ReceivedText`, mode-gated) has the same
>   `USES` case, replying `HAVE GUID=<guid> GEN=<n>` via `FUN_1091A8D0`. Server
>   emitter `FUN_1096F840` (one line/package over `PackageMap->PackageList`) is a
>   callee of the `WELCOME` emitter `FUN_1091A7D0` → `USES ×N` then `WELCOME` is
>   the right order. Our emitted `Core` `VERSIONID` (≡ `FGuid::String`) and
>   `GEN=2` both byte-match `Core.u` — the rejected field is elsewhere in the
>   validated set (probe order: `BASEPKG=empty`; linker re-open by `PKG=` name;
>   a generation sub-field). Details: `research/phase3/README.md` 7d entry +
>   `function-map.md`. Evidence: `captures/m4-uses-gri/NOTES.md`.

**RESOLVED 2026-09-10 (m4 step 7g) — `VERSIONID` is a 5-dword / 40-hex value and
the client silently drops any that is not exactly 40 chars.** RE of the client's
`USES` line parser (`FUN_1096F730`) and its `VERSIONID=` field parser
(`FUN_10D30D80`), plus the emitter `FGuid::String` (`FUN_1091FFA0`), confirmed
by disassembly (`C:\FuryTest\tools\listing-7g*.txt`, regen with
`re/scripts/GhidraListing.java`):

- **`VERSIONID` = five uint32, rendered `"%08X%08X%08X%08X%08X"`** (format string
  `0x11394330`, used by `FUN_1091FFA0` ← `FUN_1091FF70` ← both the server emitter
  `FUN_1096F840` and the client `HAVE` responders). Server source is
  `FPackageInfo + 0x0C` (5 dwords, so Fury's `FPackageInfo` GUID slot is
  **20 bytes**, not 16); client compare target is `ULinkerLoad + 0x74`
  (`FUN_10D2C4E0` / `FUN_1091FFE0`). **7l:** the 5-dword layout is
  `{ Guid.A, Guid.B, Guid.C, Guid.D, post-GUID dword }` — **no leading dword**
  (7g's "`PackageVersion` d0" reading is superseded; see the 7l block below).
- **The parser hard-gates on length.** `FUN_10D30D80(line, key="VERSIONID=")`
  (called first, before `GEN=`/`SIZE=`/`FLAGS=`/`PKG=`) pulls the value string,
  then `CMP EAX,0x28` — **strlen must be exactly 40** — else it skips the parse
  and leaves all five dest dwords at their `XOR EBX,EBX` zero-init. On a
  40-char hit it slices `[0..8) [8..16) [16..24) [24..32) [32..40)` and
  `wcstoul(...,16)` each into `dest[0..4]`.
- **Our server sends 32 chars.** `ScriptPackageSet` sets
  `guid = pkg.Summary.Guid.ToString()` — the 16-byte `FGuid` only. That is 32
  hex, fails the `== 40` gate, so the client parses `VERSIONID` as
  `{0,0,0,0,0}`, `FUN_1091FFE0` reports mismatch, and the `USES` arm does
  `_snwprintf("error USES %s", line)` → disconnect.
- **This is the whole of 7b/7c/7d/7e.** Every 7e permutation (`GEN=`, key
  spelling, `BASEPKG=` mode) left `VERSIONID` at 32 chars, so all four produced
  the *identical* `error USES` — exactly the observed signature. `BASEPKG=`
  aliasing (7e side-finding) is a real but secondary hazard.
- `FUN_10D16610` (7f's "guid-string parser" guess) is **not** the guid parser —
  it is a generic `parse one base-10 int after a key`; `FUN_1096F730` uses it for
  the `FLAGS=` field (into struct `[0x34]`), which is otherwise `%i`.
- ~~**Still `OPEN` (rule 4):** d0's exact value.~~ — see the 7l correction below.

**RESOLVED 2026-09-10 (m4 step 7l) — there is no leading `d0`; the 5 dwords are
`{ FGuid.A, FGuid.B, FGuid.C, FGuid.D, <the uint32 straight after the 16-byte
GUID in the .u> }`.** 7h/7i/7k swept a *prefix* dword (`0x00240197`, `0x79BE8EC9`,
`0`, and 7k's `FGuid.A^B^C^D` fold) — all live-refuted, identically, because a
prefix shifts `FGuid.A` off the word-0 slot the client compares.

Register-level RE (`listing-7l.txt`, `decomp-7l/`): `FUN_10D38590`'s GUID block
branches on `LicenseeVersion` (`CMP word ptr [EDI+2], 0x18`). The 7k XOR fold is
the **`< 0x18` legacy branch**. Core — and all 11 shipped packages —
are LicenseeVersion `0x24`, taking the **`>= 0x18` modern branch**:
`FUN_10D401C0(archive, &Summary[0x34])` reads **five** raw dwords into
`Summary[0x34..0x47]`, then one more 4-byte read takes the generation count.
`Summary` is at `linker+0x40` (confirmed via `FUN_10D39A90`), so the identity
blob `linker[0x74..0x84]` compared by `FUN_10D2C4E0` **and** `FUN_1091FFE0` (and
echoed by the `HAVE` builder `FUN_1091FF70(linker+0x74)`) is
`{ Guid.A, Guid.B, Guid.C, Guid.D, Summary[0x44] }`, and `Summary[0x44]` = the
dword the `.u` stores right after the GUID = the **Fury post-GUID field**
(`Core 0x79BE8EC9`, `GOGame 0x78605B61` — the D003 / Phase-2 B-spike value the
fork already reads).

⇒ **`VERSIONID` = the 32-hex `FGuid::String` with the 8-hex post-GUID dword
appended** (`"%08X"×5` of `{A,B,C,D,postGuid}`). Server:
`PackageNegotiation.D0Mode.TrailerPostGuid` (the default) →
`FormatVersionId = "{Guid32}{D0PostGuid:X8}"`. Prefix modes kept as refuted
probe knobs. Live-confirm is step 7m.

### `SerializeName`  `PROBABLE`

`UPackageMap::SerializeName` = `UPackageMap::vftable+0x11C` = `FUN_10D7E890`
(263 bytes, **not** the assert stub the recon labelled it). Not decoded in
detail — no m4 property uses an `FName` on the initial bunches. Flagged so the
next pass knows where it is.

---

## 5. ACK history — **there is none in this build**  `CONFIRMED`

`UNetConnection::ReceivedPacket` (`FUN_10970610`, VA `0x10970610`) reads:

```
  PacketId   Int(16384)                       // MAX_PACKETID
  repeat while !Reader.AtEnd() && State != USOCK_Closed:
      IsAck  Bits(1)
      IF IsAck:  AckPacketId  Int(16384)      // <- and NOTHING else
      ELSE:      <bunch header, §6> + payload
```

The ACK record is one bit plus one ranged int. **No history run, no length
field, no bitfield.** NAKs are inferred purely from *gaps*:

```c
Full = MakeRelative(AckPacketId, OutAckPacketId, 16384);
while (++OutAckPacketId < Full) { ReceivedNak(OutAckPacketId); Driver->OutPacketsLost++; }
OutAckPacketId = Full;
```

`ReceivedNak` (`FUN_109705C0`) walks every open channel calling
`UChannel::ReceivedNak(PacketId)` (`UChannel::vftable+0x120`). Then the ack
sweep marks each outstanding `FOutBunch` on every channel whose `PacketId`
matches as received, sets `Channel->OpenAcked` when the acked bunch was the open
bunch, and calls `UChannel::ReceivedAcks()`.

This **confirms milestone 3's conclusion** and closes the "`100…` tail" question
for good: those bits are the end-of-packet terminator plus zero padding, not an
ack history. Validated by re-decoding every `rx_*.bin` in
`captures/m3-welcome/` with the corrected parser — all 4 meaningful packets
decode exactly, with no residue before the terminator bit.

**Keepalive = a record-less packet**  `CONFIRMED` (m4 7o(9)). `PacketId` then
the terminator, nothing else: the record loop above runs zero times. It is the
client's own form (a 7o(8) datagram, `E7 40` = PacketId 231 + terminator;
`rx_*.bin` are gitignored, so the bytes live here), sent every `KeepAliveTime=0.2` s while it has nothing else to say
(`Engine/Config/BaseEngine.ini:194`). The client **acks each of ours** like any
other packet, and without them it drops the link `ConnectionTimeout=45.0` s
after our last packet (`:191`). Server: `NetConnection.BuildKeepAlivePacket`.

**What m4 still has to build** (not a wire-format question, a bookkeeping one):
a per-channel `OutRec` list of unacked reliable `FOutBunch`es, resend on NAK,
and consumption of the client's `AckPacketId` stream. `UChannel::SendBunch`
(`FUN_10B3CAD0`) shows the reference bookkeeping.

---

## 6. Bonus — bunch header from the read side  `CONFIRMED`, and **our m2 layout was wrong in one field**

`FUN_10970610`, the per-bunch branch. Actual layout:

```
  IsAck          Bits(1)  = 0
  bControl       Bits(1)                       // = bOpen | bClose
    IF bControl: bOpen  Bits(1)
                 bClose Bits(1)
  bReliable      Bits(1)
  ChIndex        Int(1023)                     // MAX_CHANNELS = 1023, NOT 1024
  IF bReliable:  ChSequence Int(1024)          // then MakeRelative vs InReliable[ChIndex]
  IF bReliable || bOpen:
                 ChType     Int(8)             // <-- THIS is the 3 bits we called
                                               //     "bHasPackageMap + 2 reserved"
  BunchDataBits  Int(Connection->MaxPacket * 8)   // MaxPacket = 512 -> Int(4096)
  payload        BunchDataBits bits
--- end of packet ---
  terminator     Bits(1) = 1, then zero-pad to the byte
```

### The correction that matters

`server/src/Fury.Net/ControlChannel.cs` writes `bHasPackageMap = 1` followed by
two reserved zero bits. That is `Int(1, 8)` LSB-first = `1,0,0` — i.e. it has
been sending **`ChType = 1 = CHTYPE_Control`** all along. It worked by accident,
and it is correct only for channel 0.

**For milestone 4 the actor channel must send `ChType = CHTYPE_Actor = 2`**
(`Int(2, 8)` = bits `0,1,0`). Channel types, from `UPackageMapLevel::SerializeObject`'s
`ChType == 2` test and the standard UE enum: `0` None, `1` Control, `2` Actor,
`3` File, `4` Voice; the reader rejects anything it cannot construct with
`trying to create channel of unknown type %d`.

Two smaller corrections:
- `ChIndex` max is **1023**, not 1024. Identical bits for any value < 511, so the
  captures could not distinguish them; fix it anyway.
- `ChType` is **conditional** (`bReliable || bOpen`). All our bunches so far were
  reliable, so it was always present.

### No partial bunches  `CONFIRMED`

There is **no `bPartial` / `bPartialInitial` / `bPartialFinal`** bit in this
build, and `UChannel::SendBunch` does no fragmentation. `FOutBunch`'s constructor
(`FUN_10C31790`) caps the writer at **`Connection->MaxPacket * 8 - 81` bits**
(≈ 4015 bits ≈ 501 bytes) and `SendBunch` bails to
`UChannel::SendBunch> [ChIndex %d] closing connection` if the bunch overflowed.
`SendBunch(Bunch, Merge=TRUE)` can *append* a bunch to the connection's pending
one when
`((Bunch.Pos+7)>>3) + 9 + ((Pending.Pos+7)>>3) <= MaxPacket` (9 bytes of header
reserve) — that is a merge, not a fragmentation.

> **m4 constraint:** the whole initial actor bunch — open record + every
> property — must fit in ~500 bytes. `GOPlayerReplicationInfo` has ~40 replicated
> properties; it will need splitting across several bunches (which is fine —
> handles are self-describing, so a property block can stop and resume in the
> next bunch).

### RPC (replicated function) bunches  `PROBABLE`

Same channel, same handle space. `ReceivedBunch`'s alternate branch (taken when
`GetFromIndex` returns a `UFunction`, cast flag `0x80000`):

```
  Handle    Int(ClassCache->GetMaxIndex())      // the UFunction's FieldNetIndex
  for each parameter property ((PropertyFlags & 0x480) == 0x80), Children order:
      IF PackageMap->SupportsObject(param):         // vftable+0x114
          IF param is not a UBoolProperty:          // cast flag 0x20000
              bSent  Bits(1)                        // 0 -> param left zeroed
          IF bool, or bSent:
              for each of its ArrayDim elements:
                  <value, per §2.2>
```

(Parameter block `CONFIRMED` m4 7o(10), see the note at the end of this section.)

The function is resolved **by name** from the cache entry — the name is not on
the wire. The receiver allocates `Function->ParmsSize` (`UFunction+0x9E`, a WORD),
fills it, and calls `Actor->ProcessEvent`. This is the path `ClientRestart`,
`ClientSetHUD` and `ServerMove` ride on (m4d / the D005 payoff test).

> **m4 step 7o(6), 2026-09-11: the outbound (server→client) half is now built
> and live-tested** — `Fury.Packages.ActorReplicator.BuildFunctionCallBunch`,
> reliable non-open continuation bunch, `Handle Int(GetMaxIndex())` + parameter
> values, no element byte. A real `ClientRestart(Pawn)` sent this way was
> **delivered and acked by the retail client** (`research/phase3/README.md`
> 7o(6) — the client's own ACK list covers the packet within two round trips).
> Transport delivery is `CONFIRMED`; whether the receiver's `ProcessEvent`
> dispatch and parameter fill happen exactly as described above is still
> `PROBABLE` — the call produced no observable gameplay change (load screen,
> `ReplicateActor`) to confirm against, only a new, distinct, and unexplained
> reliable reply from the client on the same handle. See 7o(6) for the open
> question that leaves.
>
> **m4 step 7o(7), 2026-09-11: `UObject::ProcessEvent` itself RE'd and
> confirmed — `0x10D71F40`** (via `UObject::vftable @ 0x1141BC1C` slot
> `+0xE8`; decompile shape matches: `FunctionFlags` gate at `+0x8C` testing
> `0x20000402`, `ParmsSize` `memcpy` at `+0x9E`, native-fn-pointer call
> through `+0xA8`). `ReceivedBunch`'s RPC-branch call site is `0x10B3E84E`
> (`CALL EDX`, thiscall `this`=Actor in `ECX`, `Function`/`Parms`/`Result`
> pushed right to left). The handle→`UFunction*` resolver called just before
> it, `FUN_10d28930(Actor, NameIndex, NameNumber, 0)`, takes what read as
> `FName{Index,Number}` args — consistent with (not yet proof of) this
> section's "resolved by name from the cache entry" line above; its own
> internals are unRE'd, flagged not guessed at. A live hook at `0x10D71F40`
> was built (`research/phase3/re/frida/processevent-probe.js`) but hasn't
> yet caught the exchange in a real run — see `research/phase3/README.md`
> 7o(7) for why (an unrelated ~45s client link-dead ceiling cut both attempts
> off first).
>
> **m4 step 7o(8), 2026-09-11: dispatch `CONFIRMED` live.** With the handle
> order fixed (§2.1's 7o(8) block), `ClientRestart(Pawn)` sent at handle 67
> runs `ClientRestart` through `ProcessEvent` on the client (ParmsSize 4),
> followed by `EndState`/`BeginState`, and the Pawn becomes the view target.
> The 7o(7) note above was also a miscount: the RPC was reached in every run.
> Runtime name table for reading these: GNames `TArray<FNameEntry*>` at
> `0x116227A0`, UTF-16 name at `FNameEntry+0x10`
> (`research/phase3/README.md` 7o(8)).
>
> **m4 step 7o(9): a bool param is its bare bit, no presence bit.**
> `GOAvatar.OnSendDataToClientComplete(bool)` sent as `Handle` + one `0` bit
> dispatches on the client (handle 93, ParmsSize 4) and its body runs. Static
> array params (`int entry[64]`) are still untested on the wire.
>
> **m4 step 7o(10), 2026-09-11: every non-bool param has a presence bit.
> `CONFIRMED`, static + live.** Static: `ReceivedBunch` (`FUN_10B3E0F0`) RPC
> branch, param loop just before the `ProcessEvent` call: `SupportsObject`
> (`+0x114`, `function-map.md`), then if the param's class lacks cast flag
> `0x20000` (`UBoolProperty`; `UProperty` is `0x8000`, `UFunction` `0x80000`,
> the stock UE3 layout) it calls `FUN_10D914D0` = `ReadBit()` (one-bit
> serialize via the archive vfunc `+8`) and skips the param on 0. The
> `ArrayDim` loop sits **inside** that test: one bit per param, not per
> element. Parms come from `FUN_10B40450` (GMem alloc + `memset 0`), so an
> unsent param is 0. Live: `ClientNotificationOfAvailableCacheEntries(true, 1,
> entry[64])` without presence bits logged `> 0 [0]` on the client (the byte's
> first bit was eaten as its presence bit); with them it logged `> 1 [0]`
> (`research/phase3/README.md` 7o(10)). **Consequence for 7o(6)-7o(9):**
> `ClientRestart(Pawn)` went out with no presence bit, so the client took our
> `bIsChannelRef=1` as the presence bit and read the ref one bit late; `PROBABLE`
> it arrived as NULL (`PlayerController.uc:2309` → `WaitingForPawn`, which 7o(9)
> saw). Fixed in `ActorReplicator.BuildFunctionCallBunch`; no `WaitingForPawn`
> transition in the 7o(10) runs.

---

## What this means for the milestone-4 build

Concrete work for `Fury.Net`, in dependency order:

1. **Fix the bunch header writer** (`ControlChannel.cs` → generalise into a
   `Bunch` type): replace `bHasPackageMap + 2 reserved` with
   `ChType Int(8)` emitted only when `bReliable || bOpen`; `ChIndex` max → 1023;
   add `BunchDataBits` max = `MaxPacket*8` from the connection, and enforce the
   `MaxPacket*8 - 81` payload cap. **Zero behaviour change on channel 0** —
   `--selftest` must still round-trip the client's `HELLO` byte-exact.
   **DONE 2026-09-08** — `server/src/Fury.Net/Bunch.cs` (`ChannelType` +
   `OutBunch`); `--selftest` byte-exact, `--replay` clean over m2+m3. Log:
   `research/phase3/README.md`.
2. **Reliable-delivery bookkeeping**: per-channel `OutReliable` sequence,
   an `OutRec` list of unacked bunches keyed by the `PacketId` `SendRawBunch`
   returned, ack sweep + gap-derived NAK resend. (§5 is the whole spec; there is
   no ack history to parse.)
3. **The package map.** Build `PackageList` (order + `ObjectCount` from each
   package's `Generations[gen-1].NetObjectCount`) and a `NetIndex → object`
   table per package, using the UELib fork. Implement
   `ObjectToIndex`/`IndexToObject` and the `SerializeObject` bit layout (§4).
   Decide the `USES`/`HAVE` question empirically (the `OPEN` item in §4).
4. **`FClassNetCache` equivalent**: for each class we replicate, reconstruct
   `NetFields` order from the package, assign `FieldNetIndex` root-first, and
   expose `GetMaxIndex()`. (§2.1.) **DONE 2026-09-08** —
   `server/src/Fury.Packages/ClassNetCache.cs` + `ScriptPackageSet.GetClassNetCache`;
   `--classcache` prints the handle tables and cross-checks 14 classes against the
   decompiled `replication{}` blocks (all clean). Log: `research/phase3/README.md`.
5. **The value serializers** (§2.2) — bool bit, byte/enum with the right width,
   int/float 4 bytes, object ref via the package map, compressed vector/rotator,
   recursive struct, FString. Dynamic arrays: write nothing. **DONE 2026-09-10** —
   `server/src/Fury.Net/ValueSerializer.cs` (+ `BitReader.ReadFString` ANSI →
   Latin-1); `--selftest` `ValueSerializerSelfTest` round-trips every form and
   asserts the pinned bit widths. Log: `research/phase3/README.md`.
6. **`ReplicateActor` equivalent**: open record (§1), then handle+element+value
   per changed property, honouring `bNetInitial`/`bNetOwner`/`bNetDirty`. We do
   **not** need to run UnrealScript to evaluate conditions — the `replication{}`
   blocks are already decompiled and can be hand-transcribed as C# predicates for
   the four classes m4 needs (§2.3). That is legal, ours, and far cheaper than a
   bytecode VM. **DONE 2026-09-10** — `server/src/Fury.Net/RepValue.cs`
   (typed value + `Write`), `RepContext.cs`, `ReplicationConditions.cs` (the
   decompiled blocks transcribed: `Actor`, `Controller`, `PlayerController`,
   `Pawn`, `GameReplicationInfo`, `PlayerReplicationInfo`,
   `GOPlayerReplicationInfo`, the 3 GO PC subclasses, `GOPawn`, `GOAvatar`,
   `GOCombatAvatar`), and `server/src/Fury.Packages/ActorReplicator.cs`
   (`ReplicatedActor` → open record + `(handle, element?, value)*` items, packed
   into reliable `ChType=Actor` bunches, split at `MaxPayloadBits`, first bunch
   `bOpen`). `--selftest` `ActorReplicatorSelfTest` (open-record round-trip,
   condition gating both polarities, static-array element byte, no-partial
   split); `--replicate` diagnostic drives it off the real script. Log:
   `research/phase3/README.md`. `ChSequence` is left 0 for
   `NetConnection.SendBunch` to assign (step 7).
7. **Ordering**, forced by §4: an actor reference to a dynamic actor is a channel
   index, so open channels in the order **GRI → PRI → PlayerController → Pawn**,
   and only set `PlayerController.PlayerReplicationInfo` / `Pawn.Controller`
   once the referenced channel exists and has been acked (`OpenAcked` gates the
   "resolvable" return of `SerializeObject`).

## Faithful vs shortcut route

**Recommendation: shortcut route — a non-`GOCombatGame` `GOGameInfo` subclass —
with a fallback to faithful if the client rejects the game class.**

Reasoning, now that the wire format is known: none of the five unknowns turned
out to depend on the reservation / `GODBAccess` / disconnected-controller
machinery at all. The client's requirements are purely wire-level (a correct
package-map index space, a correct handle space, a channel per actor in
dependency order) and none of that gets easier on the faithful path — while the
faithful path additionally costs a `GORealmMasterLink` persona stub, a
`GOBulkDataManager` no-op, the 12-command `LoadAvatarDBData` stand-in, and
server-side `FindPlayerStart` coordinates parsed out of `EL1_Mortem.fmap`. The
one thing the faithful path buys — a `GOCombatAvatar` spawned server-side on a
real player start — is precisely the thing §1 shows we can also get by simply
choosing the archetype we put in the open record and a `Location` we pick
ourselves. The Phase-3 bar is "I can move", and the shortcut reaches it with
strictly less native surface to fake.

The residual risk stays what the plan already flagged: whether a non-combat
`GAME=` class is accepted with a combat map. That is a one-run probe now
(WELCOME with a different class, watch for `OnMapChangeStart` + `JOIN`), and if
it fails we fall back to `GOCombatGameEL1` — which m3 already proved the client
accepts — and pay for the reservation slot. Nothing in this decode makes that
fallback more expensive than it was.
