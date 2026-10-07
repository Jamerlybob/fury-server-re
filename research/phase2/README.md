# Phase 2 — decompile & catalogue: raw findings

Rebuilding a UELib fork that can read Fury's `.u` files, then decompiling them.
Toolchain decision: `docs/decisions/D003-decompiler-toolchain.md`.

Working tree for the tools (not committed, rebuild from here + the patch):

```
C:\FuryTest\tools\Unreal-Library\   EliotVU/Unreal-Library @ dab9a3b (develop, 2026-09-08), + our patch
C:\FuryTest\tools\UE-Explorer\      EliotVU/UE-Explorer @ 9ef6670 (master) — GUI, not yet wired up
```

The patch that turns stock UELib into a Fury-aware build:
`research/phase2/uelib-fury-build35256.patch` (apply in the UELib clone with
`git apply`). 8 files.

Rebuild gotchas: kill any stale `Eliot.UELib.CLI.exe` (`taskkill //F //IM ...`)
before each rebuild; pass `obj batch` outDir as `C:/...`, not `/c/...` (Git-Bash
rewrites the latter to `C:\c\...`).

## Open backlog (not blocking Phase 3, carried forward)

Loose ends from Phase 2. None sit on the critical path to a rebuilt arena server.

- **`FPropertyTag` `defaultproperties` size delta** — ~68 classes (~3%, all
  particle/sound/UI) emit a truncated `defaultproperties` block only. Headers,
  vars and all function bodies still emit. `UEnum.FormatNames` NRE on whole-class
  decompile is likely the same root.
- **FuryUI delegate-property lookup** — 2 classes.
- ~~**`GODynamicPlayerController`** — 17 server `if(false)` branches~~ — **read
  2026-09-08**, `server-classes-backlog.md` §1.
- ~~**`GODBAccess_ARE` / `_ABI` / `_GUI` / `_CLI` stored procs**~~ — **enumerated
  2026-09-08**, `server-classes-backlog.md` §3. GUI/CLI empty; ABI/ARE have
  `REQUEST`/`RETRIEVE` param shapes but no callers, so proc-name strings aren't
  recoverable from script.
- ~~**`GOGameInfoWorkThread` / `GOGameGroups` / `GOGameRoleManager`**~~ — **read
  2026-09-08**, `server-classes-backlog.md` §2.
- **`CMN_Fonts`** — struct field order vs schema order unresolved (0-row table,
  low stakes).
- **`keyInfo` byte 12** in the GOTXT header — index-key width; not needed to read
  rows.
- **Decompiler caveat** — cross-package `super.` calls render as bare calls, so
  some listings look self-recursive (`GOGameInfo.uc:450` `GOLogin`→`Login`,
  `:577` `GOLogout`→`Logout` are really `super.*`). Keep in mind when reading.

## Session 2026-09-08 (part 5) — backlog sweep: 3 unread server-path areas

No tooling changes; pure read of `research/decompiled/GOGame/`. Cleared three
loose ends before formally closing Phase 2. Full detail:
**`research/phase2/server-classes-backlog.md`**. Pointers updated in
`arena-client-server-split.md` (open questions #3, #4) and the "Open backlog"
list above.

- **`GODynamicPlayerController` — 17 `if(false)` server branches itemised** (§1).
  The class carries the arena player controller's client + server halves in one
  body. Server half is small: 3 `Receive*Notification` bulk RPCs are server
  no-ops (server *sends* `GOBulkDataPacket`, never consumes — combat log, `/who`,
  low-res position feed); rush-movement stop/finish; a cast-in-progress check;
  the `GOTick` per-frame queues + a once/sec warzone-queue refcount sync to the
  realm master; the `NotifyBulkDataChannelBroken → DisconnectClient →
  realmMaster.PlayerManager_OnPlayerLogoutFromArena` teardown; and the CSR/dev
  spectator states (`CSRMode` / `CSRWatchMode`, Phase 5+).
- **`GOGameInfoWorkThread` / `GOGameGroups` / `GOGameRoleManager` read** (§2).
  Work thread = batched per-realm `AVA_ListSkillRanks` fetch feeding
  `GOCombatGame.GetAvatarSkillRanksComplete`. `GOGameGroups` = thin roster-lookup
  actor; real membership state is in `GOGroupTeamInfo` (unread, low priority).
  `GOGameRoleManager` = GOTXT-driven preset-character templates
  (`CMN_GameRole`, `AVA_GameRolePersona*`) → `GOCombatGame.LoadGameType{Abilities,
  BodyData}`; ties to Phase 6 roles/PvE.
- **`GODBAccess_{ARE,ABI,GUI,CLI}` enumerated** (§3). GUI + CLI are empty (no DB
  surface in this build). ABI (`ListAvatarEquipmentAbilities`,
  `ListArenaAbilities`) and ARE (`ListArenaGamePersonas`,
  `SetArenaGamePersonaResults`, `SetArenaGameTeamResults`) have typed
  `REQUEST`/`RETRIEVE` pairs but **no callers** — proc-name strings not
  recoverable from script; param + result-column shapes are (in the doc).

## Session 2026-09-08 (part 4) — GOTXT `.bin` format cracked; all 197 tables dumped

Phase 2 exit items 4 and 5. No decompiler-tool changes; a clean-room decode of
the data tier.

- **`gotxt-format.md`** — the container format, reverse-engineered from hex +
  the decompiled `struct native GOTXT_*` defs (the native serialiser is
  `// Stripped`). 12-byte header (`schemaEnd` / `dataOffset` / `keyCount`), 1-byte
  `keyInfo` + `colCount` + type bytes, a redundant random-access index, then
  rows back-to-back with no padding read to EOF. Six column types in use:
  `01` bool, `02` byte, `08` int32 (often a `CMN_StringTable` id), `0a` float,
  `0b` inline ANSI, `0d` inline UTF-16. **`keyCount` counts primary keys, not
  rows** — 14 tables have a composite key and more leaf rows than `keyCount`.
  One open question logged: `keyInfo` byte 12 (index-key width; not needed to
  read rows).
- **`research/phase2/gotxt-decode.py`** — the decoder + extractor. Validation:
  **all 197 `Export/Client/*.bin` parse consuming exactly to EOF**, every value
  sane. Column names come from binding each `.bin` to its
  `struct native GOTXT_*` by exact type-signature + name similarity (trailing
  `var int PADDING;` dropped as native alignment slack): **191/197** get real
  names, 6 tiny config tables fall back to positional headers.
- **`research/data/`** — 163 structural tables as TSV (~7 MB, committed) +
  `_manifest.md`. 34 localisation blobs (`*_DE/_FR/_RU` + 4 English text
  monoliths, ~75 MB) go to `research/data/loc/`, git-ignored (regen from a client
  copy) — schema/counts still in the manifest. Split decision: keep the data
  model in git, not 75 MB of translated UI strings.
- **`server-authoritative-tables.md`** — the Phase 2 "what's missing" list.
  248 `structInfo_<Table>` names in the script − 197 shipped `Client/` files =
  **87** tables the code loads from `Content/Export/Server/` (never shipped).
  Grouped: 39 combat-effect parameter tables (`ABI_Effect_*` — the actual effect
  magnitudes; client ships only tooltips), 7 server ability tables
  (`ABI_ServerAbilityData` 80 cols vs client 58; `ABI_ServerAbilityTiers` 18 vs
  8), 9 `MOB_*` (all PvE data), 5 `REW_*` (reward maths), 16 `CMN_*` (bot config,
  FUN/portal-defense, DB error strings, score tables), 3 `SVR_*` (ops), misc.
  Every one has a typed struct in the decompile, so shapes are known — only rows
  are missing.

## Session 2026-09-08 (part 3) — reading the server: the split, and the DB call graph

No tooling changes; pure read of `research/decompiled/`. Three docs out, then an
Opus audit (transcript not kept; findings folded in below and into the docs).

- **`arena-client-server-split.md`** — the structural finding. `GOGame.u` has the
  arena **client and server code in the same classes**. The client/server forks
  are gated by **build-time `const` values the compiler folded to literals** —
  they decompile as `if(true) {client/stock}` / `if(false) {server}`. **It's a
  family of constants, at least three** (a nested `if(false)` inside
  `ServerInitGame` at `GOGameInfo.uc:227`; `if(true)` inside the server-only
  `GOPostLogin` at `:542`; `if(true)` round a DB call in `DevCreatePlayerFrom-
  UnknownLogin` at `GOGamePlayers.uc:424`; two nested constants in `Login`
  `:413-431`) — the dominant one a server/client build flag. Server function
  bodies all present, unreachable in this build. Dead-scaffold hypothesis
  refuted (guarded blocks are semantically coherent, e.g. `GOGUILogProxy.uc:22`
  "dedicated server is attempting to log a chat message!").
  - **Audit correction 1:** "can't flip without a compiler" was wrong.
    `EX_True`/`EX_False` are adjacent operand-less single-byte opcodes; swapping
    is size-neutral, no jump offsets move. In principle a hex-edit at the offsets
    our fork prints. Open unknown: do Fury's extra per-export `uint32`s (D003)
    cover the object body and need recomputing? → this fork is the one
    *potentially patchable* obstacle, unlike the native commandlet gate.
  - **Audit correction 2:** `GOACGame` has no fork, but that is **not** why
    `AVA_Creation` runs offline. Phase 1 README already recorded the reason:
    `GOACPawn.LoadPredefinedPersonaData` ("Tabula Rasa"). Dropped the causal
    claim. (`GOACGame.uc:14` also hard-refuses `WorldInfo.IsServer()` at runtime.)
  - **Audit correction 3 (Q5):** the `if(false)` finding does **not** add to
    "the binary can't host" — Phase 1 established that independently. Reframed as
    a *second, in-script* obstacle on a route already closed.
  - Also new: `GOGameInfo.uc:195` fires `ConsoleCommand("gologin" @ ...)` from
    the URL **unconditionally** → native handler → a live URL-reachable login
    path; bears on `login-travel-path.md`'s "GOLogin has no callers" question.

- **`character-save-load.md`** — the DB call graph.
  `GOGamePlayers.AddPlayerFromRealmMaster(persona)` →
  `GOAvatar.LoadAvatarDBData(avatarID)` → spawns `GOAvatarLoadThread` (queues
  **12** `GOAvatarCommand` objects) + `GOAvatarWorkThread` (pops each, runs a
  state, one stored-proc round-trip per state, results back via command output
  params). `AVA_GetAvatar` returns 28 fields. Save is per-domain (no single
  "save character"). Client never touches the DB — data arrives via replication
  + `GOBulkDataPacket`. `GONET_ArenaGamePersona` (20-field struct,
  `GORealmMasterLink.uc:25`) carries **identity + team + placement only**.
  - **Audit corrections:** `AVA_AvatarTravel`'s only call site is
    `GOGamePlayers.uc:440` (dev-login path), **not** `AvatarTravel` `:952` (runs
    no proc). `AvatarLoadValid` (`:3536`) executes `AVA_SetPersonaValidity` — a
    *write* during load. `AvatarLoadAbilitiesCombat` runs only
    `AVA_ListPersonaQuickBar`, not `AVA_ListAvatarAbilities`. `PersonaNewEmpty` →
    `AVA_SetPersonaData`; `PersonaRename` → `AVA_SetPersonaName` + `AVA_DeletePersona`.
    `GODBSystem` = 24 direct subclasses (25 with `GOTicketCategories`).

- **`db-stored-procs.md`** — rewritten. `Execute`-literal grep: **142** distinct
  procs in `GOGame/`, **171** corpus-wide (audit caught 29 `GOEditor/` `VFX_*`
  editor procs the `GOGame/*.uc` sweep missed — which also resolves the
  `GODBAccess_VFX` "no proc surfaced" item). Full table by prefix with calling
  class; regen snippet fixed to `grep -r` over the whole tree.

**Decompiler-fidelity caveat found in the audit (applies to all of `research/decompiled/`):**
cross-package `super.` calls render as **bare calls** → phantom infinite
recursion. `GOGameInfo.uc:450` shows `GOLogin` calling `Login(...)` and `:577`
`GOLogout` calling `Logout(...)`; both are really `super.Login`/`super.Logout`.
Same-name super calls render right, so the heuristic is name-matching. Anyone
building a call graph from the dump must account for this.

Open, logged in the docs (not on the critical path): `GODynamicPlayerController`
17 server branches unread; where the pending-player row is consumed on the retail
path (`GOLogin` `:443` / `AddPlayerFromRealmMaster` `:296` / native `?gologin=`);
`GODBAccess_ARE`/`_ABI`/`_GUI`/`_CLI` procs not surfaced; avatar loading-state
enum; how normal map travel persists location; `GOGameInfoWorkThread`/
`GOGameGroups`/`GOGameRoleManager` contents.

## Session 2026-09-08 (part 2) — whole codebase decompiles to `research/decompiled/`

Part 1 (below) got function bodies decompiling for a hand-picked 8/10 sample. That
sample lied: the class that matters most, `GORealmMasterLink` (the client's link
to the master server — matchmaking, chat, guilds, travel), had **111 of 150
functions crashing** the same way. Fixed. Then dumped everything.

### Delta 5 — Fury's custom typed-integer property classes

`GORealmMasterLink.*` functions failed in `UStruct.Deserialize` at
`Children = ReadObject<UField>()` with
`InvalidCastException: UnknownObject -> UField`. **Not** a byte misalignment
(offsets matched a working function exactly). The child's *class* was the
problem: Auran added native strongly-typed integer-handle property classes —
`AvatarIDProperty`, `GroupIDProperty`, `GuildIDProperty`, `TeamIDProperty`
(seen as export class names in `obj list`). Stock UELib has no class for them →
`UnknownObject` → cast throws.

Fix: `DefaultEngineBranch.PostDeserializePackage`, `#if FURY`, register all four
as `UIntProperty` via `linker.AddClassType(...)`. They serialize exactly like an
int property (verified: `SerialSize` aligns to the byte). Result:
`GORealmMasterLink` 150/150 functions, 0 failures.

While dumping `Core.u` the batch also hit `DoubleProperty` (Auran exposes a
native `double` script type; `Core.u` declares the `*_DoubleDouble` operators
over it). Same failure shape. Added `UDoubleProperty : UFloatProperty`
(`#if FURY`, `[UnrealRegisterClass]` → auto-registers as `DoubleProperty`),
friendly type `"double"`.

### Delta 6 — cross-package native function names (`__NFUN_nnn__`)

Decompiled bodies were full of `__NFUN_168__(...)` instead of `$`, `Log`, etc.
UELib resolves native-call names from a natives table (`NTLPackage`); decompiling
one package standalone, it has none, because the native `UFunction` declarations
live in `Core.u` / `Engine.u`.

Fix: CLI `FURYNATIVES=1` — before `InitializePackage`, scan every sibling `.u` in
the same folder, load each `UFunction`, and for any with `NativeToken != 0` add
`new NativeTableItem(fn)` to an in-memory `NativesTablePackage` assigned to
`pkg.NTLPackage`. Must run **before** init: with `FURYALL` the bytecode token
factory is built during init and captures whatever NTL exists at that moment.
203 native tokens recovered from the 14 packages. `$ @ Repl LogInternal <` etc.
now render by name; `__NFUN` count across the full dump is **0**.

### The batch harness + the full dump

New CLI command: `obj batch <outDir> [classFilter]` — iterates every `UClass`,
decompiles to `<outDir>/<Package>/<Class>.uc`, per-class try/catch, writes
`<outDir>/<Package>.failures.txt`. Needs `FURYALL=1`. Pass a Windows-style path
(`C:/...`); a Git-Bash `/c/...` path lands under `C:\c\...`.

Ran `FURYNATIVES=1 FURYALL=1 obj batch` over all 14 packages →
**`research/decompiled/` : 2002 `.uc` files, 14 MB, 0 `__NFUN`, 0 `@NULL`.**

Per-package `wrote source` / `threw`:

| package | classes | threw | notes |
|---|---|---|---|
| GOGame | 877 | 4 | the 4 are `defaultproperties` struct-size (particle/GUI) |
| Engine | 767 | 62 | all `FPropertyTag` size delta on particle/sound classes |
| FuryUI | 73 | 2 | delegate-in-defaultproperties lookup |
| ServerFramework, GameFramework, Core, GOCLI, GOEditor, GOEffect, GOAnim, GOGameType, GOAI, Editor, UnrealEd | 342 | 0 | clean |

**68 `threw` total, ~3% of ~2070 classes, every one a `defaultproperties`
value-size mismatch** (`PropertyTag value size error ... Expected N, Actual M`)
on graphics/UI classes — particle modules, sound nodes, menu widgets. The class
header, `var`s and **all function bodies still decompile**; only the trailing
`defaultproperties {}` block is truncated. No server-logic class is affected.
This is the `FPropertyTag` / struct-default serialization delta — still open,
parked (not on the Phase 2 critical path).

### First catalogue passes (from the full dump)

- **`class-hierarchy.md`** — every `extends` edge, top-level branches by size,
  server-relevant subtrees expanded. `GODBSystem` has 24 subclasses (the whole
  persistence tier); `GOAvatarCommand` 81; `GOTcpLink` -> just `GORealmMasterLink`.
- **`db-stored-procs.md`** — 56 stored-procedure names pulled from
  `GODBSystem.Execute(realmID, "<PROC>", ...)` call sites, grouped by prefix
  (`AVA_` avatar, `GLD_` guild, `EQU_`, `LDR_` stats, `SVR_` admin) with the
  calling class for each. The DB tier is 100% stored-proc, no inline SQL.
- **`login-travel-path.md`** — the reservation handshake end to end:
  master `GORealmMasterLink.OnNewPendingPlayer(...)` -> arena
  `GOGamePlayers.UpdatePendingPlayer(avatarID, sessionKey)` into
  `array<PendingPlayer>` (timeout-aged) -> client connects `?SessionKey=` ->
  `GOGameInfo.GOLogin` -> `GetPendingPlayer(sessionKey)` (consume-once) or
  `"WRONGSID"`. **Open question in that file:** as shipped, `GOGameInfo.Login`
  calls `super.Login` unconditionally and `GOLogin`/`GODevLogin` have no script
  callers, so the script-level gate may be native or absent in this build.
- Connect-URL keys so far: `login` `acc` `pass` `realmurl` `rsvname`
  (`GOACGame.InitGame`), `SessionKey` (`GOGameInfo.GOLogin`), `avatar`
  (`GODevLogin`).

### Still open after part 2

- `FPropertyTag` value-size delta in `defaultproperties` (68 classes, cosmetic
  for our purposes — see table above).
- FuryUI delegate-property lookup (`__DelegateName__Delegate` not found) — 2 classes.
- `UEnum.FormatNames` NRE on whole-class decompile of some classes — re-check, may
  be resolved by the ID-property fix; was co-occurring.
- Param-vs-local: `GORealmMasterLink` handlers show their `avatarID` param as
  `local int avatarID;` not a parameter. `CPF_Parm` flag bit position, likely a
  Fury flag-enum offset. Cosmetic; structure correct.
- Native table is call-name only (name + operator precedence). Good enough to read.

## Session 2026-09-08 (part 1) — fork reads Fury; function bodies decompile

Went from "stock tool EOF-crashes on the header" to readable UnrealScript for
~80% of spot-checked arena-server functions. Four Fury deltas found and fixed
(post-GUID uint32, per-export trailing uint32, CLI init flags, `EX_StructMember`
`IsModification` byte). Detail below.

### Environment (answers D003's open question)

- **.NET SDK 10.0.302 builds stock UELib** (`develop`, commit `dab9a3b`) with no
  changes. `dotnet build CLI/Eliot.UELib.CLI.csproj -c Release`. 0 errors.
  - One snag: clone with full history, not `--depth 1`. Nerdbank.GitVersioning
    (a build dependency) throws `Shallow clone lacks the objects required to
    calculate version height` on a shallow clone. `git fetch --unshallow` fixes it.
- Drove it through the stock `CLI` project (`Eliot.UELib.CLI.exe <pkg> "obj list"`
  / `"obj decompile <path>"`). Good enough for the trial; a batch harness that
  writes every class to `research/decompiled/` is still to build.

### The stock tool vs Fury, before the patch

`Eliot.UELib.CLI.exe GameFramework.u "obj list"` on unmodified UELib:

```
Package Version:407/36
Build:Unknown
GUID:85B8CCB04965EFC84C37918567CBEF92
Generations Count:1359147804          <- garbage
Unhandled exception: EndOfStreamException at UGenerationTableItem.Deserialize
```

Exactly D003's prediction: no build registered at 407, so it reads the extra
post-GUID field **as** the generation count and walks off the end of the file.

### The Fury build registration (patch, 3 hunks)

1. `Eliot.UELib.csproj` — add `FURY` to `DefineConstants`.
2. `UnrealPackage.cs`, `BuildName` enum — `[Build(407, 36)] Fury,`.
3. `UnrealPackage.cs`, `PackageFileSummary.Deserialize` — after the package GUID,
   if build is Fury, consume one `uint32` (D003's known deviation).
4. `UExportTableItem.cs`, `Deserialize` — **new finding, not in D003:** each
   `FObjectExport` also carries **one extra trailing `uint32`** that stock UE3
   v407 does not have. (v407 predates PackageFlags-in-exports, added at v475, so
   stock UELib stops after the per-export GUID.) Consume it if build is Fury.

Both extra fields look like the same thing: a per-record 4-byte checksum Auran
bolted onto the package format. Values seen: post-GUID field is
`0x78605B61` for `GOGame.u` — **matches the value the 2026-09-07 header audit
recorded independently** (D003), so the offset is definitely right.

The per-export trailer was found by hand-parsing `GameFramework.u` and
`ServerFramework.u` in Python: with `stock layout + 4 trailing bytes per export`,
every export entry's name/class/super indices are in range **and** the export
table ends exactly on `HeaderSize` (2158 and 9513 respectively). Without the
trailer, entry 1 is already garbage.

### What works after the patch

Tested on `GameFramework.u`, `ServerFramework.u`, `GOEffect.u`, `GOGame.u`:

- **Package headers** parse fully — GUID, generations, `EngineVersion 2797`,
  `CookerVersion 0`, compression flags.
- **Name / import / export tables** parse fully. `GOGame.u`: 24,792 names /
  49,660 exports / 1,004 imports, all with sane names (`GORealmMasterLink`,
  `GOPlayerReplicationInfo`, `GOAvatarCacheDBThread`, …).
- **Enums decompile perfectly.** All 7 in `ServerFramework.u`:
  - `TravelFailCode` — 18 values `TFC_Succeed` … `TFC_Max`. Matches INVENTORY's
    "TravelFailCode (18 values)" exactly.
  - `PerformanceType` — 104 values naming the entire backend telemetry surface:
    login queue / connections / logins-per-sec, per-mode matchmaking populations
    (`ELM EL1 EBB NBB CAR VTX`), billing counters, skill-rank predictions per
    algo (`Glicko` / `TrueSkill` / `Whippy`) per mode, DB wait time, `UObject`
    count, server age.
  - `PlayerKickReason`, `PlayerKickResponse`, `GuildCreationResultCodes`,
    `PlayerStatus`, `StringReplaceIdentifiers` — all clean.
- **Class headers** — inheritance and modifiers come out right:
  `class GORealmMasterLink extends GOTcpLink transient native hidecategories(...)`.

### The `function ();` red herring, and what's actually wrong

The first pass showed classes decompiling as `class X;` and functions as
`function ();`. Chasing it down (added a `trace` arg to the CLI that dumps
UELib's `BinaryMetaData` field-by-field with byte offsets):

1. **`GOEffect.u` classes were imports.** Its package is logically `GOGame`; the
   real class bodies live in `GOGame.u`. Not a bug. Use `GOGame.u` /
   `GOGameType.u` for real classes.
2. **`obj decompile X.func` on a bare function name resolves the *import* stub**
   (`import?=True`, no body). Decompile the class, or the fully-qualified export.
3. **The CLI never deserialized child objects** — it called
   `InitializePackage(Construct | RegisterClasses)`, missing `Deserialize` /
   `Link`. With `InitFlags.All` the children load and the real errors surface.
4. **Class bodies deserialize perfectly.** `GOGameInfo` trace: `NetIndex`,
   `Super=GameInfo`, `Children`, `ScriptText`, `CppText`, `Line`, `TextPos`,
   `ByteScriptSize`, state masks, `FuncMap[146]`, `ClassFlags` (Abstract|Config|
   …), `Within=Object`, `ConfigName=Game`, all 3 `HideCategories` — ends exactly
   on `SerialSize`. The package/table/struct-header layers are **solid**.
5. **Simple function bodies decompile, bytecode included.**
   `GOGameInfo.NotifyPlayerConnected` → `function NotifyPlayerConnected() {
   local int PlayerIndex; }`, trace aligned end-to-end on `SerialSize` 62. So
   Fury's bytecode token map is **not** wholesale different.

### SOLVED (2026-09-08): the bytecode `EX_StructMember` desync

Hand-decoded the 90 bytecode bytes of `GOGame.GOAbilityCache.GetAbilityStackGroup`
(added `FURYBCTRACE=1` to log every token with its byte range, and `... hex` to
the CLI to dump an object's raw serial bytes). The walk desyncs at the first
`EX_StructMember` (`array[i].field`): UELib read `Property(4) + Struct(4) +
IsCopy(1) = 9` operand bytes, but the bytes only decode sanely with **10** —
i.e. Fury's `EX_StructMember` also has the trailing **`IsModification` byte**.
Stock UE3 adds that byte at v433 (FFoW); Auran backported it into their v407.

Fix: one clause in `StructMemberToken.Deserialize` — read `IsModification` for
build Fury regardless of the version gate. (`ContextTokens.cs` in the patch.)

**Result:** previously-dead functions now decompile in full. Spot-check of 10
arena-server functions in `GOGame.u` (`GOCombatGame.NotifyPlayerLogin`,
`CreateAITeamControllers`, `NotifyPawnKilled`, `OnRealmMasterClosed`,
`CanAvatarRejoinArena`, `GetGameTypeAbilities`, `GOACGame.PostLogin`, …):
**8 / 10 clean, full bodies** — loops, `super` calls, `if/else`, array + struct
access, returns, error logging. e.g. `GOCombatGame.NotifyPlayerLogin` comes out
as readable script end to end.

Remaining (cosmetic / follow-up, not blockers):
- Native calls render as `__NFUN_150__(...)` — UELib has no Fury native-function
  name table (150 ≈ `<`, 154 ≈ `==`, 163 ≈ `++`, plus Auran's own natives).
  Structure is fully correct; only the callee name is a placeholder.
- Some locals show `local @NULL x;` — property-type resolution, separate pass.
- 2 / 10 still fail (`GORealmMasterLink.GetPlayerCount`,
  `GOAvatarCacheDBThread.Main`) — at least one more token quirk, TBD next.
- `FPropertyTag` size error in `defaultproperties`; `UEnum.FormatNames` NRE on
  whole-class decompile — both still open.

### (historical) locating the bytecode delta

With children loading, `GOGame.u` throws on functions that contain real logic:

```
UByteCodeDecompiler.FieldToken.Deserialize
  -> UObjectStream.ReadObject -> IndexToObject -> ArgumentOutOfRangeException
UByteCodeDecompiler.StructMemberToken.Deserialize -> (same)
```

i.e. tokens that embed an **object reference** (`FieldToken`, `StructMemberToken`,
the target of a `NativeFunctionToken` call) read an index that is out of range.
Simple functions with no such tokens are fine; anything with field access, struct
member access or a function call desyncs. When that walker overruns, the fields
UELib reads *after* the bytecode (`NativeToken`, `OperPrecedence`,
`FunctionFlags`, `FriendlyName`) come out garbage too — that is the *only* reason
some functions also show a bad name. One root cause, not two.

This was D003's stated #1 risk (bytecode tokens). Outcome: the opcode stream
matches stock UE3 v407; the divergence was a single extra operand byte on
`EX_StructMember` (see "SOLVED" above). Not a token-table remap — no need for the
MoHA 421/011 diff after all.

### Next session

(This "Next session" list is superseded by "part 2" above — kept for the record.
The ~20% chase, the native-name table and the batch harness are all done. What's
left after part 2 is the `FPropertyTag` `defaultproperties` size delta and the
minor cosmetics listed under "Still open after part 2".)

- Chase the remaining ~20%: 2/10 spot-checked functions still fail
  (`GORealmMasterLink.GetPlayerCount`, `GOAvatarCacheDBThread.Main`). Same
  method — `FURYBCTRACE=1` + `hex`, find the divergent token.
- Fury **native-function name table** so `__NFUN_150__(...)` renders as `<` /
  the real Auran native name. Needed for readable output but not for structure.
- `FPropertyTag` size delta (`defaultproperties`), `UEnum.FormatNames` NRE.
- `local @NULL x` — property-type resolution.
- Then the **batch harness** → `research/decompiled/` (`FURYALL=1` deserialize +
  dump every export to `.uc`; wrap per-object in try/catch and log failures).
- ROADMAP stop condition: 3 sessions without readable `GOGame.u` function bodies
  → export-table walker (D003 fallback 3). **Not triggered** — session 1
  already produces readable function bodies (8/10 arena-server funcs, full).
