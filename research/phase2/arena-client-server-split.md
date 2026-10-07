# The arena client/server split inside `GOGame.u`

Read out of `research/decompiled/` 2026-09-08 (session 2), corrected after an Opus
audit the same day. Companion to `login-travel-path.md` (the reservation
handshake) and `character-save-load.md` (the DB call graph). Claims cite
`class:line` in `research/decompiled/GOGame/`.

## TL;DR

`GOGame.u` is compiled **once** and carries the arena **client and server code in
the same classes**. The client/server forks are gated by **build-time `const`
values the UnrealScript compiler folded to literals**: they decompile as
`if(true) { <client/stock path> }` / `if(false) { <server path> }`. **There is
more than one such constant** (at least three distinct ones, see below), the
dominant being a server-vs-client build flag. The compiled-out **server function
bodies are all present** in the bytecode — headers, locals, full logic — just
never reached in the shipped client build.

Consequence for Phase 3: we have the arena server's UnrealScript logic in full.
Two caveats, both refined by the audit:

1. The **native** layer the server branches call into (DB access, TCP link to
   the realm master, bulk-data transport, net perf system) is C++ in `Fury.exe`
   and is not in any `.u` file. That has to be rebuilt.
2. The literals themselves are `EX_True` / `EX_False` — **adjacent, operand-less,
   single-byte opcodes** (UE3 `0x27` / `0x28`). Swapping one for the other is
   size-neutral: every `EX_JumpIfNot` offset stays valid. So flipping a branch is
   in principle a byte patch, not a recompile — *pending* one open question: do
   Fury's two extra per-record `uint32`s (D003 — INVENTORY's "per-record
   checksums") cover the function object body, and would they need recomputing?
   Unverified. This makes the in-script fork the **one potentially-patchable
   obstacle** on the Phase 3 route, unlike the native commandlet gate that
   Phase 1 already found (test e).

## How the split is encoded

UnrealScript `const` values are compile-time constants; a reference to one is
folded to its literal in bytecode. Where Auran wrote `if (SOME_BUILD_CONST)`
around a server-only block, the client compile baked it to `EX_False`, so UELib
now renders `if(false)`. The mirrored stock/client block renders `if(true)`.
We cannot see the constant's name — only the surviving branch.

Why this is a `const` and not something else (audit findings):

- **Not a decompiler artifact.** In UELib, `if(true)` / `if(false)` are emitted
  *only* by `TrueToken` / `FalseToken` (`src/Core/Tokens/ConstTokens.cs:30-44`),
  which map 1:1 to the operand-less `EX_True` / `EX_False` bytecode tokens.
  Nothing fabricates them. 20 sites even render `if(true!)`
  (`EX_Not_PreBool(EX_True)`) — a decompiler guessing would not produce that.
- **Not `Role == ROLE_Authority`.** `GOGameInfo.uc:176` does that check
  separately and first; the `if(false)` gate sits on top of it.
- **Not a `default.bool` and not a UCPP `` `if ``.** A `default.bool` would emit
  `EX_DefaultVariable` and never fold; a preprocessor `` `if `` would have
  *removed* the block. The body survives **and** the condition folded → it was a
  real `const bool` in source. (This is also the point that makes caveat 2 above
  hold: the flag lives in the script, not the engine.)
- **Not dead scaffolding.** The guarded blocks are semantically coherent as a
  server/client split — e.g. `GOGUILogProxy.uc:22` guards a branch with the log
  line *"dedicated server is attempting to log a chat message!"*;
  `GOCarryable.uc:83` picks `m_gameInstance` (server) vs
  `GetClientSystems().CLIENTGAMEINSTANCE` (client).

### It is a *family* of constants, not one switch

`GOGame/` has 211 `if(false)` and 502 `if(true)`. At least these four sites
cannot all be one client/server flag:

| Site | What it shows |
|---|---|
| `GOGameInfo.uc:227` | an `if(false)` **nested inside `ServerInitGame`** (itself the server branch), wrapping `GenerateInstanceUniqueID()`. Under one switch this would be `true` in a server build. |
| `GOGameInfo.uc:542` | `if(true) { OnLocalClientLogin(...) }` **inside `GOPostLogin`**, a server-only function. |
| `GOGamePlayers.uc:424` | `if(true)` wrapping an `OpenRealm` + `Execute("AVA_AvatarTravel")` **DB call**, inside `DevCreatePlayerFromUnknownLogin`. A DB write cannot be on the "client half". |
| `GOGameInfo.uc:413-431` | two nested levels: outer `if(true)` → `super.Login`; `else` an inner `if(false)` → `GOLogin`, else `GODevLogin`. Two independent constants in one 18-line function. |

Defensible framing: **a family of build-time constants, at least three, the
dominant one a server/client build flag.** The earlier "one const" phrasing was
an overreach; `login-travel-path.md`'s open question ("one master const, or
several?") is answered here — several.

### The main forks (dominant flag), all in `GOGameInfo` unless noted

| Event | Shipped (client) build runs | Compiled-out (server) branch |
|---|---|---|
| `InitGame` (`:184`) | `GetClientSystems().Initialise()` | `ServerInitGame(Options)` |
| `Login` (`:413`) | `super.Login()` | inner fork → `GOLogin()` / `GODevLogin()` |
| `PostLogin` (`:482`) | `super.PostLogin()` | `GOPostLogin()` |
| `Logout` (`:559`) | `super.Logout()` | `GOLogout()` |
| `Disconnected` (`:587`) | `super.Disconnected()` | `GODisconnected()` |
| `GOCombatGame.InitGame` (`GOCombatGame.uc:43`) | nothing | spawn `GOCombatDatabase`, `LoadGameTypeAbilities()`, `LoadGameTypeBodyData()` |
| `GOGamePlayers.Tick` (`GOGamePlayers.uc:338`) | nothing | `ServerTick(dt)` |
| `GOAvatarLoadThread` state `Main` (`GOAvatarLoadThread.uc:47`) | skips it | "wait until this server is granted ownership of avatar" (cross-arena ownership handoff) |
| `GODynamicPlayerController` | — | 17 further `if(false)` server-authoritative branches — **itemised in `server-classes-backlog.md` §1** (bulk-data send, rush movement, cast check, `GOTick` queues, disconnect path, CSR states) |

`GOGamePlayers.AddPlayerFromRealmMaster` (`:294`) has an inverted one:
`if(true!) UpdatePendingPlayer(...)` — the pending-player row is consumed here in
a server build; dead in the client build. Still leaves open (per
`login-travel-path.md`) exactly where the session-key row is consumed on the
retail path.

### An unconditional native path worth noting

`GOGameInfo.uc:195`: if the connect URL carries `?gologin=`, `InitGame` fires
`ConsoleCommand("gologin" @ <gologin> @ <acc> @ <pass>)` — **not behind any
literal**, and there is no script-side `exec function gologin` in the corpus, so
it resolves to a native handler. A live, URL-reachable login path that bypasses
the folded `Login` fork. Bears directly on `login-travel-path.md`'s "GOLogin has
no script callers" open question.

### What does *not* fork: `GOACGame`

`GOACGame` (`GOACGame.uc`, 58 lines, the standalone avatar-creation /
login-bootstrap GameInfo, `extends GameInfo` directly — **not** `GOGameInfo`)
runs its body unconditionally: `InitSingletons()`,
`GetSharedSystems().Initialise()`, `GetACSystems().Initialise()`, then
`ParseOption` for `login` / `acc` / `pass` / `realmurl` / `rsvname`. It has no
`GamePlayers`, no DB, no realm link. `GOACGame.uc:14` also **hard-refuses to be a
server at runtime**: `if(WorldInfo.IsServer()) { ErrorMessage = "Avatar creation
is supposed to be run in standalone mode only."; return; }`.

Correction to the session-2 draft: the fork's absence is **not** why
`AVA_Creation` loads offline and arena maps don't. Per `research/phase1/README.md`
(§g), `AVA_Creation` runs offline because `GOACPawn.LoadPredefinedPersonaData()`
(`GOACPawn.uc:206`, the "Tabula Rasa" fallback) gives it a persona with no
services; a hub/match map expects the avatar-cache + realm services live.
`GOSanctuaryGame extends GOGameInfo` and in Phase 1 test g1 it *did* init fine —
it hung only because no player ever arrived. The fork and the offline behaviour
are two true facts with no causal link.

## What runs where, in a real arena match

("Real" = the server branches live. This is the target to rebuild, not what the
shipped client does.)

### Server only — the arena server process (`Role == ROLE_Authority`)

- **`GOServerSystems.Initialise`** (`GOServerSystems.uc:26`) — constructs
  `GODBAccess`, `GOProbabilityOfSuccessTable`, `GOVitalExchangeTable`,
  `GOErrorCodeTable`, `GONetSystem`, `GOLootTable`, `GOArenaGuildCache`,
  `GOSecurityRoleTable`, `GOGameRoleManager`; and (outside the editor) spawns
  `GOBugCategories`, `GOTicketCategories`, `GOTicketingSystem`, `GOSoulmarkSystem`,
  `GOMatchSurveys`, `GOCSRWorkThread`, `GOObeliskWorkThread`,
  `GOSocialListWorkThread`, `GOArenaMailManager`, `GOArenaAuctionManager`.
- **`ServerInitGame`** (`GOGameInfo.uc:219`) — spawn `GOGamePlayers` (→ state
  `Initial`), spawn `GOGameGroups`, spawn `GOGameInfoWorkThread`; timers
  `TickCLISystem` (1 s), `TickGameRespawn` (0.5 s), `TickAvatarRegeneration`
  (game-parameter 319). (`GenerateInstanceUniqueID()` is **doubly gated** — an
  `if(false)` nested at `:227` — so even a server build may not run it.)
- **`GORealmMasterLink`** (`extends GOTcpLink`, native transport) — the TCP link
  to a realm master. Receives `OnNewPendingPlayer(...)` (`:1425`, the full
  persona push, see `login-travel-path.md`),
  `PlayerManager_OnReserveSpaceRequest`, etc. Note `GONetSystem.ConnectToRealmMasters`
  (`GONetSystem.uc:134`) is a native-invoked event with **no script caller** —
  `ServerInitGame` does not itself dial the master.
- **Login path** — `GOLogin` (session key → `GamePlayers.GetPendingPlayer` →
  consume-once, else `"WRONGSID"`), `GODevLogin` (`?avatar=` id, offline). The
  inner fork at `:423` selects `GODevLogin` in this build's *else* branch.
- **`GOPostLogin`** (`GOGameInfo.uc:496`) — `gopc.BulkDataLogin()`,
  `GamePlayers.NotifyPlayerLogin(gopc, dbAvatarID)`, `ClientSetHUD`,
  combat-team-index assignment, `gopc.ReceiveArenaInstanceUniqueId(...)`,
  `OnLocalClientLogin(...)` (`:542`).
- **Per-avatar DB load** — `GOAvatar.LoadAvatarDBData` (`GOAvatar.uc:346`) spawns
  `GOAvatarWorkThread` + `GOAvatarLoadThread`; the latter queues 12
  `GOAvatarCommand` objects, each a stored-procedure round-trip (see
  `character-save-load.md`).
- **Match simulation** — `GOCombatGame` state `PendingMatch` → `StartMatch`;
  phase machine + `GOGameScore`; `NotifyPawnKilled` / respawn / `GOLootCoffer` /
  `RewardPlayers`; `GOPlayerStatisticSaveThread` → `LDR_*` procs; AI via
  `CreateAIController` → `GOBotController`.
- All `GODBSystem` subclasses (24 direct; 25 counting
  `GOTicketCategories extends GOBugCategories`), all 81 `GOAvatarCommand`
  descendants, `GOArenaMailManager`, `GOArenaAuctionManager`, `GOTicketingSystem`,
  `GOSoulmarkSystem`, `GOObeliskWorkThread`, `GOCSRWorkThread`.

### Client only — the player's `Fury.exe`

- **`GOClientSystems.Initialise`** (`GOClientSystems.uc:36`) — `GOStringTable`,
  `GOTooltipTable`, `GOGUISystem`, `GOAnimRepository`, `GOFXRepository`,
  `GOAbilityIconTable`/`NameTable`, `GOItemIconTable`, `GOTrainingDatabase`,
  `GOAssetDatabase`, `GOVoiceSystem`, `GOAbilityInfoData`,
  `GOGameInstance` (`CLIENTGAMEINSTANCE`), `GOAsyncResourceLoader`. All
  presentation / input / prediction.
- Stock `super.Login` / `super.PostLogin` — just a `PlayerController` + pawn.
- Receives replicated state + **`GOBulkDataPacket`** transfers via
  `reliable client simulated` funcs on `GODynamicPlayerController`:
  combat notifications (channel 6), who-query (9), player low-res info (10),
  maps-allowed, bug/ticket categories. Kicked off server-side by
  `BulkDataLogin` (`GODynamicPlayerController.uc:9120`).

### Shared — instantiated on **both** (`GOSharedSystems`, `GOSharedSystems.uc:27`)

`GOTXTAccessSystems` (the GOTXT data tables), `GOGameParameters`,
`GOBusinessModel`, `GOCLISystem`, `GOEquipmentDatabase`, `GOAbilityCache`,
`GOAbilityEquipData`, `GOEmotesRepository`, `GOGameSystems`, `GOMapInformation`,
`GOMetagameMultiplierTable`, `GOAwardCalculator`, `GOMailDatabase`,
`GOBulkDataManager`, `GOVendorPackageLoader`, `GOPersonaSlots`; and (outside the
editor) spawns `GOObeliskManager`, `GOAvatarCache`, `GOTeamNodeManager`.

Service locator: **`GOSingletons`** — `GetServerSystems()` / `GetClientSystems()`
/ `GetSharedSystems()` / `GetACSystems()` / `GetGameInfo()` / `NetMode`.
**`GONetMode`** (`GONetMode.uc`) parses the URL: `server`→1 (dedicated),
`listen`→2, `standalone`→0, else→3 (client, the default).

## Native surface the server half needs (not in script)

Everything below is a C++ export referenced from the server branches; a rebuilt
server must provide an equivalent. Cross-check `docs/ARCHITECTURE.md` §two
protocols and `research/backend-config-schema.md`.

- `GODBAccess` / `GODBSystem.Execute` / `ExecuteLatent` / `ExecuteImpl` — the
  stored-procedure DB tier (ADO / SQL Server per INVENTORY `[audit]`).
- `GOTcpLink` / `GORealmMasterLink` transport — `Src\TCPLink.cpp`; the
  realm-master wire protocol. `GONetSystem.ConnectToRealmMasters` (native-invoked).
- `GOBulkDataManager` / `GOBulkDataPacket` — bulk client transfer.
- `GONetSystem` — net + the 104-value `PerformanceType` telemetry.
- `GOGameInfo.GenerateInstanceUniqueID` / `FindRoom` / `LoadDependentClasses`,
  `GOSharedSystems.GetServerTimeSeconds` — misc native.
- The `?gologin=` `ConsoleCommand` handler (`GOGameInfo.uc:195`) — native.
- Whatever sets the build constant(s).

## Decompiler-fidelity caveat (affects reading this)

Cross-package `super.` calls render in this dump as **bare calls**, which look
like infinite recursion: `GOGameInfo.uc:450` shows `GOLogin` calling `Login(...)`
and `:577` shows `GOLogout` calling `Logout(...)` — both must be `super.Login` /
`super.Logout`. Same-name `super` calls render correctly (`:173`,
`GOCombatGame.uc:41`), so the heuristic is name-matching. Anyone building a call
graph off `research/decompiled/` needs to know. (Logged in `phase2/README.md`.)

## Open questions (not to be coded around — the no-guess rule)

1. **The build constants.** How many, where declared, and — the sharp one —
   whether an `EX_True`/`EX_False` literal can be byte-patched without breaking
   Fury's extra per-export `uint32`s (D003). If yes, the in-script fork is
   patchable and Phase 3 gains an option. Unverified either way.
2. **Where the pending-player row is consumed** on the retail path — `GOLogin`
   (`:443`), `AddPlayerFromRealmMaster` (`:296`, `if(true!)`), or the native
   `?gologin=` handler. Carried over from `login-travel-path.md`.
3. ~~**`GODynamicPlayerController`'s 17 `if(false)` branches**~~ — **resolved
   2026-09-08**, itemised in `server-classes-backlog.md` §1. Server half is
   bulk-data *send* (3 `Receive*` RPCs are server no-ops), rush-movement
   stop/finish, a cast-in-progress check, the `GOTick` queues + warzone-queue
   refcount sync, the `DisconnectClient` teardown path, and the CSR/dev
   spectator states.
4. ~~**`GOGameInfoWorkThread`, `GOGameGroups`, `GOGameRoleManager`**~~ —
   **resolved 2026-09-08**, in `server-classes-backlog.md` §2.
   `GOGameInfoWorkThread` = batched per-realm `AVA_ListSkillRanks` fetch for
   `GOCombatGame`; `GOGameGroups` = thin roster-lookup actor over
   `GOGroupTeamInfo`; `GOGameRoleManager` = GOTXT-driven preset-character
   templates (ties to Phase 6 roles/PvE).

## Phase 3 bearing (Q5, corrected)

Two claims that the session-2 draft fused:

- *"the shipped **script**, unmodified, takes the client path in `GOGameInfo`"* —
  true, well evidenced.
- *"the shipped **binary** can't host a server"* — already established
  independently by Phase 1 (tests e and g, the native commandlet gate). The
  `if(false)` finding does **not** add to that.

Honest framing: the folded fork is a **second, independent obstacle** on a route
Phase 1 already closed — and the only one of the two that lives in script rather
than native, so it is potentially patchable (Q1 above). The Phase 3 decision
(rebuild the arena server from decompiled script) stands; it is not *caused* by
this finding, but this finding is the best reference we have for what to build.
