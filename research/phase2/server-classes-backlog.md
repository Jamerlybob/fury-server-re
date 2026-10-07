# Phase 2 backlog cleared: three unread server-path areas

Read out of `research/decompiled/GOGame/` on 2026-09-08, closing three loose ends
carried in `phase2/README.md` "Open backlog" and `arena-client-server-split.md`
open questions #3 and #4. None changed the Phase 3 picture; all three are
catalogue detail the rebuild will want on hand.

Companion docs: `arena-client-server-split.md` (the fork mechanism),
`character-save-load.md` (the DB call graph), `db-stored-procs.md` (the proc
list).

---

## 1. `GODynamicPlayerController` — the 17 `if(false)` server branches

`GODynamicPlayerController.uc` is 13,539 lines and carries the arena player
controller's **client and server halves in one class**, split the same way the
rest of `GOGame.u` is (build-time `const` folded to a literal — see
`arena-client-server-split.md`). 17 sites decompile as `if(false) { <server> }`.
**None** has a mirrored `if(true)` block immediately after: the client path is
either the `else`, or simply the absence of the extra server work.

| # | Line | Enclosing function / state | Server block does | Bucket |
|---|------|----------------------------|-------------------|--------|
| 1 | 520 | `PostBeginPlay()` | starts two server timers: `ProcessServerTimeSeconds` (1.0s one-shot), `ProcessPlayerLowResolutionInfo` (1.2s repeating) | timer/tick |
| 2 | 654 | `Destroyed()` | rush-state cleanup (`RushFinish(false)` if stuck) + `ReleaseBulkDataPacket` on the 3 transfer packets | bulk-data |
| 3 | 1166 | `GetPlayerViewPoint()` | snaps `povLocation` to `ViewTarget.Location` and returns — skips all client camera math (`CalcCameraEx`, FOV, shake) | camera |
| 4 | 1222 | `NotifyBulkDataChannelBroken()` | logs with `GetAvatarID()`, calls `DisconnectClient()`. Client path is the `else`: `ReturnToLauncherApp("error link-dead")` + `Destroy()` | login/travel |
| 5 | 1595 | `GOTick(float dt)` | per-frame server work: `TickCombatNotificationQueue`, `TickEmoteNotificationQueue`, `CheckClientActivity`, `serverTimeSeconds = WorldInfo.TimeSeconds`; once/sec syncs 20 warzone-queue refcounts via `realmMaster.GetWarZoneQueueInfo` → `UpdateWarZoneQueueInfo`; `TickAbilityQueue` | timer/tick |
| 6 | 3116 | `ReportEvent(string, ...)` | logs "should use ReportEventID", `ScriptTrace()`, returns — suppresses the HUD call on a dedicated server | telemetry |
| 7 | 5548 | `reliable client simulated exec ReceiveCombatNotification(GOBulkDataPacket)` | bare `return;` — server ignores the inbound combat-notification bulk packet | bulk-data |
| 8 | 10752 | `DisconnectClient()` | `realmMaster.PlayerManager_OnPlayerLogoutFromArena(GetAvatarID())` before the unconditional `Destroy()` | login/travel |
| 9 | 11595 | `reliable client simulated exec ReceiveWhoQueryNotification(GOBulkDataPacket)` | bare `return;` — server skips parsing the `/who` result bulk packet | bulk-data |
| 10 | 11740 | `reliable client simulated exec ReceivePlayerLowResolutionInfoNotification(GOBulkDataPacket)` | bare `return;` — server skips ingesting the low-res player position/rotation bulk packet | bulk-data |
| 11 | 12021 | `bool IsAbilityInProgress()` | returns true if `GOCombatPawn(Pawn).currentCastingExecution != none` — server-authoritative cast check on top of the client cast-bar check | ability |
| 12 | 12969 | `state RushMovement extends PlayerWalking` → `ProcessMove()` | `bStopRush = CheckStop(DeltaTime)` — evaluate rush-stop conditions (dead / move-prevented / rush time exceeded) | movement |
| 13 | 12988 | `state RushMovement` → `ProcessMove()` (same fn) | if `bStopRush`, `RushFinish(bRushSuccess)` — end the rush server-side | movement |
| 14 | 13105 | `state CSRMode extends PlayerWalking` → `BeginState()` | `ServerBeginState()`: set this player's `bIsNotParticipating = true` in `GamePlayers`, `EnableCSRImmunity()` (collision + `bDevImmunity`) | CSR/dev |
| 15 | 13130 | `state CSRMode` → `EndState()` | `ServerEndState()`: clear `bIsNotParticipating`, `DisableCSRImmunity()` | CSR/dev |
| 16 | 13311 | `state CSRWatchMode extends CSRMode` → `BeginState()` | `AttachToPlayer()` — server-side attach of the CSR observer to the watched player | CSR/dev |
| 17 | 13322 | `state CSRWatchMode` → `EndState()` | `DetachFromPlayer()`, `bDevAbilityNames = false`, `ClientEnableAvatarDisplay(false)` | CSR/dev |

Buckets: bulk-data 4 (#2, 7, 9, 10) · CSR/dev 4 (#14–17) · timer/tick 2 (#1, 5) ·
login/travel 2 (#4, 8) · movement 2 (#12, 13) · ability 1 (#11) · telemetry 1
(#6) · camera 1 (#3).

### What this tells Phase 3

The server half of the arena player controller is small and mechanical:

- **Bulk-data is send-only from the server's view.** #7/#9/#10 are the three
  `Receive*Notification` reliable-client RPCs the server never runs; #2 releases
  the matching outbound packets (`outgoingCombatNotificationTransfer`,
  `whoQueryTransfer`, `playerLowResolutionInfoTransfer`). A rebuilt server has to
  *produce* these `GOBulkDataPacket` transfers (combat log, `/who`, low-res
  position feed); it never consumes them. This is the concrete client-facing
  surface behind `character-save-load.md`'s "data arrives via replication +
  `GOBulkDataPacket`".
- **Server-authoritative gameplay in this class is just:** rush movement
  stop/finish (#12/#13), the cast-in-progress check (#11), and the per-frame
  queues in `GOTick` (#5) — combat-notification, emote-notification, ability
  queues, plus a once-a-second warzone-queue refcount sync to the realm master.
- **Teardown path:** `NotifyBulkDataChannelBroken` (#4) → `DisconnectClient` (#8)
  → `realmMaster.PlayerManager_OnPlayerLogoutFromArena(avatarID)` → `Destroy`.
  Mirror of the reservation-in path in `login-travel-path.md`.
- **`CSRMode` / `CSRWatchMode`** (#14–17) are the GM/CSR spectator states —
  out of scope until Phase 5's GM harness, noted here so they're not re-discovered.

Native calls the server side of this class needs (not in script): `realmMaster.*`
(`PlayerManager_OnPlayerLogoutFromArena`, `GetWarZoneQueueInfo`), the
`GOBulkDataManager` / `GOBulkDataPacket` transport, `ScriptTrace`. All already on
the list in `arena-client-server-split.md` §"Native surface".

---

## 2. `GOGameInfoWorkThread`, `GOGameGroups`, `GOGameRoleManager`

Spawned on the server path (`GOGameInfoWorkThread` by `ServerInitGame`;
`GOGameGroups` alongside; `GOGameRoleManager` via `GOServerSystems`), contents
never read until now.

### `GOGameInfoWorkThread` (214 lines, `extends GODBSystem`)

A one-job DB work thread. State machine `Idle` ↔ `GetAvatarSkillRanks` (enum
`GOGameInfoWorkState { Idle, SkillRanks }`; `QueueRequest` / `RemoveRequest`
drive a `workThreadQueue`). The single real state:

1. walk `GamePlayers.Players`, skip `none` and `IsAI()` pawns,
2. group the remaining avatar IDs by `GetRealmID()` into `s_avatarIDsByRealm`
   (dedupes; bails to `Idle` on a duplicate ID),
3. per realm: `dbAccess.OpenRealm(realmID)`,
   `dbAccessAVA.ListSkillRanksREQUEST(row, GameType, avatarList)`,
   **`ExecuteLatent(realmID, "AVA_ListSkillRanks", true, ...)`**,
   `ListSkillRanksRETRIEVE(...)`, accumulate into `s_totalSkillRankData`,
4. `GOCombatGame(WorldInfo.Game).GetAvatarSkillRanksComplete(s_totalSkillRankData)`.

So: a batched, per-realm skill-rank fetch for every human in the arena, results
handed back to `GOCombatGame`. `AVA_ListSkillRanks` is already in
`db-stored-procs.md`. Note the DB block at `:163` is wrapped in a folded
`if(true)` — another member of the build-const family, folded the other way
because this file only ever runs server-side.

### `GOGameGroups` (229 lines, `extends Actor`, replicated)

A roster-lookup helper actor — `RemoteRole=1`, `bAlwaysRelevant=true`,
`bSkipActorPropertyReplication=true`. Registers itself as
`GetSharedSystems().gameSystems.gameGroups` in `PostBeginPlay`. No DB, no
`if(false)`. It holds no state itself; the real group/team membership lives in
`GOGroupTeamInfo` actors (separate class, not read), which it finds via
`foreach AllActors(GOGroupTeamInfo)`.

- server-side finders: `GetGroupTeamInfoForGroup(groupID)`,
  `GetGroupTeamInfoForAvatar(avatarID)`, `newGroup(realmID, groupID)`
  (spawns a `GOGroupTeamInfo`).
- client-side accessors go through
  `GetClientSystems().GUISYSTEM.GetDynamicPlayerController().GetGroupTeamInfo()`:
  `AppendGroupMemberAvatarsToList`, `AppendLocalPlayerGroupMemberAvatarsToList`.
- shared list-builders: `AppendConnectedGroupMembersToList`,
  `AppendTeamGroupsFromGroupID`, `AppendUnGroupedTeamMembers`,
  `GetGroupLeaderAvatarID`.

For Phase 3 this is a thin utility; the class to reverse when groups matter is
`GOGroupTeamInfo`.

### `GOGameRoleManager` (598 lines, `extends Object`)

Loads and serves **game roles** — predefined character templates for a game type
(the "Sanctuary role game" / preset-avatar path; error strings say
`GOCombatSanctuaryRoleGame`). Purely GOTXT-driven, no DB, no `if(false)`.

- `Initialise()` → `LoadGameRoles(GameType)`.
- `LoadGameRoles` reads `CMN_GameRole` (`txtAccess_CMN.GetGameRoles(GameType)`)
  and per role `AVA_GameRolePersona`, `AVA_GameRolePersonaInventory`,
  `AVA_GameRolePersonaAbilities`; builds `array<GOGameRole>`.
- structs: `GOGameRole` (gameRoleID, teamIndex, isMale, facial/hair/hairColor/
  skinTone IDs, roleName/roleDescription/avatarSubtitle string IDs,
  presetBuffTemplateID, mobEventTableID, + a `GOGameRolePersona`),
  `GOGameRolePersona` (equippedWeaponIndex + ability list + equipment list),
  `GOGameRolePersonaAbility` (quickBarSlot, abilityID, tierLevel),
  `GOGameRolePersonaEquipment` (personaSlotCode, stackCount, baseSeed/enchantSeed
  as `Int64` hi/lo pairs).
- serving fns: `GetGameTypeAbilities()` (flattens role abilities + every
  equipment-seed enchant into `GOAbilityData[]`), `GetGameTypeBodyData()`
  (`GOPawnBodyData[]` — armor type, gender, skin, per-slot body parts from
  equipment seeds), `FindGameRoleIndexForAvatar` (matches on current game role +
  team index + gender + AI flag), `Assign{Face,Skin,Hair,GameRoleGender,
  Abilities}ToAvatar`, `GetEquipmentForAvatar`, `GetEquippedWeaponIndexForAvatar`,
  `HaveSameTeamIndex`.
- called from `GOCombatGame`'s server branch (`LoadGameTypeAbilities()` /
  `LoadGameTypeBodyData()`, `arena-client-server-split.md` table row
  `GOCombatGame.uc:43`).

`CMN_GameRole` / `AVA_GameRolePersona*` — cross-check against
`server-authoritative-tables.md`; the `mobEventTableID` / `presetBuffTemplateID`
fields tie this class to Phase 6 (PvE, roles). Not needed for a bare PvP arena,
but this is the entry point when roles/PvE come up.

---

## 3. `GODBAccess_{ARE, ABI, GUI, CLI}` stored procs

`GODBAccess` (`GODBAccess.uc:28-48`) constructs and `Initialise()`s all four as
sub-accessors (`dbAccessARE`, `dbAccessABI`, `dbAccessGUI`, `dbAccessCLI`). These
four were not surfaced by the `Execute`-literal grep behind `db-stored-procs.md`
(which explicitly excludes `REQUEST`/`RETRIEVE` pairs with no nearby `Execute`).
Enumerated directly:

| class | domain | procs (as `REQUEST` / `RETRIEVE` pairs) |
|---|---|---|
| `GODBAccess_GUI` | guild UI? | **none** — empty class, only `Initialise()` |
| `GODBAccess_CLI` | CLI / command | **none** — empty class, only `Initialise()` |
| `GODBAccess_ABI` | ability data | `ListAvatarEquipmentAbilities(avatarID)` → rows `{abilityID:int32, tierLevel:int8}` (struct `GODB_ABI_AvatarEquipmentAbility`); `ListArenaAbilities(mapID)` → rows `{abilityID:int32, tierLevel:int8}` (struct `GODB_MAP_ArenaAbility`) |
| `GODBAccess_ARE` | arena results | `ListArenaGamePersonas(arenaGameID)` → rows `{personaID:int32, teamNumber:byte, groupNumber:byte}` (struct `GODB_ARE_ArenaGamePersona`); `SetArenaGamePersonaResults(arenaGameID, gameResults:string)` (write, no rows); `SetArenaGameTeamResults(arenaGameID, gameResults:string, winningTeam:byte)` (write, no rows) |

Two findings:

1. **GUI and CLI have zero DB surface in this build.** Any guild-UI / CLI DB
   work is native or absent. Nothing to reverse here.
2. **Every ABI and ARE `REQUEST`/`RETRIEVE` function has no caller anywhere in
   `research/decompiled/`** (grep-confirmed). They are defined-but-dead, like the
   rest of the compiled-out server tier. Consequence: the **stored-proc name
   strings for ABI/ARE are not recoverable from script** — the (folded-out)
   caller is what passes the name to `Execute`. Only the parameter lists and
   result-set column layouts survive, and those are in the table above. Do not
   guess the proc names (the no-guess rule) — logged as open.

   Contrast `GOGameInfoWorkThread` above, whose caller *is* present (folded
   `if(true)`), so its proc name (`"AVA_ListSkillRanks"`) is a literal.

`ARE_*` (arena results write-back: per-persona and per-team match results,
winning team) is the DB half of what `GOCombatGame` does at match end —
relevant when Phase 3 grows persistence, dead weight before that.
