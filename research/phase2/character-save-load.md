# Character save / load call graph (arena server)

Read out of `research/decompiled/` 2026-09-08 (session 2), corrected after an Opus
audit the same day. Companion to `arena-client-server-split.md` and
`login-travel-path.md`. Cites `class:line` in `research/decompiled/GOGame/`. All
of this is on the **server** side of the split (the shipped client build never
runs it).

## Shape of every DB access

`GODBSystem` (base of 24 direct worker classes — 25 counting
`GOTicketCategories extends GOBugCategories` — incl. both avatar threads) exposes
the native `ExecuteLatent(int realmID, string procedure, bool retryOnFailure,
out GODBRow input, out GODBResultSet output)`. The call site pattern, everywhere:

```
GetServerSystems().dbAccess.OpenRealm(realmID);            // select realm DB connection
dbInputData.Clear();  dbOutputData.Clear();
dbAccess.dbAccessAVA.<Proc>REQUEST(dbInputData, ...args);  // typed pack into GODBRow
self.ExecuteLatent(realmID, "<PROC_NAME>", true, dbInputData, dbOutputData);   // native, blocks the state
result = dbAccess.dbAccessAVA.<Proc>RETRIEVE(dbInputData, dbOutputData);       // typed unpack from GODBResultSet
currCommand.SetReturnCode(dbAccess.GetLastError());
```

`dbAccessAVA` is a `GODBAccess_AVA`; there are per-prefix siblings
(`GODBAccess_ARE`, `_EQU`, `_GLD`, `_LDR`, `_SVR`, `_ABI`, `_CMN`, `_TRN`,
`_VND`, `_GUI`, `_CLI`, `_VFX`). Every `<Proc>` has a `REQUEST` / `RETRIEVE`
helper pair — those are the closest thing to a wire schema we have; each names
its columns as typed function params. **The DB tier is 100% stored procedures;
no inline SQL in script.** Full proc list: `db-stored-procs.md` — the
`Execute`-literal grep finds **142** distinct procs in `GOGame/` (**171**
corpus-wide, the extra 29 are `GOEditor/` `VFX_*` editor procs).

`realmID` scopes everything: a character belongs to a realm, `OpenRealm(realmID)`
picks that realm's DB. Not a global player table.

## LOAD — entry to fully-loaded avatar

### 1. Trigger

`GOGamePlayers.AddPlayerFromRealmMaster(GONET_ArenaGamePersona persona, ...)`
(`GOGamePlayers.uc:244`), after the realm master pushes the persona. It creates
the `Players[]` slot + controller (`CreateDisconnectedController` for a human,
`GOCombatGame.CreateAIController` for AI), then:

```
GOAvatar(Players[idx].PlayerPawn).realmMaster = persona.realmMaster;
GOAvatar(Players[idx].PlayerPawn).LoadAvatarDBData(persona.avatarID);   // :327-328
```

Dev/offline path: `GODevLogin` → `GamePlayers.DevCreatePlayerFromUnknownLogin`
(`:400`) fabricates a local `GONET_ArenaGamePersona` and joins the same road.

### 2. `GOAvatar.LoadAvatarDBData(newDBID)` (`GOAvatar.uc:346`)

- reject unless `newDBID > 0` (real) or `< -10` (AI / pseudo).
- already loaded → `PrepareToSendData()` and return — this is the **reconnect**
  path (no DB re-read).
- `avatarLoadThread != none` → already loading, return.
- else: `serverDBID = newDBID`; spawn **`GOAvatarWorkThread`**,
  `InitialiseAvatar(newDBID, self)`, `SetRequestedState(0)`; spawn
  **`GOAvatarLoadThread`**, `.Run(self, newDBID)`.

### 3. `GOAvatarLoadThread` state `Main` (`GOAvatarLoadThread.uc:39`) — the recipe

`LockPawnLoading()`, then `GetGameInfo().PrepareAvatarForLoading(avatar)`, then
**queue `GOAvatarCommand` objects onto the avatar** (`avatar.AddCommand(new <cls>)`),
in this order — class picked via `GOGameInfo.GetAvatarCommand*Class()` accessors
(`GOGameInfo.uc:2563+`), so a game type can swap in `*RoleGame` variants:

| # | Command class | Always? |
|---|---|---|
| 1 | `GOAvatarCommandPersonalOptions` | yes |
| 2 | `GOAvatarCommandData` | yes |
| 3 | `GOAvatarCommandAbilities` | yes |
| 4 | `GOAvatarCommandPersona` | yes |
| 5 | `GOAvatarCommandContainers` | only if `GetCurrentGameRole() == 0` |
| 6 | `GOAvatarCommandInventory` | yes |
| 7 | `GOAvatarCommandEquipment` (`SetSendToClient(false)`) | yes |
| 8 | `GOAvatarCommandAwards` | only if not-loaded **and not AI** |
| 9 | `GOAvatarCommandValid` | " |
| 10 | `GOAvatarCommandObelisk` | " |
| 11 | `GOAvatarCommandFaction` | " |
| 12 | `GOAvatarCommandChat` | " |

12 commands (an earlier draft said "~13"). Then spin (`Sleep(0)`) until
`GetNumPendingCommands() == 0`; `UnlockPawnLoading()`;
`avatar.SetAvatarLoaded()` (→ `bAvatarLoaded = true`, work thread →
`SetRequestedState(1)`, refresh all view targets); `Destroy()`.

Any `AddCommand` returning false → `HandleError(cmd.GetType())` → state `Error` →
non-AI: `GamePlayers.ForceDisconnectPlayer(...)`; AI: `avatar.Destroy()` — then
`SetAvatarLoaded()` regardless so the slot doesn't wedge.

The `if(false)` block at `:47` is the compiled-out "wait until this arena server
is granted ownership of the avatar" cross-arena handoff (see split doc).

### 4. `GOAvatarWorkThread` runs each queued command as a state

(`GOAvatarWorkThread.uc`; states around `:2876`–`:3520`.) Each pops a command,
runs its DB round-trip(s), writes results back via `currCommand.SetOutputParameter(n, …)`.

| Command | Work-thread state | Stored procedure(s) | Loads |
|---|---|---|---|
| Data | `AvatarLoadData` (`:2876`) | **`AVA_GetAvatar`** | name, gold, points, essence (life/growth/death/decay), subscriptionLevel, securityRoleID, authorityRank, combatExcellenceRank, auction bid/sell slots, personaSlotUnlockStage, appearance (isMale, facial/skin/hair style+color), trainingStepID, rest-gold, AvatarRating, avatarTitleID, matchesCompleted, `gameTypeSkillRanks[]`, `activeHelpAlertIDs[]` — 28 output params |
| Abilities (san) | `AvatarLoadAbilitiesSanctuary` (`:2945`) | `AVA_ListAvatarAbilities`, then `AVA_ListPersonaQuickBar` | `abilityManager.LoadDBAbilities` + `LoadDBQuickbar`; blocks on `abilityCache` tier loads |
| Abilities (combat) | `AvatarLoadAbilitiesCombat` (`:3091`) | `AVA_ListPersonaQuickBar` only (`:3115`) — **no** `AVA_ListAvatarAbilities` | quick-bar only; combat avatar's abilities come from the persona |
| Persona | `AvatarLoadPersona` (`:3178`) | **`AVA_GetCurrentPersona`**, then (sanctuary) `AVA_ListAvatarPersonas` | current persona → HP/KI vitals (`pawnCombatValues.SetMaximumVital`), `combatPersona` + rank for a combat avatar; full persona list → `personaManager.LoadPersonaDBData` |
| PersonalOptions | `AvatarLoadPersonalOptions` (`:3286`) | `AVA_ListAvatarPersonalOptions` | |
| Containers | `AvatarLoadContainers` (`:3334`) | `AVA_ListAvatarContainers` | |
| Inventory | (inventory load states) | `AVA_GetInventoryID`, `AVA_ListInventoryContainer` | |
| Equipment | `AvatarLoadEquipment` (`:3368`) | `AVA_ListEquippedItemsForActivePersona` | (`SendToClient=false`) |
| Awards | `AvatarLoadAwards` (`:3481`) | `AVA_ListAvatarAwards` | |
| Valid | `AvatarLoadValid` (`:3516`) | **`AVA_SetPersonaValidity`** (`:3536`) — a **write** during load | flags the active persona valid/invalid after the load's own checks |
| Faction | (faction load state) | `AVA_ListAvatarFactionLevels` | |
| Chat | `AvatarLoadChat` (`:3584`) — queued command 12, state exists | (not read) | |

Pseudo/AI id `< -1000` → `AvatarLoadPseudoAvatarData()` (`:2882`), synthetic data,
**no DB hit**.

### 5. Client delivery

The client never queries the DB. Loaded data reaches it via replication +
`GOBulkDataPacket` transfers; individual commands opt in/out
(`GOAvatarCommandEquipment.SetSendToClient(false)`), and there's a
`SendDataToClientCommand` work-thread state + `GOAvatar.PrepareToSendData` /
`GOInventoryCommandSendDataToClient`.

## SAVE — writes back to the realm DB

No single "save the character" call; writes are per-domain, mostly through the
same `GOAvatarWorkThread` states, each its own stored proc:

| Domain | Trigger / state | Stored procedure(s) |
|---|---|---|
| Persona stats | `PersonaSave` (`:839`) | `AVA_SetPersonaData`, `AVA_SetPersonaDescription` |
| Persona name / slots / active | `PersonaRename` / `PersonaPurchaseSlots` / switch | `AVA_SetPersonaName`, `AVA_PurchasePersonaSlotStage`, `AVA_SwitchActivePersona` |
| Persona create / clone / destroy | `PersonaNewEmpty` (`:1205`) / `PersonaClone` / `PersonaRename` (`:1256`) / `PersonaDestroy` | `PersonaNewEmpty` → `AVA_SetPersonaData` (`:1241`); `PersonaClone` → `AVA_ClonePersona`; `PersonaRename` → `AVA_SetPersonaName` **and** `AVA_DeletePersona` (`:1282`); `PersonaDestroy` → `AVA_DeletePersona` |
| Persona validity | `PersonaLoad` (`:1086`) and `AvatarLoadValid` (`:3536`) | `AVA_SetPersonaValidity` — `NotifyInvalidPersona` (`GOGameInfo.uc:1771`, from `GOAvatarCommandValid.uc:71`) itself executes no proc |
| Inventory move / destroy / decr | `MoveItem` / `DestroyItem` / `DecrementItemStack` | `AVA_MoveInventoryItemToContainer`, `AVA_MoveInventoryItemToSlot`, `AVA_DestroyInventoryItem`, `AVA_DecrementInventoryItem` |
| Container layout | `SetContainerSlot` | `AVA_SetAvatarContainerData` |
| Item condition / durability | `DamageItems` / `SetItemCondition` / `SetItemDurability` / `RepairItems` | `AVA_DamageItemCondition`, `AVA_SetItemCondition`, `AVA_SetItemDurability`, `VND_REP_RepairItem*` |
| Secure trade | `PerformTrade` | `AVA_PerformSecureTrade` |
| Awards | award grant / abandon | `AVA_AddAward`, `AVA_AbandonAward` |
| Personal options | `GOPersonalOptionsSaveThread` | `AVA_SetAvatarPersonalOption` |
| Input binds | `GOInputMapSaveThread` | `AVA_SetInputBind`, `AVA_ClearInputBinds` |
| Chat log | `GOChatLogStore` | `AVA_SetAvatarChatLog` |
| Match stats (end of match) | `GOPlayerStatisticSaveThread` | `LDR_BeginStatisticsLogging`, `LDR_LogWarzoneAvatarStatistics` |
| Faction unlock | | `AVA_UnlockFactionLevel` |
| Training progress | | `TRN_SetTrainingStep`, `TRN_ApplyPersonaTemplate` |
| `AVA_AvatarTravel` | `GOGamePlayers.uc:440`, **inside `DevCreatePlayerFromUnknownLogin`** (the dev/offline login path) | writes the avatar's location on that path only |

Note: `GOGamePlayers.AvatarTravel` (`:952`, the real inter-map travel handler)
executes **no** stored proc — the only `AVA_AvatarTravel` call site in the whole
corpus is the dev-login one above. How normal map travel persists location is
unread.

Currency/essence adjustments and CSR edits go through `GOCSRWorkThread` /
`GOLootCoffer` with the `AVA_CSR_*` and `AVA_*RestGold*` procs.

## `GONET_ArenaGamePersona` round-trip

Struct: `GORealmMasterLink.uc:25` — 20 fields: `gameInstance, avatarID,
sessionKey, guildID, teamID, groupID, startPoint, realmMaster, isSuperUser,
isSuperUserHidden, devObservationTarget, previousGameType, AvatarRating,
destTargetAvatarID, isTargetAvatarSource, bOwnedByServer, bUseCustomSpawnLocation,
Location, Rotation, ControllerClass`.

```
realm master ── OnNewPendingPlayer(16 scalar args) ──▶ GORealmMasterLink
                     builds GONET_ArenaGamePersona
                     ──▶ GOGamePlayers.AddPlayerFromRealmMaster(persona)
                            ├─ AddPlayer(...) → Players[] slot + controller
                            ├─ (AI) GOCombatGame.CreateAIController(idx, persona, IsMob)
                            └─ GOAvatar.LoadAvatarDBData(persona.avatarID)   ← DB load, above
arena ── PlayerManager_OnNewPendingPlayerAck(avatarID) ──▶ realm master
      ── PlayerManager_OnPlayerLoginToArena(avatarID) ──▶  (crash-recovery: empty sessionKey)
      ── PlayerManager_OnPendingPlayerExpired(avatarID) ──▶ (row aged past pendingPlayerTimeout)
```

**Key separation:** the persona carries *identity + team + placement only*. The
*character* (gold, items, abilities, persona stats, awards, factions) is fetched
by the arena server itself from the realm DB, keyed by `avatarID`. The realm
master never ships character data over the link.

## Open items

1. `GODBAccess_ARE` references `GONET_ArenaGamePersona` but no `ARE_*` proc
   surfaced in the `Execute` grep — how the arena instance itself is persisted
   (if at all) is unread. Same for `_ABI` / `_GUI` / `_CLI`.
2. Avatar **loading-state enum** — state `5` = "loaded" is referenced throughout
   (`GetLoadingState() != 5`); the full enum isn't dumped here.
3. How **normal** inter-map travel (`GOGamePlayers.AvatarTravel`, `:952`)
   persists the avatar's location — it runs no proc itself.
4. `AvatarLoadValid` runs a *write* (`AVA_SetPersonaValidity`) as part of load —
   what its validation actually checks (`GOAvatarCommandValid.uc`) is unread.

`GOAvatarWorkThread` vs `GOAvatarLoadThread` division of labour is settled: the
load thread only *queues* `GOAvatarCommand`s; the work thread *executes* them.
Both `extend GODBSystem` (confirmed).
