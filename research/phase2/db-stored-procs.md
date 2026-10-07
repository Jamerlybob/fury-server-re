# Fury server database interface — stored procedures called from script

Extracted from `research/decompiled/` — every `"<PROC>"` string literal passed to
`GODBSystem.Execute` / `ExecuteLatent` / `ExecuteImpl`. **142 distinct procs in
`GOGame/`; 171 corpus-wide** (the extra 29 are `GOEditor/` editor-only procs,
listed at the bottom). 2026-09-08: session 2 first found 56, session 3 the 142,
an Opus audit the same day caught the 29 in `GOEditor/`.

Caveat: literal-string call sites only. One real dynamic path exists
(`ExecuteImpl(realmID, procedure, ...)` forwarding a variable), so treat the
total as a floor. Procs that appear only as `GODBAccess_*` `REQUEST`/`RETRIEVE`
helper pairs with no nearby `Execute` are not counted.

`GODBSystem` (base of 24 direct DB worker classes in `GOGame.u` — 25 counting
`GOTicketCategories extends GOBugCategories`) exposes:

```
final function Execute(int realmID, string procedure, bool retryOnFailure,
                       out GODBRow Input, out GODBResultSet output)
native final latent function ExecuteLatent(int realmID, string procedure, ...)
native static final function ExecuteImpl(int realmID, string procedure, ...)
```

Every server DB access is `realmID` + a **named stored procedure** + a `GODBRow`
of inputs, returning a `GODBResultSet`. Each proc has a typed
`<Proc>REQUEST(...)` / `<Proc>RETRIEVE(...)` helper pair on the matching
`GODBAccess_<PREFIX>` class — those helpers are the nearest thing to a column
schema. **100% stored procedures, no inline SQL in script.**

Prefix meanings: `AVA_` avatar, `CMN_` common, `EQU_` equipment/loot, `GLD_`
guild, `LDR_` leaderboard/stats, `SVR_` server/admin, `TRN_` training, `VND_`
vendor. Sub-tags: `_CSR_` customer-service, `_Auc_` auction, `_Mail_` mail,
`_BM_` billing model, `_ABI/_APP/_CNT/_DYE/_ITM/_PWN/_REP/_RND_` vendor kinds.

## `AVA_` — avatar (109)

| proc | called from |
|---|---|
| `AVA_AbandonAward` | GOAwardWorkThread |
| `AVA_AddAvatarSocialFriend` | GOSocialListWorkThread |
| `AVA_AddAvatarSocialIgnore` | GOSocialListWorkThread |
| `AVA_AddAward` | GOAwardWorkThread |
| `AVA_Auc_BuyAdditionalAuctionSlot` | GOAvatarWorkThread |
| `AVA_Auc_BuyAdditionalBidSlot` | GOAvatarWorkThread |
| `AVA_Auc_BuyOut` | GOAvatarWorkThread |
| `AVA_Auc_CancelAuction` | GOAvatarWorkThread |
| `AVA_Auc_CreateNewAuction` | GOAvatarWorkThread |
| `AVA_Auc_CurrentAuctionStatus` | GOAvatarWorkThread |
| `AVA_Auc_CurrentBidStatus` | GOAvatarWorkThread |
| `AVA_Auc_PlaceBid` | GOAvatarWorkThread |
| `AVA_Auc_SearchAuctions` | GOAvatarWorkThread |
| `AVA_Auc_WithdrawBid` | GOAvatarWorkThread |
| `AVA_AvatarTravel` | GOGamePlayers |
| `AVA_BM_GetAvatarSubscriptionData` | GOAvatarWorkThread |
| `AVA_CSR_CloseTicket` | GOTicketingSystem |
| `AVA_CSR_CreateAvatarItem` | GOAvatarWorkThread |
| `AVA_CSR_DecrementAvatarEssence` | GOCSRWorkThread |
| `AVA_CSR_DecrementAvatarGold` | GOCSRWorkThread |
| `AVA_CSR_DecrementAvatarPoints` | GOCSRWorkThread |
| `AVA_CSR_DevHotFix` | GOCSRWorkThread |
| `AVA_CSR_FindAvatar` | GOCSRWorkThread |
| `AVA_CSR_GetAvatarCurrency` | GOCSRWorkThread |
| `AVA_CSR_GetTicketDetails` | GOTicketingSystem |
| `AVA_CSR_GetTicketStatus` | GOTicketingSystem |
| `AVA_CSR_IncrementAvatarEssence` | GOCSRWorkThread |
| `AVA_CSR_IncrementAvatarGold` | GOCSRWorkThread |
| `AVA_CSR_IncrementAvatarPoints` | GOCSRWorkThread |
| `AVA_CSR_LogCliCommand` | GOCSRWorkThread |
| `AVA_CSR_RemoveAvatarItem` | GOCSRWorkThread |
| `AVA_CSR_RenameAvatar` | GOCSRWorkThread |
| `AVA_CSR_SetAvatarFace` | GOCSRWorkThread |
| `AVA_CSR_SetAvatarHairColor` | GOCSRWorkThread |
| `AVA_CSR_SetAvatarHairStyle` | GOCSRWorkThread |
| `AVA_CSR_SetAvatarRole` | GOCSRWorkThread |
| `AVA_CSR_SetAvatarSkinColor` | GOCSRWorkThread |
| `AVA_CSR_SetDevMode` | GOCSRWorkThread |
| `AVA_CSR_SetGhostMode` | GOCSRWorkThread |
| `AVA_CSR_SubmitTicket` | GOTicketingSystem |
| `AVA_CheckForRestrictedAbilities` | GOAvatarWorkThread |
| `AVA_ClearHelpAlerts` | GOPlayerHelpTips |
| `AVA_ClearInputBinds` | GOInputMapSaveThread |
| `AVA_ClonePersona` | GOAvatarWorkThread |
| `AVA_CollectAvatarMail` | GOAvatarWorkThread |
| `AVA_CompleteTrial` | GOAwardWorkThread |
| `AVA_DamageItemCondition` | GOAvatarWorkThread |
| `AVA_DecrementAvatarRestGold` | GOLootCoffer |
| `AVA_DecrementInventoryItem` | GOAvatarWorkThread |
| `AVA_DeleteAvatarSocialFriend` | GOSocialListWorkThread |
| `AVA_DeleteAvatarSocialIgnore` | GOSocialListWorkThread |
| `AVA_DeletePersona` | GOAvatarWorkThread |
| `AVA_DestroyInventoryItem` | GOAvatarWorkThread |
| `AVA_EditAvatarSocialFriendNote` | GOSocialListWorkThread |
| `AVA_EditAvatarSocialIgnoreNote` | GOSocialListWorkThread |
| `AVA_GetAvatar` | GOAvatarWorkThread |
| `AVA_GetAvatarByName` | GOCSRWorkThread |
| `AVA_GetAvatarChatLog` | GOChatLogStore |
| `AVA_GetAvatarName` | GOAvatarCacheDBThread |
| `AVA_GetCurrentPersona` | GOAvatarWorkThread |
| `AVA_GetInventoryID` | GOAvatarWorkThread |
| `AVA_GetSkillRank` | GOAvatarWorkThread |
| `AVA_GetSocialAvatarInfo` | GOSocialListWorkThread |
| `AVA_ListAvatarAbilities` | GOAvatarWorkThread |
| `AVA_ListAvatarAwards` | GOAvatarWorkThread |
| `AVA_ListAvatarContainers` | GOAvatarWorkThread |
| `AVA_ListAvatarFactionLevels` | GOAvatarWorkThread |
| `AVA_ListAvatarPersonalOptions` | GOAvatarWorkThread |
| `AVA_ListAvatarPersonas` | GOAvatarWorkThread |
| `AVA_ListAvatarSocialFriends` | GOSocialListWorkThread |
| `AVA_ListAvatarSocialIgnore` | GOSocialListWorkThread |
| `AVA_ListEquippedItemsForActivePersona` | GOAvatarWorkThread |
| `AVA_ListInventoryContainer` | GOAvatarWorkThread |
| `AVA_ListPersonaQuickBar` | GOAvatarWorkThread |
| `AVA_ListRealmAvatarLocations` | GOAvatarCacheDBThread |
| `AVA_ListSkillRanks` | GOGameInfoWorkThread |
| `AVA_Mail_Delete` | GOAvatarWorkThread |
| `AVA_Mail_GetItem` | GOAvatarWorkThread |
| `AVA_Mail_GetMoney` | GOAvatarWorkThread |
| `AVA_Mail_GetSummaries` | GOArenaMailManager |
| `AVA_Mail_New` | GOAvatarWorkThread |
| `AVA_Mail_Open` | GOAvatarWorkThread |
| `AVA_Mail_PayCOD` | GOAvatarWorkThread |
| `AVA_Mail_RecipientCheck` | GOAvatarWorkThread |
| `AVA_Mail_RetrieveTOC` | GOAvatarWorkThread |
| `AVA_Mail_RetrieveTOCAttachments` | GOAvatarWorkThread |
| `AVA_Mail_ReturnCOD` | GOAvatarWorkThread |
| `AVA_Mail_SystemNew` | GOLootCoffer |
| `AVA_MakeObeliskDonation` | GOObeliskWorkThread |
| `AVA_MoveInventoryItemToContainer` | GOAvatarWorkThread |
| `AVA_MoveInventoryItemToSlot` | GOAvatarWorkThread |
| `AVA_PerformSecureTrade` | GOAvatarWorkThread |
| `AVA_PurchasePersonaSlotStage` | GOAvatarWorkThread |
| `AVA_SetAvatarChatLog` | GOChatLogStore |
| `AVA_SetAvatarContainerData` | GOAvatarWorkThread |
| `AVA_SetAvatarPersonalOption` | GOPersonalOptionsSaveThread |
| `AVA_SetInputBind` | GOInputMapSaveThread |
| `AVA_SetItemCondition` | GOAvatarWorkThread |
| `AVA_SetItemDurability` | GOAvatarWorkThread |
| `AVA_SetPersonaData` | GOAvatarWorkThread |
| `AVA_SetPersonaDescription` | GOAvatarWorkThread |
| `AVA_SetPersonaName` | GOAvatarWorkThread |
| `AVA_SetPersonaValidity` | GOAvatarWorkThread |
| `AVA_SoulmarkAdd` | GOSoulmarkSystem |
| `AVA_SoulmarkRetrieveByID` | GOCSRWorkThread |
| `AVA_SoulmarkRetrieveFirst` | GOCSRWorkThread |
| `AVA_SoulmarkRetrieveLatest` | GOCSRWorkThread |
| `AVA_SwitchActivePersona` | GOAvatarWorkThread |
| `AVA_UnlockFactionLevel` | GOFactionManager |

## `CMN_` — common (2)

| `CMN_GetBugCategories` | GOBugCategories, GOTicketCategories |
| `CMN_SendSystemMailTemplate` | GOTrainingManager |

## `EQU_` — equipment / loot (1)

| `EQU_GenerateLootItem` | GOLootCoffer |

## `GLD_` — guild (6)

| `GLD_CSR_GetGuildInfo` | GOCSRWorkThread |
| `GLD_GetGuildByName` | GOCSRWorkThread |
| `GLD_SoulmarkAdd` | GOSoulmarkSystem |
| `GLD_SoulmarkRetrieveByID` | GOCSRWorkThread |
| `GLD_SoulmarkRetrieveFirst` | GOCSRWorkThread |
| `GLD_SoulmarkRetrieveLatest` | GOCSRWorkThread |

## `LDR_` — leaderboard / stats (2)

| `LDR_BeginStatisticsLogging` | GOPlayerStatisticSaveThread |
| `LDR_LogWarzoneAvatarStatistics` | GOPlayerStatisticSaveThread |

## `SVR_` — server / admin (10)

| `SVR_AddMatchSurvey` | GOMatchSurveys |
| `SVR_AddSurveyAnswers` | GOMatchSurveys |
| `SVR_BanPlayerByAvatarName` | GOCSRWorkThread |
| `SVR_GetMatchSurvey` | GOMatchSurveys |
| `SVR_GetSurveyQuestions` | GOMatchSurveys |
| `SVR_HaveRankingsChanged` | GOObeliskWorkThread |
| `SVR_ListObeliskRankingByObeliskID` | GOObeliskWorkThread |
| `SVR_ListObeliskRankingByRealmID` | GOObeliskWorkThread |
| `SVR_MatchSurveyAnswered` | GOMatchSurveys |
| `SVR_UnBanPlayerByAvatarName` | GOCSRWorkThread |

## `TRN_` — training (2)

| `TRN_ApplyPersonaTemplate` | GOAvatarWorkThread |
| `TRN_SetTrainingStep` | GOTrainingManager |

## `VND_` — vendor (10)

| `VND_ABI_PurchaseAbilities` | GOAvatarWorkThread |
| `VND_APP_PurchaseAppearance` | GOAvatarWorkThread |
| `VND_CNT_PurchaseContainer` | GOAvatarWorkThread |
| `VND_DYE_PurchaseColors` | GOAvatarWorkThread |
| `VND_ITM_PurchaseItems` | GOAvatarWorkThread |
| `VND_PWN_PurchaseItem` | GOAvatarWorkThread |
| `VND_PWN_SellItem` | GOAvatarWorkThread |
| `VND_REP_RepairItemCondition` | GOAvatarWorkThread |
| `VND_REP_RepairItemDurability` | GOAvatarWorkThread |
| `VND_RND_PurchaseRandomItem` | GOAvatarWorkThread |

## `GOEditor/` — editor-only (29, not used by the running game)

From `GOEditorAbilityLoad` / `GOEditorAbilitySave` / `GOEditorDBLoad` /
`GOEditorAvatarLoad`. 24 `VFX_*` (visual-effect authoring:
`VFX_ListAbilityTracks`, `VFX_GetProjectileVisual`, `VFX_SetCurveKeyFrame`,
`VFX_ListEvents`, …) plus `AVA_GetAvatar_Editor`, `AVA_GetFacialStyle`,
`AVA_GetHairStyle`, `AVA_ListEquippedItemsForActivePersona_Editor`,
`EQU_GetEquipmentAssetModel`. This is where `GODBAccess_VFX`'s procs live — it's
called from `GOEditor.u`, not `GOGame.u` (resolves that earlier open item).

## Regenerate

```
cd research/decompiled
grep -rhoE '(ExecuteLatent|\.Execute|ExecuteImpl)\([^"]*"[A-Za-z][A-Za-z0-9_]+"' . \
| grep -oE '"[A-Za-z][A-Za-z0-9_]+"' | tr -d '"' | sort -u        # 171 corpus-wide
# GOGame/ only (the running game's set): same, with GOGame/ as the path -> 142
```

## Open

- `GODBAccess_ABI` / `_ARE` / `_GUI` / `_CLI` still have `REQUEST`/`RETRIEVE`
  helpers with no proc surfaced via an `Execute` literal — called via a dynamic
  name, from a package not in the dump, or dead in this build. (`_VFX` resolved,
  above.)
- `research/data/` (Phase 2, GOTXT dump) will give the data-table side; this is
  the transactional side.
