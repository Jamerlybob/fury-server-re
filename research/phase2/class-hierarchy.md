# Fury script, class hierarchy

Generated from `research/decompiled/` (2002 local class bodies across 14 packages), 2026-09-08. `[pkg]` = package the body lives in; `(stock/parent-only)` = referenced as an `extends` target but no body shipped in script (native / engine-stock).

## Top-level branches (direct children of `Object`), by subtree size

- **Actor** [Engine]: 321 descendants
- **SequenceObject** [Engine]: 200 descendants
- **FUIControl** [FuryUI]: 125 descendants
- **Component** [Core]: 91 descendants
- **ParticleModule** [Engine]: 84 descendants
- **GOAvatarCommand** [GOGame]: 81 descendants
- **AnimNode** [Engine]: 68 descendants
- **MaterialExpression** [Engine]: 65 descendants
- **GenericBrowserType** [UnrealEd]: 35 descendants
- **GOEffectType** [GOGame]: 34 descendants
- **ActorFactory** [Engine]: 21 descendants
- **InterpTrack** [Engine]: 18 descendants
- **SoundNode** [Engine]: 16 descendants
- **InterpTrackInst** [Engine]: 15 descendants
- **Surface** [Engine]: 15 descendants
- **GOGUIVendorMenu** [GOGame]: 13 descendants
- **GOTXTAccess** [GOGame]: 13 descendants
- **ReachSpec** [Engine]: 13 descendants
- **GOVendorPackageRow** [GOGame]: 12 descendants
- **AnimNotify** [Engine]: 11 descendants
- **GeomModifier** [Editor]: 11 descendants
- **ThumbnailRenderer** [UnrealEd]: 11 descendants
- **ThumbnailLabelRenderer** [UnrealEd]: 10 descendants
- **BrushBuilder** [Editor]: 9 descendants
- **Interaction** [Engine]: 9 descendants
- **ParticleEmitterInstance** [Engine]: 9 descendants
- **InterpTrackHelper** [UnrealEd]: 8 descendants
- **SkelControlBase** [Engine]: 8 descendants
- **GOGUIVendorMenuCallBacks** [GOGame]: 7 descendants
- **RB_ConstraintSetup** [Engine]: 7 descendants
- **Subsystem** [Core]: 7 descendants
- **FUITabSheet** [FuryUI]: 6 descendants
- **GOGUISystemOptions** [GOGame]: 6 descendants
- **GOVendorErrorState** [GOGame]: 6 descendants
- **PostProcessEffect** [Engine]: 6 descendants
- **Commandlet** [Core]: 5 descendants
- **CurveEdPresetBase** [UnrealEd]: 5 descendants
- **DamageType** [Engine]: 5 descendants
- **GOGUIInventoryControlItemCallback** [GOGame]: 5 descendants
- **GOTeamBotControllerBase** [GOGame]: 5 descendants
- **PrimitiveComponentFactory** [Engine]: 5 descendants
- **AnimationCompressionAlgorithm** [Engine]: 4 descendants
- **GOEditorDBSystem** [GOEditor]: 4 descendants
- **GOGUIInventoryControlContainerCallback** [GOGame]: 4 descendants
- **GOGUIVendorMenuSlotCallBacks** [GOGame]: 4 descendants
- **GOMatchSurveyCommand** [GOGame]: 4 descendants
- **TextureCompressionProfile** [Engine]: 4 descendants
- **FUIMessageBoxItem** [FuryUI]: 3 descendants
- **GOGUIAuctionItem** [GOGame]: 3 descendants
- **GOGUIAuctionItemCallback** [GOGame]: 3 descendants
- **GOMailAttachment** [GOGame]: 3 descendants
- **GOReferenceCountedObject** [GOGame]: 3 descendants
- **LevelStreaming** [Engine]: 3 descendants
- **MorphNodeBase** [Engine]: 3 descendants
- **ParticleEmitter** [Engine]: 3 descendants

(smaller branches omitted)

## Server-relevant subtrees

### GODBSystem `[GOGame]`

- GODBSystem  `[GOGame]`
    - GOArenaMailManager  `[GOGame]`
    - GOAvatarCacheDBThread  `[GOGame]`
    - GOAvatarLoadThread  `[GOGame]`
    - GOAvatarWorkThread  `[GOGame]`
    - GOAwardWorkThread  `[GOGame]`
    - GOBugCategories  `[GOGame]`
        - GOTicketCategories  `[GOGame]`
    - GOCSRWorkThread  `[GOGame]`
    - GOChatLogStore  `[GOGame]`
    - GOCombatDatabase  `[GOGame]`
    - GOFactionManager  `[GOGame]`
    - GOGameInfoWorkThread  `[GOGame]`
    - GOGamePlayers  `[GOGame]`
    - GOInputMapSaveThread  `[GOGame]`
    - GOLootCoffer  `[GOGame]`
    - GOMatchSurveys  `[GOGame]`
    - GOMobManager  `[GOAI]`
    - GOObeliskWorkThread  `[GOGame]`
    - GOPersonalOptionsSaveThread  `[GOGame]`
    - GOPlayerHelpTips  `[GOGame]`
    - GOPlayerStatisticSaveThread  `[GOGame]`
    - GOSocialListWorkThread  `[GOGame]`
    - GOSoulmarkSystem  `[GOGame]`
    - GOTicketingSystem  `[GOGame]`
    - GOTrainingManager  `[GOGame]`

### GOTcpLink `[GOGame]`

- GOTcpLink  `[GOGame]`
    - GORealmMasterLink  `[GOGame]`

### GameInfo `[Engine]`

- GameInfo  `[Engine]`
    - GOACGame  `[GOGame]`
    - GOGameInfo  `[GOGame]`
        - GOCombatGame  `[GOGame]`
            - GOCombatGameCAR  `[GOGameType]`
            - GOCombatGameCTF  `[GOGameType]`
            - GOCombatGameEBB  `[GOGameType]`
                - GOCombatGameNBB  `[GOGameType]`
            - GOCombatGameELM  `[GOGameType]`
                - GOCombatGameEL1  `[GOGameType]`
                - GOCombatGameEL2  `[GOGameType]`
            - GOCombatGameFRT  `[GOGameType]`
            - GOCombatGameMPD  `[GOGameType]`
            - GOCombatGameTDM  `[GOGameType]`
            - GOCombatGameTRN  `[GOGameType]`
            - GOCombatGameVTX  `[GOGameType]`
            - GOCombatGameZON  `[GOGameType]`
            - GOCombatSanctuaryGame  `[GOGameType]`
                - GOCombatSanctuaryGameTournament  `[GOGameType]`
                - GOCombatSanctuaryRealmGame  `[GOGameType]`
                    - GOCombatSanctuaryGameENV  `[GOGameType]`
                - GOCombatSanctuaryRoleGame  `[GOGameType]`
                    - GOCombatSanctuaryGameFUN  `[GOGameType]`
        - GOSanctuaryGame  `[GOGameType]`
            - GOSanctuaryGameTRN  `[GOGameType]`

### PlayerController `[Engine]`

- PlayerController  `[Engine]`
    - GOACPlayerController  `[GOGame]`
    - GOPlayerController  `[GOGame]`
        - GODynamicPlayerController  `[GOGame]`
            - GOCombatPlayerController  `[GOGame]`
            - GOSanctuaryPlayerController  `[GOGame]`
        - GOStaticPlayerController  `[GOGame]`
    - GamePlayerController  `[GameFramework]`

### Pawn `[Engine]`

- Pawn  `[Engine]`
    - GOStitchedPawn  `[GOGame]`
        - GOACPawn  `[GOGame]`
        - GOPawn  `[GOGame]`
            - GOCombatPawn  `[GOGame]`
                - GOAvatar  `[GOGame]`
                    - GOCombatAvatar  `[GOGame]`
                        - GOCombatAI  `[GOGame]`
                            - GOMobBase  `[GOAI]`
                                - GOBot  `[GOAI]`
                                    - GOBotEL1  `[GOAI]`
                                - GOMob  `[GOAI]`
                                    - GOMobPVE  `[GOAI]`
                            - GOTrainingAI  `[GOGame]`
                    - GOSanctuaryAvatar  `[GOGame]`
                - GOCombatCarryable  `[GOGameType]`
            - GONPC  `[GOGame]`
                - GONPCAuction  `[GOGame]`
                - GONPCGuildVendor  `[GOGame]`
                - GONPCMatchmakerVendor  `[GOGame]`
                - GOVendor  `[GOGame]`
                    - GOVendorAbility  `[GOGame]`
                    - GOVendorAppearance  `[GOGame]`
                    - GOVendorAward  `[GOGame]`
                    - GOVendorContainer  `[GOGame]`
                    - GOVendorDye  `[GOGame]`
                    - GOVendorFaction  `[GOGame]`
                    - GOVendorItem  `[GOGame]`
                    - GOVendorObelisk  `[GOGame]`
                    - GOVendorPawnshop  `[GOGame]`
                    - GOVendorRandom  `[GOGame]`
                    - GOVendorRepair  `[GOGame]`
    - GamePawn  `[GameFramework]`
    - Scout  `[Engine]`
    - Vehicle  `[Engine]`
        - SVehicle  `[Engine]`

### Info `[Engine]`

- Info  `[Engine]`
    - AccessControl  `[Engine]`
        - GOAccessControl  `[GOGame]`
    - BroadcastHandler  `[Engine]`
    - CoverGroup  `[Engine]`
    - FileWriter  `[Engine]`
        - FileLog  `[Engine]`
    - GameInfo  `[Engine]`
        - GOACGame  `[GOGame]`
        - GOGameInfo  `[GOGame]`
            - GOCombatGame  `[GOGame]`
                - GOCombatGameCAR  `[GOGameType]`
                - GOCombatGameCTF  `[GOGameType]`
                - GOCombatGameEBB  `[GOGameType]`
                    - GOCombatGameNBB  `[GOGameType]`
                - GOCombatGameELM  `[GOGameType]`
                    - GOCombatGameEL1  `[GOGameType]`
                    - GOCombatGameEL2  `[GOGameType]`
                - GOCombatGameFRT  `[GOGameType]`
                - GOCombatGameMPD  `[GOGameType]`
                - GOCombatGameTDM  `[GOGameType]`
                - GOCombatGameTRN  `[GOGameType]`
                - GOCombatGameVTX  `[GOGameType]`
                - GOCombatGameZON  `[GOGameType]`
                - GOCombatSanctuaryGame  `[GOGameType]`
                    - GOCombatSanctuaryGameTournament  `[GOGameType]`
                    - GOCombatSanctuaryRealmGame  `[GOGameType]`
                        - GOCombatSanctuaryGameENV  `[GOGameType]`
                    - GOCombatSanctuaryRoleGame  `[GOGameType]`
                        - GOCombatSanctuaryGameFUN  `[GOGameType]`
            - GOSanctuaryGame  `[GOGameType]`
                - GOSanctuaryGameTRN  `[GOGameType]`
    - HeightFog  `[Engine]`
    - InternetInfo  `[Engine]`
        - GOInternetLink  `[GOGame]`
            - GOTcpLink  `[GOGame]`
                - GORealmMasterLink  `[GOGame]`
    - PotentialClimbWatcher  `[Engine]`
    - ReplicationInfo  `[Engine]`
        - CoverReplicator  `[Engine]`
        - GameReplicationInfo  `[Engine]`
        - PlayerReplicationInfo  `[Engine]`
            - GOPlayerReplicationInfo  `[GOGame]`
        - TeamInfo  `[Engine]`
    - Route  `[Engine]`
    - Terrain  `[Engine]`
    - VolumeTimer  `[Engine]`
    - WindDirectionalSource  `[Engine]`
    - WindPointSource  `[Engine]`
    - ZoneInfo  `[Engine]`
        - LevelInfo  `[Engine]`
        - WorldInfo  `[Engine]`

### GOInventoryCommand `[GOGame]`

- GOInventoryCommand  `[GOGame]`
    - GOAuctionCommand  `[GOGame]`
        - GOAuctionCommandAuctionSlot  `[GOGame]`
        - GOAuctionCommandBidSlot  `[GOGame]`
        - GOAuctionCommandBuyout  `[GOGame]`
        - GOAuctionCommandCancelAuction  `[GOGame]`
        - GOAuctionCommandCreateNew  `[GOGame]`
        - GOAuctionCommandGetAuctions  `[GOGame]`
        - GOAuctionCommandGetBids  `[GOGame]`
        - GOAuctionCommandPlaceAuction  `[GOGame]`
        - GOAuctionCommandPlaceBid  `[GOGame]`
        - GOAuctionCommandSearch  `[GOGame]`
        - GOAuctionCommandWithdrawAuction  `[GOGame]`
        - GOAuctionCommandWithdrawBid  `[GOGame]`
    - GOInventoryCSRCommand  `[GOGame]`
    - GOInventoryCommandBilling  `[GOGame]`
    - GOInventoryCommandCondition  `[GOGame]`
    - GOInventoryCommandDamage  `[GOGame]`
    - GOInventoryCommandDecrement  `[GOGame]`
    - GOInventoryCommandDestroy  `[GOGame]`
    - GOInventoryCommandDurability  `[GOGame]`
    - GOInventoryCommandEquip  `[GOGame]`
    - GOInventoryCommandLoad  `[GOGame]`
    - GOInventoryCommandMoveSearch  `[GOGame]`
        - GOInventoryCommandMove  `[GOGame]`
    - GOInventoryCommandSendDataToClient  `[GOGame]`
    - GOInventoryCommandSetContainer  `[GOGame]`
    - GOInventoryCommandUnequip  `[GOGame]`
    - GOInventoryCommandUse  `[GOGame]`
    - GOMailCommand  `[GOGame]`
        - GOMailCommandCODPay  `[GOGame]`
        - GOMailCommandCODReturn  `[GOGame]`
        - GOMailCommandDelete  `[GOGame]`
        - GOMailCommandGetItem  `[GOGame]`
        - GOMailCommandGetMoney  `[GOGame]`
        - GOMailCommandNew  `[GOGame]`
            - GOMailCommandAddItem  `[GOGame]`
            - GOMailCommandAddMoney  `[GOGame]`
            - GOMailCommandCODSet  `[GOGame]`
            - GOMailCommandMoveAttachment  `[GOGame]`
            - GOMailCommandRecipientCheck  `[GOGame]`
            - GOMailCommandRemoveAttachment  `[GOGame]`
            - GOMailCommandSend  `[GOGame]`
        - GOMailCommandOpen  `[GOGame]`
        - GOMailCommandRetrieve  `[GOGame]`
    - GOPersonaCommand  `[GOGame]`
        - GOPersonaCommandClone  `[GOGame]`
        - GOPersonaCommandDestroy  `[GOGame]`
        - GOPersonaCommandLoad  `[GOGame]`
        - GOPersonaCommandNewEmpty  `[GOGame]`
        - GOPersonaCommandPurchaseSlots  `[GOGame]`
        - GOPersonaCommandRename  `[GOGame]`
        - GOPersonaCommandSave  `[GOGame]`
    - GORestrictedAbilityCommand  `[GOGame]`
    - GOTradeCommand  `[GOGame]`
        - GOTradeCommandAccept  `[GOGame]`
        - GOTradeCommandAddItem  `[GOGame]`
        - GOTradeCommandInitiate  `[GOGame]`
        - GOTradeCommandMoveItem  `[GOGame]`
        - GOTradeCommandRemoveItem  `[GOGame]`
    - GOTrainingInventoryCommand  `[GOGame]`
    - GOVendorCommand  `[GOGame]`
        - GOVendorCommandMail  `[GOGame]`

### GOAvatarCommand `[GOGame]`

- GOAvatarCommand  `[GOGame]`
    - GOAvatarCommandLoad  `[GOGame]`
        - GOAvatarCommandAbilities  `[GOGame]`
            - GOAvatarCommandAbilitiesRoleGame  `[GOGame]`
        - GOAvatarCommandAwards  `[GOGame]`
        - GOAvatarCommandChat  `[GOGame]`
        - GOAvatarCommandContainers  `[GOGame]`
        - GOAvatarCommandData  `[GOGame]`
            - GOAvatarCommandDataRoleGame  `[GOGame]`
        - GOAvatarCommandEquipment  `[GOGame]`
            - GOAvatarCommandEquipmentRoleGame  `[GOGame]`
        - GOAvatarCommandFaction  `[GOGame]`
        - GOAvatarCommandInventory  `[GOGame]`
        - GOAvatarCommandObelisk  `[GOGame]`
        - GOAvatarCommandPersona  `[GOGame]`
        - GOAvatarCommandPersonalOptions  `[GOGame]`
        - GOAvatarCommandSkillRank  `[GOGame]`
        - GOAvatarCommandTraining  `[GOGame]`
        - GOAvatarCommandValid  `[GOGame]`
    - GOInventoryCommand  `[GOGame]`
        - GOAuctionCommand  `[GOGame]`
            - GOAuctionCommandAuctionSlot  `[GOGame]`
            - GOAuctionCommandBidSlot  `[GOGame]`
            - GOAuctionCommandBuyout  `[GOGame]`
            - GOAuctionCommandCancelAuction  `[GOGame]`
            - GOAuctionCommandCreateNew  `[GOGame]`
            - GOAuctionCommandGetAuctions  `[GOGame]`
            - GOAuctionCommandGetBids  `[GOGame]`
            - GOAuctionCommandPlaceAuction  `[GOGame]`
            - GOAuctionCommandPlaceBid  `[GOGame]`
            - GOAuctionCommandSearch  `[GOGame]`
            - GOAuctionCommandWithdrawAuction  `[GOGame]`
            - GOAuctionCommandWithdrawBid  `[GOGame]`
        - GOInventoryCSRCommand  `[GOGame]`
        - GOInventoryCommandBilling  `[GOGame]`
        - GOInventoryCommandCondition  `[GOGame]`
        - GOInventoryCommandDamage  `[GOGame]`
        - GOInventoryCommandDecrement  `[GOGame]`
        - GOInventoryCommandDestroy  `[GOGame]`
        - GOInventoryCommandDurability  `[GOGame]`
        - GOInventoryCommandEquip  `[GOGame]`
        - GOInventoryCommandLoad  `[GOGame]`
        - GOInventoryCommandMoveSearch  `[GOGame]`
            - GOInventoryCommandMove  `[GOGame]`
        - GOInventoryCommandSendDataToClient  `[GOGame]`
        - GOInventoryCommandSetContainer  `[GOGame]`
        - GOInventoryCommandUnequip  `[GOGame]`
        - GOInventoryCommandUse  `[GOGame]`
        - GOMailCommand  `[GOGame]`
            - GOMailCommandCODPay  `[GOGame]`
            - GOMailCommandCODReturn  `[GOGame]`
            - GOMailCommandDelete  `[GOGame]`
            - GOMailCommandGetItem  `[GOGame]`
            - GOMailCommandGetMoney  `[GOGame]`
            - GOMailCommandNew  `[GOGame]`
                - GOMailCommandAddItem  `[GOGame]`
                - GOMailCommandAddMoney  `[GOGame]`
                - GOMailCommandCODSet  `[GOGame]`
                - GOMailCommandMoveAttachment  `[GOGame]`
                - GOMailCommandRecipientCheck  `[GOGame]`
                - GOMailCommandRemoveAttachment  `[GOGame]`
                - GOMailCommandSend  `[GOGame]`
            - GOMailCommandOpen  `[GOGame]`
            - GOMailCommandRetrieve  `[GOGame]`
        - GOPersonaCommand  `[GOGame]`
            - GOPersonaCommandClone  `[GOGame]`
            - GOPersonaCommandDestroy  `[GOGame]`
            - GOPersonaCommandLoad  `[GOGame]`
            - GOPersonaCommandNewEmpty  `[GOGame]`
            - GOPersonaCommandPurchaseSlots  `[GOGame]`
            - GOPersonaCommandRename  `[GOGame]`
            - GOPersonaCommandSave  `[GOGame]`
        - GORestrictedAbilityCommand  `[GOGame]`
        - GOTradeCommand  `[GOGame]`
            - GOTradeCommandAccept  `[GOGame]`
            - GOTradeCommandAddItem  `[GOGame]`
            - GOTradeCommandInitiate  `[GOGame]`
            - GOTradeCommandMoveItem  `[GOGame]`
            - GOTradeCommandRemoveItem  `[GOGame]`
        - GOTrainingInventoryCommand  `[GOGame]`
        - GOVendorCommand  `[GOGame]`
            - GOVendorCommandMail  `[GOGame]`

### GOPersonaCommand `[GOGame]`

- GOPersonaCommand  `[GOGame]`
    - GOPersonaCommandClone  `[GOGame]`
    - GOPersonaCommandDestroy  `[GOGame]`
    - GOPersonaCommandLoad  `[GOGame]`
    - GOPersonaCommandNewEmpty  `[GOGame]`
    - GOPersonaCommandPurchaseSlots  `[GOGame]`
    - GOPersonaCommandRename  `[GOGame]`
    - GOPersonaCommandSave  `[GOGame]`

### GOMailCommand `[GOGame]`

- GOMailCommand  `[GOGame]`
    - GOMailCommandCODPay  `[GOGame]`
    - GOMailCommandCODReturn  `[GOGame]`
    - GOMailCommandDelete  `[GOGame]`
    - GOMailCommandGetItem  `[GOGame]`
    - GOMailCommandGetMoney  `[GOGame]`
    - GOMailCommandNew  `[GOGame]`
        - GOMailCommandAddItem  `[GOGame]`
        - GOMailCommandAddMoney  `[GOGame]`
        - GOMailCommandCODSet  `[GOGame]`
        - GOMailCommandMoveAttachment  `[GOGame]`
        - GOMailCommandRecipientCheck  `[GOGame]`
        - GOMailCommandRemoveAttachment  `[GOGame]`
        - GOMailCommandSend  `[GOGame]`
    - GOMailCommandOpen  `[GOGame]`
    - GOMailCommandRetrieve  `[GOGame]`

### GOTradeCommand `[GOGame]`

- GOTradeCommand  `[GOGame]`
    - GOTradeCommandAccept  `[GOGame]`
    - GOTradeCommandAddItem  `[GOGame]`
    - GOTradeCommandInitiate  `[GOGame]`
    - GOTradeCommandMoveItem  `[GOGame]`
    - GOTradeCommandRemoveItem  `[GOGame]`

### GOVendorCommand `[GOGame]`

- GOVendorCommand  `[GOGame]`
    - GOVendorCommandMail  `[GOGame]`

### GOAuctionCommand `[GOGame]`

- GOAuctionCommand  `[GOGame]`
    - GOAuctionCommandAuctionSlot  `[GOGame]`
    - GOAuctionCommandBidSlot  `[GOGame]`
    - GOAuctionCommandBuyout  `[GOGame]`
    - GOAuctionCommandCancelAuction  `[GOGame]`
    - GOAuctionCommandCreateNew  `[GOGame]`
    - GOAuctionCommandGetAuctions  `[GOGame]`
    - GOAuctionCommandGetBids  `[GOGame]`
    - GOAuctionCommandPlaceAuction  `[GOGame]`
    - GOAuctionCommandPlaceBid  `[GOGame]`
    - GOAuctionCommandSearch  `[GOGame]`
    - GOAuctionCommandWithdrawAuction  `[GOGame]`
    - GOAuctionCommandWithdrawBid  `[GOGame]`

### GOMatchSurveyCommand `[GOGame]`

- GOMatchSurveyCommand  `[GOGame]`
    - GOMatchSurveyCommandAddSurvey  `[GOGame]`
    - GOMatchSurveyCommandGetSurvey  `[GOGame]`
    - GOMatchSurveyCommandSubmitAnswer  `[GOGame]`
    - GOMatchSurveyCommandSurveyDone  `[GOGame]`

### GOCLICommandsBase `[GOGame]`

- GOCLICommandsBase  `[GOGame]`
    - GOCLICommands  `[GOCLI]`
        - GOCombatCLICommands  `[GOCLI]`
        - GOSanctuaryCLICommands  `[GOCLI]`

### GOReferenceCountedObject `[GOGame]`

- GOReferenceCountedObject  `[GOGame]`
    - GOAbilityObserver  `[GOGame]`
        - GOAbilityUseStats  `[GOGame]`
        - GOCarryableInstance  `[GOGame]`

### GOSystemActor `[GOGame]`

- GOSystemActor  `[GOGame]`
    - GODBSystem  `[GOGame]`
        - GOArenaMailManager  `[GOGame]`
        - GOAvatarCacheDBThread  `[GOGame]`
        - GOAvatarLoadThread  `[GOGame]`
        - GOAvatarWorkThread  `[GOGame]`
        - GOAwardWorkThread  `[GOGame]`
        - GOBugCategories  `[GOGame]`
            - GOTicketCategories  `[GOGame]`
        - GOCSRWorkThread  `[GOGame]`
        - GOChatLogStore  `[GOGame]`
        - GOCombatDatabase  `[GOGame]`
        - GOFactionManager  `[GOGame]`
        - GOGameInfoWorkThread  `[GOGame]`
        - GOGamePlayers  `[GOGame]`
        - GOInputMapSaveThread  `[GOGame]`
        - GOLootCoffer  `[GOGame]`
        - GOMatchSurveys  `[GOGame]`
        - GOMobManager  `[GOAI]`
        - GOObeliskWorkThread  `[GOGame]`
        - GOPersonalOptionsSaveThread  `[GOGame]`
        - GOPlayerHelpTips  `[GOGame]`
        - GOPlayerStatisticSaveThread  `[GOGame]`
        - GOSocialListWorkThread  `[GOGame]`
        - GOSoulmarkSystem  `[GOGame]`
        - GOTicketingSystem  `[GOGame]`
        - GOTrainingManager  `[GOGame]`
    - GONullFieldManager  `[GOGame]`
    - GOTeamNodeManager  `[GOGame]`

