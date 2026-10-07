# Server-authoritative GOTXT tables (not shipped in the client)

Phase 2 exit item. Derived 2026-09-08.

`GOTXTAccess.Initialise()` (`research/decompiled/GOGame/GOTXTAccess.uc:12`) sets
`basePath` to either `../GOGame/Content/Export/Server/` or `.../Client/` from a
build-time flag the compiler folded to false in this build (`if(false || false
|| false)` - same family of server/client `const`s as
`arena-client-server-split.md`). So the shipped `Client/` tree is the *client*
half of a split data set; the `Server/` tree is referenced by the code but was
never shipped.

**Method:** every `var native Object structInfo_<Table>;` declared across the
13 `GOTXTAccess_*.uc` classes (248 names) minus the 197 `.bin` files present in
`Content/Export/Client/`. 87 names remain (modulo one singular/plural spelling:
`structInfo_CMN_EssenceWarning` ↔ shipped `CMN_EssenceWarnings.bin`). Each has a
typed `struct native GOTXT_*` in the decompiled source giving its exact columns -
so we know the shape of every missing table, just not its rows.

Regenerate:
```
python - <<'PY'
import os,re,glob
shipped={os.path.basename(p)[:-4] for p in glob.glob('GOGame/Content/Export/Client/*.bin')}
info=set()
for p in glob.glob('research/decompiled/GOGame/GOTXTAccess*.uc'):
    info|=set(re.findall(r'structInfo_(\w+);',open(p,encoding='latin-1').read()))
print('\n'.join(sorted(info-shipped)))
PY
```

## The missing set, grouped

### Combat effect parameters - 39 tables (`GOTXTAccess_ABI_Effect`)

The bare-named ones: `ArmorRating` `Damage` `DamageAbsorption` `DamageIn`
`Healing` `Hold` `Knock` `Threat` `Gate` `Mirror` `Proxy` `Percentile`
`Resurrection` `Rush` `SapVital` `SizeSpeedModifier` `MovementModifier`
`Cancellation` `Counterspell` `EffectImmunity` `SpecialFlags` `SummonMinion`
`Transferal` `CoreValues` `GameRole` `Carryable` `ArmorEnchantment`
`WeaponEnchantment` `NullField`, plus the whole charge-manipulation family
(`Charge` `EnhanceCharges` `ReduceCharges` `MagnetizeCharges` `PullCharges`
`PushCharges` `ReverseCharges` `ReciprocalCharges` `SlickCharges`
`SmoothCharges` `WipeCharges` `ExchangeCharges`).

These hold the actual per-effect magnitudes / flags (see the
`struct native GOTXT_ABI_Effect_*` defs in `GOTXTAccess_ABI_Effect.uc`). The
client only ships the rendered *tooltips* (`ABI_EffectToolTips`), not the numbers.
**This is the core of what a combat rebuild must reconstruct.**

### Server ability tables - 7 (`GOTXTAccess_ABI`)

- `ABI_ServerAbilityData` - **80 fields** vs the client's `ABI_ClientAbilityData`
  (58). The extra columns are the combat-relevant ones: `locAbilityNameID`,
  `baseMagnitudeScale`, `isProjectile`, `deathMoveHPThreshold`, `stackID`,
  `effectClassTypeID`, `isInterruptedByDamage`, aggro wiring, `volumeDuration`,
  `botAbilityCategory`, ...
- `ABI_ServerAbilityTiers` - **18 fields** vs client's `ABI_ClientAbilityTiers`
  (8). Adds `hitBonus`, `Duration`, `recurrenceCount`, `Delay`,
  `logMetaEffectTypeID`, and six `*Aggro*` columns.
- `ABI_AbilityEffectData`, `ABI_AbilityEffectCategories` - which effects an
  ability/tier fires.
- `ABI_StackGroup`, `ABI_StackGrouping`, `ABI_PresetBuffTemplates`.

### PvE / mob data - 9 (`GOTXTAccess_MOB`)

`MOB_MobTemplates` `MOB_MinionClasses` `MOB_ControllerClasses`
`MOB_GroupTemplates` `MOB_GroupTemplateMembers` `MOB_Spawns`
`MOB_PatrolPathNodes` `MOB_Phases` `MOB_MobEventTables`. The entire data side of
the PvE stack in `GOAI.u`. Phase 6 authors these from scratch.

### Reward internals - 5 (`GOTXTAccess_REW`)

`REW_Measures` `REW_AbilityModifiers` `REW_RankPercentiles`
`REW_PlayerCountAdjustments` `REW_PersonaRankEssence`. The client ships only
`REW_Rewards` / `REW_RewardIcons` (what to show); the maths is server-side.

### Bot / FUN game-mode data - part of the 16 `CMN` tables

`CMN_BotConfiguration` `CMN_BotGameMapObjectives` (bot matchmaking + per-map
objectives - needed for the Phase 6 bots item), `CMN_FUNMobPowerLookup`
`CMN_FUNWavePackage` `CMN_PortalDefenseWave` `CMN_PortalDefenseWavePackage`
`CMN_WarzoneLoot` `CMN_MobPackages` (FUN / survival / portal-defense mode data).

### Other `CMN` server tables - 9

`CMN_DBErrorMessages` (DB error code → string id),
`CMN_DeathKillPoints` (score per rank/gametype), `CMN_EBBRankBonus`,
`CMN_GameRoles`, `CMN_GameMapSizes` / `CMN_GameMapSizeCategories`,
`CMN_MovementDamageIncreases`, `CMN_EssenceWarning(s)` (shipped, spelling only).

### Ops - 3 (`GOTXTAccess_SVR`)

`SVR_LogAnalysisMessages` `SVR_MultiRealmSanctuaries` `SVR_NotificationEmails`.
Backend operations config; not gameplay.

### Misc - 5

`AVA_BotAppropriateness` (which personas bots may use),
`AVA_VitalExchangeRates`, `AVA_HelpAlertGroup`,
`EQU_WearRate` / `EQU_SlotWearRate` (equipment durability model).

## Also: 36 shipped tables with no `structInfo_`

Loaded through the generic `GOTXTAccessSystems` row/value API, not a typed
`List<>()`. All expected: the 30 `*_DE/_FR/_RU` localisation files + the 6
positional config tables listed in `gotxt-format.md`.
