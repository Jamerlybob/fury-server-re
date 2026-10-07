# D003 — Decompiler toolchain for build 35256

**Date:** 2026-09-07 · **Status:** accepted · build confirmed 2026-09-08 (see addendum + `research/phase2/README.md`)

## Context

Phase 2 needs readable UnrealScript out of `GOGame/ScriptFinalRelease/*.u`. Fury
is an early UE3 licensee build. The 2026-09-07 audit parsed the package headers
directly, so the target is now precisely known.

## Package header facts (measured)

| Field | Value |
|---|---|
| Signature | `0x9E2A83C1` (stock) |
| FileVersion | **407** |
| LicenseeVersion | **36** |
| EngineVersion | 2797 |
| CookerVersion | **0** — uncooked, editor-format (no seekfree) |
| `GOGame.u` | 24,792 names / 49,660 exports / 1,004 imports |

**The one deviation from stock UE3 v407:** immediately after the 16-byte package
GUID there is an extra 4-byte field (per-package, e.g. `0x79BE8EC9` in `Core.u`,
`0x78605B61` in `GOGame.u`, `0x2FFA0BF1` in `Engine.u` — looks like a checksum).
Consume that `uint32` and the remaining header (generations, EngineVersion,
CookerVersion, compression flags, name table with 8-byte name flags) parses as
stock. The name table reads cleanly (`Core.u` opens `!`, `!=`, `$`, `$=`, `%`,
`&`, `&&`, … — correct UnrealScript operator names).

## Decision

Use **UE Explorer backed by a custom build of `EliotVU/Unreal-Library` (UELib)**:

1. Clone `EliotVU/Unreal-Library`, `develop` branch (licensee support lives there).
2. Register a build for `(FileVersion 407, LicenseeVersion 36)` that reads the
   extra `uint32` after the package GUID.
3. Build the DLL; point UE Explorer (`UE-Explorer/UE-Explorer`) at it.
4. Trial on `GOEffect.u` (168 KB) then `GOGame.u` (9.5 MB). Success = classes,
   function bodies and `state` blocks come out readable.

Stock UE Explorer has **no** entry at 407 (nearest: Stranglehold 375/025, MoH:
Airborne 421/011) and will misparse Fury at the GUID — that is expected, and is
the one-field fix above, not a dead end.

## Fallbacks, in order

1. If bytecode **tokens** also diverge, diff against MoH: Airborne's 421/011
   token table.
2. Read existing licensee forks for how they registered builds:
   `HyenaCoding/Unreal-Library-Gigantic`, `pablo8954/Unreal-Library-Arkham`.
3. For **cataloguing only** (class hierarchy, function names, package contents)
   we don't need full bytecode decompilation — a Python export-table walker is
   enough, and the header already proves it parses.

## Alternatives rejected

- **Stock UE Explorer as-is** — no 407 support, misparses at the GUID.
- **UModel/UEViewer** — content viewer, not a script decompiler.

## Phase 2 build addendum (2026-09-08) — not the Decision, just what we found

The decision holds. Two refinements from actually building it:

1. **.NET 10.0.302 builds stock UELib unmodified** — the "older TFM" worry in the
   Context was unfounded; `develop` already multi-targets `net10.0`. Clone with
   full history (`--depth 1` breaks Nerdbank.GitVersioning).
2. **The GUID deviation is not the only one.** Each `FObjectExport` also carries
   one extra trailing `uint32` (stock v407 has nothing there — PackageFlags in
   exports arrives at v475). Same fix shape: consume it when build is Fury. The
   working patch (`csproj` define + `[Build(407,36)] Fury` + the two 4-byte
   reads) is `research/phase2/uelib-fury-build35256.patch`.

Status after session 1: **function bodies decompile.** Four Fury deltas found
and patched — post-GUID `uint32`, per-export trailing `uint32`, CLI init flags,
and (the "#1 risk") one extra operand byte on the `EX_StructMember` bytecode
token (`IsModification`, which stock UE3 only adds at v433; Auran backported it
to 407). No token-table remap — the MoHA 421/011 diff was not needed.
Spot-check: 8/10 arena-server functions in `GOGame.u` decompile to full readable
script. Remaining: Fury native-function name table (`__NFUN_150__` → `<`),
`FPropertyTag` size delta, `UEnum.FormatNames` NRE, ~20% of functions.
Detail: `research/phase2/README.md`.

Status after session 1 part 2 (same day): **whole codebase decompiled to
`research/decompiled/` — 2002 `.uc` files, 0 `__NFUN`, 0 `@NULL`.** Two more
deltas (5 and 6 of the licensee pattern):

5. Fury's native typed-integer property classes (`AvatarIDProperty`,
   `GroupIDProperty`, `GuildIDProperty`, `TeamIDProperty`) + a native
   `DoubleProperty`. Stock UELib → `UnknownObject` → `InvalidCastException` in
   `UStruct.Deserialize`. This, not a byte delta, was why the 8/10 sample
   flattered: `GORealmMasterLink` (the master-server link class) was 111/150
   broken. Register the four ID types as `UIntProperty`; add
   `UDoubleProperty : UFloatProperty`. → `GORealmMasterLink` 150/150.
6. Cross-package native names: `FURYNATIVES=1` CLI scan of sibling `.u` files
   builds an in-memory `NativesTablePackage` (203 tokens) so `$ @ Repl < ==`
   render by name.

Plus a `batch` CLI command (`obj batch <winPath>`). ~68 classes (~3%) still
`threw` — all `defaultproperties` value-size mismatches on particle/sound/UI
classes; headers + `var`s + **all function bodies** still emit. No server-logic
class affected. The `FPropertyTag` struct-default delta is the one real
remaining unknown and is **not** on the Phase 2 critical path.
