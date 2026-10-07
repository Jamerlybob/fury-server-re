# GOTXT `.bin` container format (Fury client build 35256)

Reverse-engineered 2026-09-08 (Phase 2). The per-record native serialiser is
stripped from the shipped script (`GOTXTAccess.cpptext` = `// Stripped`), so this
is a clean-room result. **Confidence: high** — the decoder in
`research/phase2/gotxt-decode.py` parses all **197** `GOGame/Content/Export/Client/*.bin`
files consuming **exactly to EOF**, landing exactly on a row boundary every time,
and every decoded value is sane (float ratios, readable strings, monotonic IDs).

`GOTXT` = Auran's typed-column table format. `GOTXTParser.uc` (the only
non-stripped piece) is just a `SplitString` CSV helper for the *text* round-trip
(`GOTXT::LoadFromTextFile`); the `.bin` is the cooked form and is what this
documents.

## Layout (all integers little-endian)

```
off  size  field
0    4     schemaEnd     always == 14 + colCount; offset where the index begins
4    4     dataOffset    offset of the row-data section
8    4     keyCount      number of PRIMARY keys == entries in the index
12   1     keyInfo       index-key descriptor (see below) - not needed to read rows
13   1     colCount
14   n     columnType[colCount]

[schemaEnd .. dataOffset)   random-access index: keyCount entries, each
                            = <key><u32 dataOffset-relative offset>. The key is
                            just column 0 (see keyInfo). Fully redundant with the
                            sequential section - the decoder skips it.

[dataOffset .. EOF)         the rows: for each row, every column serialised back
                            to back in schema order, no row header, no padding,
                            no alignment. Read sequentially until EOF.
```

### Column type codes

Only six appear across all 197 tables:

| code | type  | width | notes |
|------|-------|-------|-------|
| `01` | bool  | 1     | 0/1 |
| `02` | byte  | 1     | uint8; also how `enum` columns serialise |
| `08` | int32 | 4     | signed; very often a `CMN_StringTable` id |
| `0a` | float | 4     | IEEE-754 |
| `0b` | str   | var   | inline, NUL-terminated ANSI (Latin-1) |
| `0d` | wstr  | var   | inline, NUL-terminated UTF-16LE |

No `03`-`07`, `09`, `0c` in the shipped set. (`GetInt16` exists in the native API
per INVENTORY, but no shipped client table uses a 16-bit column.)

### `keyCount` is primary keys, not rows

For 183 tables `keyCount * rowWidth == EOF - dataOffset` exactly. The other **14**
have a **composite key**: the index is built on column 0 only, but the row data
carries the full key tuple, so there are more leaf rows than `keyCount`
(e.g. `EQU_ItemSetBonuses` 12 keys -> 224 rows keyed by
`(itemSetID, setCondition, itemRarityLevel)`;
`VND_ABI_VendorPackages` 162 -> 18 500). Reading to EOF handles both cases; the
decoder reports both numbers.

Composite-key tables: `AVA_DefaultInputMappings`, `CMN_TextSearch*` (x4),
`EQU_ItemSetBonuses`, `VFX_AbilityEvents`, `VFX_AbilityTracks`,
`VFX_AnimationContacts`, `VND_ABI_VendorPackages`, `VND_CNT_VendorPackages`,
`VND_ITM_VendorPackages`, `VND_PWN_Vendors`, `VND_REP_RepairCosts`.

## Open question - `keyInfo` (byte 12)

Not needed to extract data (the decoder never touches the index), logged per
the no-guess rule. Observed values: `0x00` (all 12 empty tables), `0x01` (45),
`0x02`-`0x06`, `0x08`-`0x0a`, and one-offs `0x10 0x11 0x19 0x1f 0x20 0x27`.
Working theory: **byte width of the key field in each index entry** -
`0x01` when column 0 is `byte`, `0x04` when it's `int32`, and for the six
string-keyed tables the value is the fixed key-buffer size
(`CMN_CLICommands` = `0x27` = 39, `AVA_InputKeyNames` / `AVA_DefaultInputMappings`
= `0x11` = 17, ...). The small odd values (`0x02 0x03 0x05 0x06 0x09 0x0a`) don't
fit a pure "column-0 width" reading and are still unexplained - possibly a
composite-key column count folded in. Not chased further; the index is redundant.

## Column names

The decompiled `struct native GOTXT_*` definitions in
`research/decompiled/GOGame/GOTXTAccess_*.uc` give ordered, named, typed fields
that line up 1:1 with the decoded columns. `gotxt-decode.py` binds a struct to a
table by **exact type-signature match** (string wildcards `0b`/`0d`) plus a name
similarity check, and drops each struct's trailing `var int PADDING;` (native
alignment slack, not a column). Result: **191 / 197** tables get real column
names; **6** tiny config tables have no typed `List<>()` accessor in the script
and fall back to positional `c0_int32` headers
(`AVA_AuthorityLevelDescriptions`, `AWA_AbilityTierModifiers`,
`AWA_GameTypeModifiers`, `CMN_GameParameters`, `CMN_LocaleParameters`,
`CMN_Fonts`). Per-table binding is recorded in `research/data/_manifest.md`.

One caveat: for a handful of 0-row tables (e.g. `CMN_Fonts`) the struct field
*order* doesn't match the schema type order, so names there are best-effort.

## Regenerating

```
python research/phase2/gotxt-decode.py
```

Needs a client copy at `GOGame/Content/Export/Client/` and the decompiled script
at `research/decompiled/`. Writes `research/data/*.tsv` (+ `loc/`, git-ignored)
and `research/data/_manifest.md`.
