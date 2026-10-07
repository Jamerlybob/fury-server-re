# `Fury.exe` (build 35256) — PE layout + offset↔VA cheatsheet

Recon pass, 2026-09-08. Parsed with `scripts/pe_sections.py` (hand-rolled, no
`pefile`). Reproduce:

```
python research/phase3/re/scripts/pe_sections.py "C:/FuryTest/build35256/Binaries/Fury.exe" --md
```

**Headline:** a plain 32-bit MSVC-2005 (linker 8.0) PE. `ImageBase 0x10900000`.
For the three sections that matter (`.text`, `.rdata`, `.data`) the on-disk
**file offset equals the RVA** (section RawOffset == VirtualAddress for all
three), so the only conversion you ever need is:

```
VA  = file_offset + 0x10900000        (in .text / .rdata / .data)
file_offset = VA - 0x10900000
```

`CONST` / `.rsrc` / `.reloc` sit 0x60000 lower on disk than in memory — not
relevant to any of the replication work.

## `Fury.exe`

| field | value |
|---|---|
| file size | 14 774 272 (0xE17000) |
| machine | 0x014C (i386, 32-bit) |
| linker version | 8.0 (MSVC 2005 / VC80) |
| TimeDateStamp | 0x4816DF61 → 2008-04-29 |
| **ImageBase** | **0x10900000** |
| EntryPoint | RVA 0x007D39CD / VA 0x110D39CD |
| SectionAlignment | 0x1000 |
| FileAlignment | 0x1000 |
| SizeOfImage | 0x00E77000 |

| section | RVA | VirtSize | RawOffset | RawSize | VA (base+RVA) | flags |
|---|---|---|---|---|---|---|
| `.text`  | 0x00001000 | 0x009D8652 | 0x00001000 | 0x009D9000 | 0x10901000 | CODE, EXEC, R |
| `.rdata` | 0x009DA000 | 0x002B9050 | 0x009DA000 | 0x002BA000 | 0x112DA000 | IDATA, R |
| `.data`  | 0x00C94000 | 0x000A65F4 | 0x00C94000 | 0x00047000 | 0x11594000 | IDATA, R, W |
| `CONST`  | 0x00D3B000 | 0x0000001F | 0x00CDB000 | 0x00001000 | 0x1163B000 | IDATA, R, W |
| `.rsrc`  | 0x00D3C000 | 0x00053C38 | 0x00CDC000 | 0x00054000 | 0x1163C000 | IDATA, R |
| `.reloc` | 0x00D90000 | 0x000E6EDA | 0x00D30000 | 0x000E7000 | 0x11690000 | IDATA, DISCARD, R |

Notes:
- `.text` is ~10.1 MB of code (VirtSize 0x9D8652). One flat code section — no
  separate engine/game split at the section level (Fury links UE3 engine + game
  into the single executable, as expected for a UE3 licensee title).
- `.data` VirtSize (0xA65F4) >> RawSize (0x47000): ~640 KB of zero-init BSS tail
  that has no file bytes. `rva_to_off` in the script returns `None` for RVAs in
  that tail — correct, there is nothing on disk there.
- `.reloc` is present and 0xE7000 bytes — the image is relocatable, so any
  absolute address embedded as an instruction immediate (what `xref_scan.py`
  searches for) is stored in the file at its **preferred base** (0x10900000 +
  RVA) and fixed up at load. Scanning the raw file for the preferred-base VA is
  therefore valid.

### offset ↔ VA cheatsheet

```
.text     file_off in [0x00001000, 0x009DA000)   VA = file_off + 0x10900000
.rdata    file_off in [0x009DA000, 0x00C94000)   VA = file_off + 0x10900000
.data     file_off in [0x00C94000, 0x00CDB000)   VA = file_off + 0x10900000
CONST     file_off in [0x00CDB000, 0x00CDC000)   VA = file_off + 0x10960000
.rsrc     file_off in [0x00CDC000, 0x00D30000)   VA = file_off + 0x10960000
.reloc    file_off in [0x00D30000, 0x00E17000)   VA = file_off + 0x10960000

VA → file_off:  file_off = VA - 0x10900000 - (sec.RVA - sec.RawOffset)
                (the bracket is 0 for .text/.rdata/.data, 0x60000 for the rest)
```

## `FuryLowSpec.exe` (cross-check binary)

Same engine, different renderer. Used only to confirm the replication strings
and function shapes are engine code, not renderer code (they are — see
`replication-candidates.md` §cross-check).

| field | value |
|---|---|
| file size | 13 565 952 (0xCF0000) |
| TimeDateStamp | 0x4816E696 → 2008-04-29 (≈2 h after `Fury.exe`) |
| **ImageBase** | **0x10900000** (same) |
| EntryPoint | RVA 0x00755EA1 / VA 0x11055EA1 |

| section | RVA | VirtSize | RawOffset | RawSize | VA |
|---|---|---|---|---|---|
| `.text`  | 0x00001000 | 0x00946762 | 0x00001000 | 0x00947000 | 0x10901000 |
| `.rdata` | 0x00948000 | 0x00236ED7 | 0x00948000 | 0x00237000 | 0x11248000 |
| `.data`  | 0x00B7F000 | 0x0009A184 | 0x00B7F000 | 0x00040000 | 0x1147F000 |
| `CONST`  | 0x00C1A000 | 0x0000001F | 0x00BBF000 | 0x00001000 | 0x1151A000 |
| `.rsrc`  | 0x00C1B000 | 0x00053C38 | 0x00BC0000 | 0x00054000 | 0x1151B000 |
| `.reloc` | 0x00C6F000 | 0x000DB9FA | 0x00C14000 | 0x000DC000 | 0x1156F000 |

Same `file_off == RVA` property for `.text/.rdata/.data`; same
`VA = file_off + 0x10900000`. `.text` is ~0x92000 smaller than `Fury.exe`'s
(different renderer backend), which shifts every engine function down by a
roughly constant delta (~0x6AE0 for the `UActorChannel` cluster — see the
cross-check table).

`FuryDX10.exe` (15.6 MB) was not parsed in this pass; it is the same engine with
the D3D10 renderer and is expected to match `Fury.exe` on all replication code.
