# `Fury.exe` replication-code reconnaissance

Recon pass over the shipped client binary, 2026-09-08, in service of
**milestone 4** (the actor channel — `research/phase3/README.md` "Milestone 4
plan"). Milestone 4 needs the exact UE3 **actor-replication wire format for
build 35256**, which is native C++ in `Fury.exe` and absent from the
decompiled UnrealScript.

## What this pass is — and isn't

- **Is:** a Python-only sweep to (a) map `Fury.exe`'s PE layout, (b) pull the
  replication-relevant strings with their addresses, and (c) point a crude
  constant-xref at `.text` to get **candidate function entry addresses** for a
  later real disassembly pass.
- **Isn't:** a decode of the wire format. No disassembler is installed and none
  was used. Nothing here resolves the milestone-4 unknowns — it *locates* the
  code that does. Every function bound in `replication-candidates.md` is
  approximate and labelled with confidence.

Constraint (from the task): **Python stdlib only, no `pip install`, no
disassembler.** `pefile` is not installed, so the PE parser is hand-rolled.
`C:\FuryTest\` was read-only; `Fury.exe` was never run.

## Files

| file | what |
|---|---|
| `fury-exe-sections.md` | PE section table + `ImageBase` for `Fury.exe` and `FuryLowSpec.exe`, and the file-offset↔VA cheatsheet (for `.text/.rdata/.data`: `VA = file_off + 0x10900000`). |
| `replication-strings.tsv` | 119 filtered strings (`file_offset`, `va`, `encoding`, `section`, `string`). Filtered from the full `.rdata`+`.data` string set to replication-relevant hits only — **not** a raw dump. |
| `replication-candidates.md` | ~20 candidate function regions (C1–C15 + confirmed-present classes), each anchored to string xref(s), with approx bounds, prologue bytes, a hypothesised identity, and a confidence rating. Ends with a priority list for the Ghidra pass. |
| `scripts/pe_sections.py` | hand-rolled PE parser: DOS→PE→COFF→optional header→section table; `off_to_rva` / `rva_to_off` helpers. `--md` for the doc tables. |
| `scripts/extract_strings.py` | ASCII + UTF-16LE string extraction from `.rdata`/`.data`, filtered by a replication-term list + a noise-exclusion list. `--out file.tsv`. |
| `scripts/xref_scan.py` | for each anchor string: find `.text` bytes == LE(string VA), classify the preceding opcode, cluster refs, walk to nearest prologue / `ret`+pad, dump context. `--json` for machine-readable. |

## Reproduce

```
cd research/phase3/re/scripts
python pe_sections.py    "C:/FuryTest/build35256/Binaries/Fury.exe"
python extract_strings.py "C:/FuryTest/build35256/Binaries/Fury.exe" --out ../replication-strings.tsv
python xref_scan.py       "C:/FuryTest/build35256/Binaries/Fury.exe" --tsv ../replication-strings.tsv
# cross-check:
python xref_scan.py       "C:/FuryTest/build35256/Binaries/FuryLowSpec.exe" --tsv <lowspec tsv>
```

Requires only a local copy of the client (not committed). Python 3.14 used;
any 3.8+ works (stdlib only).

## What WAS learnable

1. **PE shape.** `Fury.exe` is a 32-bit MSVC-2005 PE, `ImageBase 0x10900000`,
   one 10 MB `.text`. For `.text/.rdata/.data` the file offset **equals** the
   RVA, so `VA = file_offset + 0x10900000` and back. Details +
   `FuryLowSpec.exe` in `fury-exe-sections.md`.

2. **The replication engine is all present and identifiable by string.**
   `UNetConnection`, `UChannel` / `UControlChannel` / `UActorChannel`,
   `UTcpNetDriver`, `UPackageMap` / `UPackageMapLevel` / `UPackageMapSeekFree`,
   `UPendingLevel` / `UNetPendingLevel`, `FInBunch` / `FOutBunch`,
   `A(GO)?(Game|Player)ReplicationInfo`, and a **Fury-custom native
   `GORelevancyManager`**. 119 kept strings; the load-bearing ones are the
   `UNetConnection::ReceivedPacket> … error: …` family (they name `ChType`,
   `ChIndex`, "bunch header", "bunch missing ack", "create channel of unknown
   type") and `Attempt to replicate '%s' while already replicating that
   Actor!` (the `ReplicateActor` marker).

3. **Candidate entry addresses for the milestone-4 functions** — see
   `replication-candidates.md`. Best-confidence hits:
   - `UActorChannel::ReplicateActor` ≈ VA **0x10B3E0F0** (the property-block
     writer — one function covers the channel-open record, the
     `(handle,value)*` block, the `Role`/`RemoteRole` swap, and
     `bNetInitial`/`bNetOwner`/`bNetDirty` gating).
   - `UNetConnection::ReceivedPacket` ≈ VA **0x10970610** (+ a 2nd reader at
     **0x10971AC0**) — packet id, ACK history, bunch-header loop.
   - `UChannel::ReceivedBunch` ≈ VA **0x10B3B470**.
   - `UActorChannel::ReceivedBunch` ≈ VA **0x10B3FB80** (the reader).
   - `UPackageMap::SerializeObject` base **assert stub** ≈ VA **0x10D7E890**
     (NOT the serializer — the real one is the `UPackageMapLevel` virtual
     override; resolve its vtable from `.?AVUPackageMapLevel@@` at `.data` VA
     0x115B8320). Real resolve path near `PackageResolveFailed` ≈ VA
     **0x10D2C4E0**.

4. **Package-map scheme — strong hint, not yet proof.** `UPackageMapLevel` +
   the ASCII control verb `HAVE GUID=%s GEN=%i` are present; **no `FNetGUID` /
   `NetGUID` / `UPackageMapClient` string exists in either binary.** That is
   the signature of the **classic pre-UDK UE3 package map** (package GUID +
   generation negotiated over the control channel, object refs on the wire as
   cook-time per-package net indices) rather than the 2009+ runtime-NetGUID
   scheme. Recorded as an **inference to confirm by disassembly** (project
   rule 4), not baked anywhere.

5. **Cross-check holds.** The four standout functions are byte-identical in
   size and internal layout between `Fury.exe` and `FuryLowSpec.exe` (different
   renderer, different build timestamp) → they are stock UE3 engine code, and
   the anchors are real. Table in `replication-candidates.md`.

## What was NOT learnable in this pass (needs a real disassembler)

- **Any actual wire-format detail.** The property-handle bit width and how it's
  derived, the terminator encoding, per-type value serialisation (`FVector`
  quantisation, `FRotator` byte-angles, bool-as-bit, object-ref, `FString`,
  `FName`, struct, dynamic-array index), the channel-open record's exact field
  order, the `Role`/`RemoteRole` swap mechanics, the `bNetInitial` gating — all
  of it lives inside the C-code of C6 / C7 / C1 and is not readable from
  strings or byte scans.
- **The ACK-history bitfield format** (milestone-4 unknown #5) — the code is at
  C1 (VA 0x10970610) but its layout needs the disassembly.
- **Which package-map scheme** (unknown #4) — hinted (point 4) but the encoding
  is in the `UPackageMapLevel::SerializeObject` override, unread.
- **Exact function boundaries.** `xref_scan.py`'s prologue/epilogue walk is
  heuristic; x86 has no reliable "function starts here" marker without
  disassembly (a `C3` byte can be `ret` or the tail of `cmp eax,ebx`). Treat
  every range as "the ref VA is inside a function that starts at-or-before the
  listed prologue".

## Next — done 2026-09-08

That Ghidra pass has happened. Its output supersedes this recon's *identity
guesses* (the addresses and strings here are still good; several of the "this
function is X" hypotheses were wrong):

- **`wire-format.md`** — the decoded spec: channel-open record, property
  `(handle,value)` block + per-type value serialization, `bNetInitial`/
  `bNetOwner`/`bNetDirty` gating, package-map object references, the bunch
  header from the read side, and the (non-existent) ACK history.
- **`function-map.md`** — `FUN_` ↔ real UE3 names with evidence and confidence,
  plus an explicit correction table for `replication-candidates.md`.
- **`scripts/GhidraVtableAndTargets.java`** — the RTTI vtable dumper that did
  most of the naming work, plus the extra decompile targets. Run it the way its
  header comment says; decompiled `.c` lands in `C:\FuryTest\tools\decomp-out\`
  (not committed).
