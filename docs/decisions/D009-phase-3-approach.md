# D009 — How to "rebuild the arena server from decompiled script"

**Date:** 2026-09-08 · **Status:** accepted

## Context

Phase 3's ROADMAP line is "rebuild a minimal arena server from decompiled
`GOCombatGame*` / `ServerFramework` script". That phrase has four readings and
they lead to very different work. Phase 1 + 2 fixed the constraints:

- No host route in the shipped binary (`server` commandlet + `?listen` both
  refuted, Phase 1 tests e/g).
- The arena server logic exists as UnrealScript in `GOGame.u`, behind a family of
  build-time `const`s the compiler folded to `if(false)`
  (`research/phase2/arena-client-server-split.md`).
- The native layer under those branches (DB, realm-master TCP link, bulk data,
  net perf) is C++ in `Fury.exe`, in no `.u` file.
- The arena wire protocol is standard UE3 `TcpNetDriver` on 7777.

Full option analysis: `research/phase3/README.md` ("The open decision").

## Decision

**Option C: write a fresh, standalone arena server that speaks UE3 replication,
using the decompiled script as the specification.** Not the shipped engine, not a
patched `.u` — a new program that reproduces the server-side flow the folded-out
branches describe (accept login, spawn a player controller equivalent, replicate
a pawn, process movement), with the native layer stubbed or fed canned data.

Sequenced as:

1. **B-spike first — DONE this session.** Before committing, settle whether
   Fury's two extra per-record `uint32`s (D003) are content checksums that would
   make an `EX_False`→`EX_True` byte-patch (Option B) unravel. Result: the
   **per-export trailing `uint32` is inert** (all 49,660 in `GOGame.u` + 11 in
   `ServerFramework.u` are `0x00000000`; the full export-table walk aligns exactly
   to `TotalHeaderSize`, so the parse is trustworthy). The **post-GUID
   per-package `uint32` is not a recognisable CRC32** over any obvious region
   (8 CRC variants + word sums × 10 regions × 3 packages, no hit); it looks like
   a per-build value. Its remaining unknown — does `Fury.exe` verify it on `.u`
   load — is a cheap **runtime** test (patch one byte, launch, watch for the
   Phase 1 "corrupt-files" panic), not more static work. Detail in
   `research/phase3/README.md`.
2. **Survey existing open-source UE3 server / netcode reimplementations** before
   writing our own netcode. If a usable one exists, Option C is built on top of
   it; if not, greenfield. This survey is the first task of the next session.
3. **Then build**, smallest slice first (one arena map, loopback, no auth).

## Alternatives rejected

- **Option A — recompile modified UnrealScript** (flip the `const`s in source,
  `Fury.exe make` a new `.u`). `make` / `editor` are gated the same way as the
  commandlets (Phase 1), and a rebuilt `.u` still has no server launch path in
  the binary. Dead unless something reopens it.
- **Option B — byte-patch the shipped `.u`** to flip the folded forks. The
  B-spike removed the per-export-checksum objection, but the launch-path
  objection stands (constraint 1): a patched `.u` is a server-shaped package with
  nowhere to run. Kept only as a cheap diagnostic probe (does the engine verify
  the post-GUID field), not as the Phase 3 route.
- **Option D — obtain a real UE3 licensee server toolchain** (an Epic licensee
  drop with server build support, or the "dusty DVDs" lead in ROADMAP's parked
  list — Tony Hilliam offered to ask ex-Auran staff to check archives). Would
  hand us a compilable engine with a working dedicated-server target and remove
  most of Option C's work. Out of our hands, slow, and consent/licence terms for
  a licensee SDK are a separate question from the client-material blessing we
  have. Not a plan; if it lands it supersedes this decision.

## Amendments

*(none yet)*
