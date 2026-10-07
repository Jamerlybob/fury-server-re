# D012 — Milestone 4 uses the shortcut route (non-`GOCombatGame` game class)

**Date:** 2026-09-08 · **Status:** accepted

## Context

Phase 2's `GOPostLogin` trace (`research/phase3/README.md` step-2 log, devlog
post 17) found two routes from "client connects" to "a pawn stands in the map and
replicates":

- **Faithful.** Reproduce the real arena flow: fake the `GORealmMasterLink`
  persona push, run `AddPlayer` → `CreateDisconnectedController` (spawns a
  `GOCombatAvatar` on a server-chosen player start, possessed by a placeholder),
  stub `GOBulkDataManager`, stand in for the 12-command `GODBAccess`
  `LoadAvatarDBData`; the client's login then re-possesses. Keeps
  `GAME=GOGame.GOCombatGameEL1`, which post 20 proved the client accepts.
- **Shortcut.** Tell the client a game class that is a `GOGameInfo` subclass but
  **not** `GOCombatGame`. `GOGamePlayers.NotifyPlayerLogin` then takes its
  `if(GOCombatGame(WorldInfo.Game) == none)` branch
  (`GOGamePlayers.uc:694-704`) → stock `WorldInfo.Game.RestartPlayer(Controller)`
  → `SpawnDefaultPawnFor` + possess, client-side. No disconnected controller, no
  `LoadAvatarDBData`, no `GODBAccess`, and no need for server-side player-start
  coordinates.

The choice was deliberately deferred (`research/phase3/README.md`, rule 4) until
there was a live client at a server and the actor-replication wire format was
known — because the wire format was expected to be the thing that decided it.

Inputs now available:

- **4e (client net logging) is dead** — retail `Fury.exe` is log-stripped
  (`FINAL_RELEASE`), so there is no per-bunch narration to debug an experimental
  route against. Coarse signals only (traffic change / load-screen exit /
  minidump).
- **The wire format is fully decoded** (`research/phase3/re/wire-format.md`,
  devlog post 21): channel-open record, property `(handle,value)` block, object
  references as actor-channel indices, `ChType` header field, no ACK history.

## Decision

**Take the shortcut route.** Milestone 4's `WELCOME` names a non-`GOCombatGame`
`GOGameInfo` subclass with a real `DefaultPawnClass`, so the client's engine
spawns and possesses the pawn itself on the stock path. Keep the faithful route
as a **one-run fallback**, not a parallel build.

## Why

1. **The wire format is the entire cost of milestone 4, and it is identical on
   both routes.** The decode (post 21) showed the client's requirements are
   purely wire-level: a correct package-map net-index space, a correct per-class
   handle space, one channel per actor opened in dependency order
   (GRI → PRI → PC → Pawn). None of that is simplified by the faithful path.
2. **The faithful path only adds fakes.** It needs a `GORealmMasterLink` persona
   stub, a `GOBulkDataManager` no-op, a `LoadAvatarDBData` / `GODBAccess`
   stand-in, and player-start coordinates parsed out of `EL1_Mortem.fmap` with
   the UELib fork. The shortcut needs none of these.
3. **The one thing the faithful path buys is free anyway.** Its payoff is a pawn
   spawned server-side on a real player start. But `wire-format.md` §1 shows the
   spawn position is just the `FVector` the server writes into the channel-open
   record — we choose it. For the Phase 3 bar ("I can move"), where the pawn
   stands is irrelevant.
4. **Debuggability.** With no client-side logging (4e), a smaller native surface
   means fewer independent things that can silently wedge the client.

## Risk and the fallback

The shortcut assumes the client accepts a non-combat `GAME=` class while loading
a combat map (`EL1_Mortem`). It might require the two to agree.

This is a ~30-second probe: send the `WELCOME` with the alternate class, launch
the client, watch for `OnMapChangeStart` + `JOIN` (as in post 20) versus a
refusal. If it refuses: fall back to `GOGame.GOCombatGameEL1` (already proven in
post 20) and build the reservation `Players[]` slot + persona stub. The decode
did not make that fallback any more expensive than it was before.

## Consequences

- Milestone 4 build order follows `wire-format.md` "What this means for the
  milestone-4 build": generalise the bunch writer (`ChType`), reliable-delivery
  bookkeeping, the package map, an `FClassNetCache` equivalent, the value
  serializers, a `ReplicateActor` equivalent, channels opened GRI → PRI → PC →
  Pawn.
- `GODBAccess` / `LoadAvatarDBData` stays entirely out of Phase 3 unless the
  fallback fires.
- The faithful route is not deleted from the plan; it is the documented
  contingency.
