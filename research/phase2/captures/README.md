# captures/

Saved terminal output for the "before/after" GIFs in the two Phase 2 decompiler
blog posts. Generated once by reverting a single fix in the UELib fork, running
the command, saving the output, and restoring the fork. You should not need to
regenerate these.

Use them via `research/phase2/gif-captures.sh <n>` (see `docs/FOR-JAMES.md`
section 5). "AFTER" output for most clips comes live from `research/decompiled/`.

| file | shows |
|---|---|
| `04-notifyplayerlogin-BEFORE.txt` | `GOCombatGame.NotifyPlayerLogin` crashing the byte-code walker before the `EX_StructMember` one-byte fix (post 1) |
| `01-gorealmmaster-BEFORE.txt` | all 111 `GORealmMasterLink` functions that failed with `InvalidCastException` before the typed-int-property fix (post 2) |
| `01-gorealmmaster-AFTER.txt` | the same run after the 4-line fix: 0 failures, 150/150 (post 2) |
| `02-socialaddfriend-BEFORE.txt` / `-AFTER.txt` | one of those functions, full exception vs clean output |
| `03-initgame-BEFORE-nonatives.txt` | `GOACGame.InitGame` with `__NFUN_231__(...)` placeholders |
| `03-initgame-AFTER-natives.txt` | the same with `Repl` / `$` / `LogInternal` resolved (post 2) |
