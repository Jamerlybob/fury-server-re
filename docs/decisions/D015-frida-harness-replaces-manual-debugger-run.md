# D015 — A headless Frida harness replaces the human-driven x32dbg run

**Date:** 2026-09-11 · **Status:** accepted

## Context

Milestone 4 debugging needs live observation of the retail client processing an
actor-channel bunch: static RE of `UActorChannel::ReceivedBunch` (7n(8)) got as
far as four ranked silent-drop candidates and could not choose between them
without watching the code run.

The plan from 7n(7)/(8) was a manual x32dbg session with James driving, written
up as `FOR-JAMES.md` §12: download x64dbg, load `Fury.exe`, set ~6 breakpoints
at fixed VAs, run to the actor bunch, read a register and note which address is
hit. It ran once (7n(7), cleared the package map). It is a keyboard job that
blocks on James being at the desk, and it does not fit remote / phone-driven
sessions at all.

Frida (`pip install frida frida-tools`) installs clean on the project's Python
3.14, injects cross-arch into the 32-bit client, and hooks the same fixed VAs
from a script. `Fury.exe` build 35256 is fixed-base (no ASLR), so the VAs are
exact with no runtime rebasing. A Python wrapper can also start the rebuilt
server and spawn the client, so the whole probe is one command.

## Decision

**Milestone-4 dynamic analysis is done with the Frida harness in
`research/phase3/re/frida/`, not a human-driven debugger.** `FOR-JAMES.md` §12
is marked superseded; its VA tables stay as reference. Running a probe is now an
orchestrator (Claude) task with no ticket and no human step. A manual x64dbg
session stays available as a fallback for anything Frida cannot reach (deep
single-stepping, memory-write breakpoints), but is not the default.

## Why

1. **Removes the only remaining human-in-the-loop step in milestone 4.** Probes
   can run in any session, including remote, without James at the machine.
2. **Reproducible and diffable.** The probe is a committed script and its output
   is text, not a screenshot of a debugger pane. Runs are comparable across
   sessions and the config lives in git.
3. **Faster iteration.** 7n(9) ran six probe variants in one session; the same
   as manual x32dbg passes would have been six separate James sessions.
4. **Same observational power for this class of question.** Reading a register
   at a fixed VA, checking which of N addresses is reached, dumping a struct
   field — Frida `Interceptor` + `Process.setExceptionHandler` cover all of it.

## Consequences

- New dependency for the RE workflow: `frida` / `frida-tools` (pip, dev-only,
  not shipped, not a server dependency). Noted in `research/phase3/re/frida/`.
- `check.py` and the ticket flow are unaffected — probes produce research notes
  and devlog posts, not `server/` code.
- Hook-spacing hazard: multiple `Interceptor` trampolines within ~0x40 bytes
  corrupt each other and can manufacture a bogus fault (seen once in 7n(9),
  around `0x10B3E23B`). The probe script carries a comment rule; probe one tight
  region per run.
- Complements D012 (shortcut route) and the 7n line of work. Supersedes only the
  workflow in `FOR-JAMES.md` §12, not any prior decision.

## Devlog

Post 33, "The Debugger That Runs Itself".
