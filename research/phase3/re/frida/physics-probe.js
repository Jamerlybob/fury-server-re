'use strict';
// m4 7o(13) continued: does the Pawn's native Physics byte ever leave
// PHYS_Falling (2), and does its Location.Z stabilize, once it's spawned
// standing on real ground (the "Deathschool" GOPlayerStart) with no WASD
// input at all? (research/phase3/README.md 7o(13) hypothesis: the pawn never
// transitions to PHYS_Walking because nothing in script sets it and the
// native floor-trace tick may not be resolving it either.)
//
// No static UProperty::Offset RE was done for this pass -- both offsets are
// found empirically, live, per the no-guess rule:
//   - Location: UWorld::SpawnActor (0x109C4FC0, RE'd m4 7n(10)) is hooked for
//     its return value (ActorBase, EAX per the existing confirmed call-site
//     disassembly) and its first stack arg (Class, per the confirmed
//     `SpawnActor(Template->GetClass(), ..., Loc, Rot, Template, ...)`
//     call-site shape in wire-format.md SS1). Once the Pawn's ActorBase is
//     identified (Class name resolved via the same GNames-scan technique
//     processevent-probe.js already validated), a Memory.scanSync for the
//     exact 12-byte float32 LE triplet of ArenaActors.cs's SpawnLocation
//     (X=-6470.0273438,Y=3197.3193359,Z=4311.3168945) finds Location's real
//     byte offset by exact match, not assumption.
//   - Physics: no distinctive constant to scan for (EPhysics is a small byte
//     enum). Instead: snapshot the first 0x800 bytes of the actor at spawn,
//     collect every offset whose byte value is <=8 (PHYS_* range) outside the
//     Location/Rotation span, then poll all of them over ~12s and report any
//     that actually change value. A real Physics transition (Falling=2 ->
//     Walking=1) shows up as one of these candidates changing; if none do,
//     that's evidence Physics is stuck for the whole window, matching the
//     live "almost parabolic" symptom (minus WASD, not simulated this pass --
//     see physics-run.py's header note).
//
// Fury.exe build 35256: fixed-base 32-bit image (0x10900000, no ASLR).

const BASE = ptr('0x10900000');
const LO = ptr('0x10900000'), HI = ptr('0x11600000');
function va(x) { return BASE.add(x - 0x10900000); }
let seq = 0;
function log(tag) { seq++; send({ seq: seq, tag: tag, tid: Process.getCurrentThreadId(), t: Date.now() }); }
function u32(p) { try { return p.readU32(); } catch (e) { return null; } }
function u8(p) { try { return p.readU8(); } catch (e) { return null; } }
function f32(p) { try { return p.readFloat(); } catch (e) { return null; } }
function hx(v) { return (typeof v === 'number') ? '0x' + (v >>> 0).toString(16) : '' + v; }

Process.setExceptionHandler(function (d) {
  const pc = d.context.pc;
  const inFury = pc.compare(LO) >= 0 && pc.compare(HI) < 0;
  if (d.type !== 'access-violation' && !inFury) return false;
  let bytes = '';
  try { bytes = hexdump(pc.sub(16), { length: 40, header: false, ansi: false }); } catch (e) { bytes = '<unreadable>'; }
  send({ seq: ++seq, tag: 'EXCEPTION ' + d.type + '  pc=' + pc + (inFury ? ' (Fury+' + pc.sub(BASE) + ')' : '') + '\n' + bytes });
  return false;
});

function hook(addr, name, onEnter, onLeave) {
  try { Interceptor.attach(va(addr), { onEnter: onEnter, onLeave: onLeave }); send({ attach: name, ok: true }); }
  catch (e) { send({ attach: name, ok: false, err: '' + e }); }
}

// Same minimal ReceivedBunch/success-exit hooks as possession-probe.js, kept
// only for timing/context in the trace -- not load-bearing for this probe.
let rb = 0;
hook(0x10B3E0F0, 'ActorChannel::ReceivedBunch',
  function () { rb++; log('[' + rb + '] ENTER ReceivedBunch'); },
  function (ret) { log('[' + rb + '] RETURN'); });
hook(0x10B3EA05, 'success-exit', function () { log('  -> SUCCESS exit 0x10B3EA05'); });

// UWorld::SpawnActor (FUN_109C4FC0, RE'd m4 7n(10)/(7n(8)). 7o(13) physics
// pass: headless-decompiled fresh (GhidraDecompileVA.java) to get the real
// arg slots, since the first live run here found every call resolving to the
// same wrong "Class" name ("TheWorld", the Level's own name -- see
// research/phase3/README.md 7o(13)). The decompile's own NULL-return checks
// (`param_3==0`; `param_3+0xb8 & 0x2000000` deprecated; `param_3+0xb8 & 0x1`
// abstract) match the three already-CONFIRMED SpawnActor NULL conditions
// exactly, which pins **Class = param_3 = the *second* stack arg**, i.e.
// Frida args[1] here (param_1 is `this` via thiscall ECX, param_2 -- args[0]
// -- is something else, plausibly Level: it explains the wrong-but-consistent
// "TheWorld" read). Return value unchanged: EAX, matching the caller's own
// `MOV EDI,EAX` at 0x10B3E216.
const spawned = []; // { classIdx, actor }
hook(0x109C4FC0, 'UWorld::SpawnActor',
  function (args) { this.klass = args[1]; },
  function (ret) {
    if (ret.isNull()) { log('SpawnActor -> NULL'); return; }
    // Snapshot into a plain NativePointer: Frida's onLeave `retval` is a
    // reusable InvocationReturnValue tied to the hook's call machinery, not a
    // stable value -- storing the object itself for later (afterSpawns runs
    // ~6s and ~13 more SpawnActor calls later) silently reads back whatever
    // it was last mutated to (seen live: every stored entry read back as
    // Actor@0x0 the first time this was tried, 7o(13) physics pass).
    const actor = ptr(ret.toString());
    const classIdx = u32(this.klass.add(0x2c));
    spawned.push({ classIdx: classIdx, actor: actor });
    log('SpawnActor  Class#=' + hx(classIdx) + '  -> Actor@' + actor);
    if (spawned.length === 1) setTimeout(afterSpawns, 6000);
  });

// --- GNames: same scan+verify technique as processevent-probe.js (7o(7)/(8)) ---
let gnames = null;
function matchNone(entry) {
  for (let off = 0; off <= 0x20; off += 4) {
    const s = entry.add(off);
    try {
      if (s.readU32() === 0x656e6f4e && s.add(4).readU8() === 0) return { off: off, wide: false };
      if (s.readU32() === 0x006f004e && s.add(4).readU32() === 0x0065006e && s.add(8).readU16() === 0)
        return { off: off, wide: true };
    } catch (e) { return null; }
  }
  return null;
}
function nameString(idx) {
  if (!gnames || idx === null || idx < 0 || idx >= gnames.num) return null;
  try {
    const entry = gnames.data.add(idx * 4).readPointer();
    if (entry.isNull()) return null;
    const s = entry.add(gnames.layout.off);
    return gnames.layout.wide ? s.readUtf16String(128) : s.readCString(128);
  } catch (e) { return null; }
}
function resolveNames() {
  let maxIdx = 0;
  spawned.forEach(function (s) { if (s.classIdx !== null && s.classIdx > maxIdx) maxIdx = s.classIdx; });
  const candidates = [];
  Process.getModuleByName('Fury.exe').enumerateRanges('rw-').forEach(function (r) {
    for (let a = 0; a + 12 <= r.size; a += 4) {
      const p = r.base.add(a);
      let data, num, max;
      try { data = p.readPointer(); num = p.add(4).readS32(); max = p.add(8).readS32(); } catch (e) { continue; }
      if (num <= maxIdx || num > 0x400000 || max < num || data.isNull()) continue;
      let e0;
      try { e0 = data.readPointer(); } catch (e) { continue; }
      const layout = matchNone(e0);
      if (layout) candidates.push({ tarray: p, data: data, num: num, layout: layout });
    }
  });
  log('GNames search: ' + candidates.length + ' candidate(s), max seen Class#=' + hx(maxIdx));
  if (candidates.length !== 1) { log('GNames: not exactly one candidate, class names left unresolved'); return false; }
  gnames = candidates[0];
  return true;
}

// --- The physics/location scan, once GNames + the Pawn's ActorBase are known ---
// ArenaActors.cs SpawnLocation, float32 LE: X=-6470.0273438 Y=3197.3193359 Z=4311.3168945
const SPAWN_X = -6470.0273438, SPAWN_Y = 3197.3193359, SPAWN_Z = 4311.3168945;
const LOC_PATTERN = '38 30 ca c5 1c d5 47 45 89 ba 86 45';
// 0x1000 forward from ActorBase came up empty on the first live try (7o(13)
// physics pass) -- GOCombatAvatar carries a lot more than base Actor state
// (GOAvatar/GOCombatPawn/GOPawn/GOCombatAvatar's own vars + components), so
// widened well past that, still bounded by whatever heap range actually
// contains the object (Process.findRangeByAddress below).
const SCAN_CAP = 0x20000;
const SNAPSHOT_RADIUS = 0x400; // window around the found Location offset to hunt Physics candidates in
const POLL_MS = 300, POLL_DURATION_MS = 12000;

function afterSpawns() {
  if (!resolveNames()) { log('afterSpawns: aborting, class names unresolved'); return; }
  const rows = spawned.map(function (s) {
    return '  Class#=' + hx(s.classIdx) + ' "' + nameString(s.classIdx) + '"  Actor@' + s.actor;
  });
  log('spawned actors (' + spawned.length + '):\n' + rows.join('\n'));

  const pawns = spawned.filter(function (s) { return nameString(s.classIdx) === 'GOCombatAvatar'; });
  if (pawns.length !== 1) { log('expected exactly 1 GOCombatAvatar spawn, got ' + pawns.length + ' -- aborting scan'); return; }
  const pawnBase = pawns[0].actor;

  let range;
  try { range = Process.findRangeByAddress(pawnBase); } catch (e) { range = null; }
  const capByRange = range ? Math.min(SCAN_CAP, range.base.add(range.size).sub(pawnBase).toInt32()) : SCAN_CAP;
  log('Pawn ActorBase=' + pawnBase + '  containing range base=' + (range ? range.base : '?') +
      ' size=' + (range ? hx(range.size) : '?') + '  scan cap=' + hx(capByRange));

  let exact = [];
  try { exact = Memory.scanSync(pawnBase, capByRange, LOC_PATTERN); } catch (e) { log('Memory.scanSync failed: ' + e); }
  let offs = exact.map(function (m) { return m.address.sub(pawnBase).toInt32(); });
  let how = 'exact 12-byte match';
  if (offs.length === 0) {
    // Exact match empty at 0x20000 forward (7o(13) physics pass, live) --
    // FVector::SerializeCompressed (wire-format.md SS1/SS2.2) most likely
    // quantizes to some fixed resolution on the wire, so the client's
    // decompressed float need not be bit-identical to what ArenaActors.cs
    // sent, just close to it. Fall back to an approximate, 3-component
    // float scan (tolerance chosen well under 1 unit... widened to 5 units
    // here since -6470/3197/4311 are large, distinctive magnitudes -- a
    // false positive within 5 units of all three simultaneously is
    // vanishingly unlikely).
    const TOL = 5.0;
    for (let o = 0; o + 12 <= capByRange; o += 4) {
      const x = f32(pawnBase.add(o)), y = f32(pawnBase.add(o + 4)), z = f32(pawnBase.add(o + 8));
      if (x === null || y === null || z === null) continue;
      if (Math.abs(x - SPAWN_X) <= TOL && Math.abs(y - SPAWN_Y) <= TOL && Math.abs(z - SPAWN_Z) <= TOL) offs.push(o);
    }
    how = 'approximate float match (tol=' + TOL + ')';
  }
  if (offs.length === 0) { log('Location NOT found (exact or approximate) within +' + hx(capByRange) + ' of ActorBase'); return; }
  const locOff = offs[0];
  log('Location match(es) via ' + how + ': ' + offs.length + '  first at +' + hx(locOff) +
      (offs.length > 1 ? '  (ambiguous -- ' + offs.map(function (o) { return '+' + hx(o); }).join(', ') + ')' : ''));

  // Candidate Physics bytes: snapshot a window around the Location offset
  // just found (+-SNAPSHOT_RADIUS, clamped to the actor's real range), keep
  // every offset whose value is <=8 (EPhysics's plausible range) and outside
  // the 12-byte Location span.
  const snapLo = Math.max(0, locOff - SNAPSHOT_RADIUS);
  const snapHiRange = range ? range.base.add(range.size).sub(pawnBase).toInt32() : locOff + SNAPSHOT_RADIUS;
  const snapHi = Math.min(locOff + SNAPSHOT_RADIUS, snapHiRange);
  const snap0 = new Map();
  for (let o = snapLo; o < snapHi; o++) snap0.set(o, u8(pawnBase.add(o)));
  const candidates = [];
  for (let o = snapLo; o < snapHi; o++) {
    if (o >= locOff && o < locOff + 12) continue;
    const v = snap0.get(o);
    if (v !== null && v <= 8) candidates.push(o);
  }
  log('Physics candidates in [+' + hx(snapLo) + ', +' + hx(snapHi) + ') with value <=8, excluding Location: ' +
      candidates.length + '\n  ' + candidates.map(function (o) { return '+' + hx(o) + '=' + snap0.get(o); }).join(', '));

  // Poll: Location.Z (locOff+8) always; candidate bytes only while unchanged
  // from their snap0 value (drop a candidate the first time it's read, to
  // keep the per-tick send() cheap -- 7o(7)'s lesson about hook/log volume
  // applies here too even though this is a poll, not a hook).
  const zSeries = [];
  const changes = [];
  let live = candidates.slice();
  const t0 = Date.now();
  const timer = setInterval(function () {
    const t = Date.now() - t0;
    const z = f32(pawnBase.add(locOff + 8));
    zSeries.push([t, z]);
    const stillLive = [];
    live.forEach(function (o) {
      const v = u8(pawnBase.add(o));
      if (v !== snap0.get(o)) changes.push([t, o, snap0.get(o), v]);
      else stillLive.push(o);
    });
    live = stillLive;
    if (t >= POLL_DURATION_MS) {
      clearInterval(timer);
      log('Location.Z series (' + zSeries.length + ' samples, t=ms):\n  ' +
          zSeries.map(function (p) { return 't+' + p[0] + '=' + p[1]; }).join(', '));
      log('Physics-candidate changes over ' + POLL_DURATION_MS + 'ms (' + changes.length + '):\n  ' +
          (changes.length ? changes.map(function (c) { return 't+' + c[0] + ' +' + hx(c[1]) + ': ' + c[2] + ' -> ' + c[3]; }).join('\n  ')
                           : '(none -- every candidate held its spawn-time value for the whole window)'));
    }
  }, POLL_MS);
}

send({ ready: true });
