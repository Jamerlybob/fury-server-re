'use strict';
// m4 7o(13) continued a fourth time: is the client's camera actually attached
// to the possessed Pawn at all, or is it the PlayerController's own
// no-pawn/free-cam fallback? (research/phase3/README.md 7o(13) -- James's live
// read of the symptom, "floaty camera," plus the free-vertical-movement
// symptom from the PHYS_Walking test, both look more like an unpossessed PC
// than a physics bug on a real Pawn.)
//
// The direct, non-guessing test (rule 4): our server already tells the client
// to possess the Pawn (the possession RPC, 7o(9)). If the client's own object
// graph actually recorded that -- Controller.Pawn pointing at the spawned
// Pawn's ActorBase, and Pawn.Controller pointing back -- then the possession
// genuinely landed and the camera/movement bug is downstream of that (a real
// Physics/rendering problem). If neither pointer is set, the PC never has a
// pawn to view through in the first place, which explains no mesh, the
// floaty camera, and the free vertical movement in one shot instead of three.
//
// research/decompiled/Engine/Controller.uc:15  var Pawn Pawn;              (Controller's own first script var)
// research/decompiled/Engine/Pawn.uc:28         var repnotify Controller Controller;
// Both are ordinary object-reference UProperties -- 4-byte native pointers on
// this 32-bit build, same as any other Actor* field. No UProperty::Offset RE
// needed to find them: once both ActorBase addresses are known (same
// SpawnActor-hook + GNames-scan technique as physics-probe.js), a raw
// pointer-value scan of each actor's own memory for the other's exact address
// finds the field empirically, the same way physics-probe.js found Location
// by scanning for its float bit pattern instead of assuming an offset.
//
// Fury.exe build 35256: fixed-base 32-bit image (0x10900000, no ASLR).

const BASE = ptr('0x10900000');
const LO = ptr('0x10900000'), HI = ptr('0x11600000');
function va(x) { return BASE.add(x - 0x10900000); }
let seq = 0;
function log(tag) { seq++; send({ seq: seq, tag: tag, tid: Process.getCurrentThreadId(), t: Date.now() }); }
function u32(p) { try { return p.readU32(); } catch (e) { return null; } }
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

// Same minimal ReceivedBunch/success-exit hooks as physics-probe.js, kept
// only for timing/context in the trace -- not load-bearing for this probe.
let rb = 0;
hook(0x10B3E0F0, 'ActorChannel::ReceivedBunch',
  function () { rb++; log('[' + rb + '] ENTER ReceivedBunch'); },
  function (ret) { log('[' + rb + '] RETURN'); });
hook(0x10B3EA05, 'success-exit', function () { log('  -> SUCCESS exit 0x10B3EA05'); });

// UWorld::SpawnActor -- identical hook shape to physics-probe.js (7o(13)
// continued), including its two already-paid-for lessons: Class is args[1]
// (thiscall, param_1=this=ECX), not args[0]; and onLeave's retval must be
// snapshotted into a plain NativePointer at capture time, not stored live.
const spawned = []; // { classIdx, actor }
hook(0x109C4FC0, 'UWorld::SpawnActor',
  function (args) { this.klass = args[1]; },
  function (ret) {
    if (ret.isNull()) { log('SpawnActor -> NULL'); return; }
    const actor = ptr(ret.toString());
    const classIdx = u32(this.klass.add(0x2c));
    spawned.push({ classIdx: classIdx, actor: actor });
    log('SpawnActor  Class#=' + hx(classIdx) + '  -> Actor@' + actor);
    if (spawned.length === 1) setTimeout(afterSpawns, 6000);
  });

// --- GNames: same scan+verify technique as physics-probe.js / processevent-probe.js ---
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

// --- The pointer-linkage check, once GNames + both ActorBases are known ---
const SCAN_CAP = 0x20000; // same cap as physics-probe.js -- clamped further by the actor's own containing heap range below

function ptrPattern(p) {
  // Frida wants the pattern in the byte order actually stored in memory --
  // x86 is little-endian, so this is just the address's bytes low-to-high.
  const v = p.toUInt32();
  const b = [];
  for (let i = 0; i < 4; i++) b.push(((v >>> (8 * i)) & 0xff).toString(16).padStart(2, '0'));
  return b.join(' ');
}

function scanForPointerTo(haystackBase, needleActor, label) {
  let range;
  try { range = Process.findRangeByAddress(haystackBase); } catch (e) { range = null; }
  const capByRange = range ? Math.min(SCAN_CAP, range.base.add(range.size).sub(haystackBase).toInt32()) : SCAN_CAP;
  let matches = [];
  try { matches = Memory.scanSync(haystackBase, capByRange, ptrPattern(needleActor)); }
  catch (e) { log(label + ': Memory.scanSync failed: ' + e); return; }
  const offs = matches.map(function (m) { return m.address.sub(haystackBase).toInt32(); });
  log(label + '  (scanned +0x0..+' + hx(capByRange) + ' of ' + haystackBase + ' for pointer to ' + needleActor + '):\n  ' +
      (offs.length ? offs.map(function (o) { return '+' + hx(o); }).join(', ') : '(NOT FOUND)'));
}

function afterSpawns() {
  if (!resolveNames()) { log('afterSpawns: aborting, class names unresolved'); return; }
  const rows = spawned.map(function (s) {
    return '  Class#=' + hx(s.classIdx) + ' "' + nameString(s.classIdx) + '"  Actor@' + s.actor;
  });
  log('spawned actors (' + spawned.length + '):\n' + rows.join('\n'));

  const pawns = spawned.filter(function (s) { return nameString(s.classIdx) === 'GOCombatAvatar'; });
  const pcs = spawned.filter(function (s) { return nameString(s.classIdx) === 'GOCombatPlayerController'; });
  if (pawns.length !== 1 || pcs.length !== 1) {
    log('expected exactly 1 GOCombatAvatar and 1 GOCombatPlayerController, got ' +
        pawns.length + ' and ' + pcs.length + ' -- aborting scan');
    return;
  }
  const pawnBase = pawns[0].actor, pcBase = pcs[0].actor;
  log('Pawn ActorBase=' + pawnBase + '  PC ActorBase=' + pcBase);

  // Forward: does the PC's own memory hold a raw pointer to the Pawn --
  // i.e. is Controller.Pawn (Controller.uc:15) actually set client-side?
  scanForPointerTo(pcBase, pawnBase, 'PC->Pawn pointer scan');
  // Reverse: does the Pawn's own memory hold a raw pointer back to the PC --
  // i.e. is Pawn.Controller (Pawn.uc:28) set? (repnotify, so it's a real
  // replicated property, not just a local cache -- if the possession RPC
  // landed this should be set independently of the forward pointer.)
  scanForPointerTo(pawnBase, pcBase, 'Pawn->Controller pointer scan');

  // Controller.Pawn being set answers "is a Pawn possessed" but not "is the
  // rendered camera looking through it" -- those are two different objects
  // (PlayerController.PlayerCamera, a separate native class instance) and
  // "floaty camera" is a symptom of the camera, not of Controller.Pawn. Every
  // "Camera"-class actor spawned this session is a candidate; find which one
  // is *this* PC's own camera by the same pointer-scan technique (PC must
  // hold a pointer to its own PlayerCamera somewhere), then check whether
  // that specific Camera holds a pointer to the Pawn (its ViewTarget).
  const cameras = spawned.filter(function (s) { return nameString(s.classIdx) === 'Camera'; });
  log('Camera-class actors spawned: ' + cameras.length + '  ' + cameras.map(function (c) { return '' + c.actor; }).join(', '));
  cameras.forEach(function (cam) {
    let range;
    try { range = Process.findRangeByAddress(pcBase); } catch (e) { range = null; }
    const cap = range ? Math.min(SCAN_CAP, range.base.add(range.size).sub(pcBase).toInt32()) : SCAN_CAP;
    let matches = [];
    try { matches = Memory.scanSync(pcBase, cap, ptrPattern(cam.actor)); } catch (e) { matches = []; }
    if (matches.length) {
      log('PC holds pointer to Camera@' + cam.actor + ' at +' +
          matches.map(function (m) { return hx(m.address.sub(pcBase).toInt32()); }).join(', +') +
          '  -- this looks like PC.PlayerCamera; checking its ViewTarget');
      scanForPointerTo(cam.actor, pawnBase, '  Camera@' + cam.actor + ' -> Pawn pointer scan (ViewTarget?)');
    }
  });
}

send({ ready: true });
