'use strict';
// 7o(7) probe: which UFunction actually fires for each side of the 7o(6)
// exchange? Reuses possession-probe.js's hook set (ReceivedBunch / EA05 /
// epilogue / ReplicateActor / CreateChannel / ws2_32 sendto) and adds one new
// hook: UObject::ProcessEvent itself (0x10D71F40, RE'd in 7o(7) via vtable
// slot UObject_vtable+0xE8, confirmed by decompile shape: FunctionFlags gate
// at Function+0x8C, ParmsSize memcpy at Function+0x9E, native-fn call at
// Function+0xA8 -- see research/phase3/README.md 7o(7)).
//
// Hooking the callee entry (not the 2-byte `CALL EDX` call site inside
// ReceivedBunch at 0x10B3E84E) means one hook catches every ProcessEvent on
// this thread, not just the ReceivedBunch-RPC-branch one -- including
// whatever ClientRestart's body (PlayerController.uc:2296,
// AcknowledgePossession(Pawn)) triggers next, which is the open question.
//
// Fury.exe build 35256: fixed-base 32-bit image (0x10900000, no ASLR).
// Hook-spacing rule: keep Interceptor hooks >~0x40 bytes apart.
// 0x10D71F40 is nowhere near the 0x10B3Exxxx cluster -- no spacing conflict.

const BASE = ptr('0x10900000');
const LO = ptr('0x10900000'), HI = ptr('0x11600000');
function va(x) { return BASE.add(x - 0x10900000); }
let seq = 0;
function log(tag) { seq++; send({ seq: seq, tag: tag, tid: Process.getCurrentThreadId(), t: Date.now() }); }
function u32(p) { try { return p.readU32(); } catch (e) { return null; } }
function u16(p) { try { return p.readU16(); } catch (e) { return null; } }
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

let rb = 0, reachedSuccess = false, joinSeen = false, landed = 0;

hook(0x10B3E0F0, 'ActorChannel::ReceivedBunch',
  function () {
    rb++; reachedSuccess = false; joinSeen = true; inBunch = true;
    log('[' + rb + '] ENTER ReceivedBunch  Channel=' + this.context.ecx);
    // All six channel/ref bunches + the ClientRestart RPC land within ~2s of
    // the first ENTER; resolve names well after that, well before the ~45s
    // link-dead exit.
    if (rb === 1) setTimeout(resolveNames, 8000);
  },
  function (ret) {
    inBunch = false;
    if (reachedSuccess) landed++;
    log('[' + rb + '] RETURN  EAX=' + ret + '  EA05=' + reachedSuccess + '  landed=' + landed);
  });

hook(0x10B3EA05, 'success-exit', function () { reachedSuccess = true; log('  -> SUCCESS exit 0x10B3EA05'); });
hook(0x10B3EA56, 'epilogue',     function () { log('  -> silent epilogue 0x10B3EA56'); });

hook(0x10B3EA70, 'ReplicateActor',
  function () { log('>>> ReplicateActor  (client replicating UP)  Channel=' + this.context.ecx); },
  function (ret) { log('>>> ReplicateActor RETURN  EAX=' + ret); });

hook(0x10971470, 'CreateChannel', function () { log('CreateChannel'); });

// The new 7o(7) hook -----------------------------------------------------
// void UObject::ProcessEvent(UFunction* Function, void* Parms, void* Result)
// thiscall: ECX = this (the Object/Actor executing or forwarding the call).
// args[0] = Function, args[1] = Parms, args[2] = Result (stack, pushed
// right-to-left, so args[] in Frida's onEnter order matches source order).
//
// 7o(7) rev 2: ProcessEvent fires for *every* UnrealScript event -- HUD,
// per-tick animation notifies, everything -- not just RPCs. The first attempt
// (unconditional log-every-call) sent ~29,000 messages in under a minute and
// that overhead alone stalled the client's main thread badly enough that its
// own network layer declared the connection link-dead before our scripted
// ClientRestart bunch (sent only after the Pawn channel is OpenAcked) even
// arrived -- see research/phase3/README.md 7o(7) rev 1. Fix: dedupe by
// Name# (first sighting only) so steady-state repeats (the HUD/animation
// spam) cost one cheap memory read + Map lookup, not a send()+JSON+print
// each time. A hard cap on distinct names is a belt-and-braces guard against
// a pathological case, not expected to bind.
//
// 7o(7) run 3: (a) inside a ReceivedBunch call, log *every* ProcessEvent
// (not deduped, capped) -- those few calls are the RPC-dispatch side of the
// exchange, which the dedupe hid whenever the name had already fired
// elsewhere. (b) Name# -> string via the runtime GNames table, located by
// resolveNames() below. The FunctionFlags bit meanings for this build are not
// asserted here; the raw value is logged.
let peSeen = 0, inBunch = false, inBunchLogged = 0;
const seenNames = new Set();
const MAX_DISTINCT = 500, MAX_IN_BUNCH = 200;
hook(0x10D71F40, 'UObject::ProcessEvent', function (args) {
  peSeen++;
  const func = args[0];
  const nameIdx = u32(func.add(0x2c));
  if (nameIdx === null) return;
  const first = !seenNames.has(nameIdx);
  const burst = inBunch && inBunchLogged < MAX_IN_BUNCH;
  if (!first && !burst) return;
  if (first && seenNames.size >= MAX_DISTINCT && !burst) return;
  if (first) seenNames.add(nameIdx);
  if (burst) inBunchLogged++;
  const actor = this.context.ecx;
  const flags = u32(func.add(0x8c));
  const parmsSize = u16(func.add(0x9e));
  // 7o(9): a ParmsSize-8 event is a lone FName parm {Index, Number}:
  // ReplicatedEvent(VarName), BeginState(PreviousStateName),
  // EndState(NextStateName). args[1] = Parms. Stored raw, resolved once
  // GNames is known.
  let argName = null;
  if (burst && parmsSize === 8) { try { argName = args[1].readU32(); } catch (e) {} }
  if (argName !== null) nameArgs.push({ rb: rb, fn: nameIdx, arg: argName, actor: actor.toString() });
  log('*** ProcessEvent ' + (burst ? 'in-bunch[' + rb + ']' : 'first-seen') +
      ' Name#=' + hx(nameIdx) + nameSuffix(nameIdx) + '  (call #' + peSeen + ')' +
      '  Actor=' + actor + '  Function=' + func +
      '  FunctionFlags=' + hx(flags) + '  ParmsSize=' + hx(parmsSize) +
      (argName === null ? '' : '  arg0 Name#=' + hx(argName) + nameSuffix(argName)));
});
const nameArgs = [];

// GNames: a static TArray<FNameEntry*> {Data, Num, Max} somewhere in Fury.exe's
// writable image data, with Data[0] -> the entry for "None" (NAME_None = 0).
// Neither its address nor the FNameEntry layout is known for this build, so
// resolveNames() searches for it and only accepts a candidate that passes
// that check; the string offset and ANSI/UTF-16 are detected from "None", not
// assumed. Runs on Frida's JS thread via setTimeout, off the game thread.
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
  if (!gnames || idx < 0 || idx >= gnames.num) return null;
  try {
    const entry = gnames.data.add(idx * 4).readPointer();
    if (entry.isNull()) return null;
    const s = entry.add(gnames.layout.off);
    return gnames.layout.wide ? s.readUtf16String(128) : s.readCString(128);
  } catch (e) { return null; }
}
function nameSuffix(idx) {
  const s = nameString(idx);
  return s === null ? '' : ' "' + s + '"';
}
function resolveNames() {
  let maxIdx = 0;
  seenNames.forEach(function (i) { if (i > maxIdx) maxIdx = i; });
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
  log('GNames search: ' + candidates.length + ' candidate(s), max seen Name#=' + hx(maxIdx) +
      candidates.map(function (c) {
        return '\n    TArray@' + c.tarray + ' Data=' + c.data + ' Num=' + c.num +
               ' strOff=' + hx(c.layout.off) + ' wide=' + c.layout.wide;
      }).join(''));
  if (candidates.length !== 1) { log('GNames: not exactly one candidate, names left unresolved'); return; }
  gnames = candidates[0];
  const rows = [];
  Array.from(seenNames).sort(function (x, y) { return x - y; }).forEach(function (i) {
    rows.push('    ' + hx(i) + ' = ' + nameString(i));
  });
  log('GNames resolved (' + rows.length + ' distinct ProcessEvent names so far):\n' + rows.join('\n'));
  log('GetFromIndex lookups inside ReceivedBunch (' + lookups.length + '):\n' + lookups.map(function (l) {
    return '    [' + l.rb + '] handle=' + l.h + ' -> ' + objName(l.field) + '   via ' + l.via;
  }).join('\n'));
  log('FName args of in-bunch events so far (' + nameArgs.length + '):\n' + nameArgs.map(function (a) {
    return '    [' + a.rb + '] ' + nameString(a.fn) + '(' + nameString(a.arg) + ')  Actor=' + a.actor;
  }).join('\n'));
  caches.forEach(function (reg, key) {
    try { dumpClassCache(key); } catch (e) { log('dump of cache ' + key + ' (' + reg + ') failed: ' + e); }
  });
}

// The client's own handle table. FClassNetCache::GetFromIndex (FUN_10B40530,
// thiscall ECX=cache, arg0=handle, returns FFieldNetCache*) and every offset
// used below are from wire-format.md §2.1: cache +0x0C FieldsBase, +0x10 Super,
// +0x18 UClass*, +0x1C/+0x20 Fields data/num (element 12 bytes =
// {UField* Field; INT FieldNetIndex; INT ConditionIndex}); UObject name at
// +0x2c.
//
// Run 5 showed ECX holds the *handle* here, not the cache, so the calling
// convention is not what §2.1's "thiscall" implied. Rather than guess which
// register/arg carries the cache, every one is a candidate and is accepted
// only if walking its Super chain yields a level whose
// &Fields[h - FieldsBase] == the returned pointer, exactly.
// Lookups are stored and printed from resolveNames(), after GNames is known.
const caches = new Map(), lookups = [];
function objName(p) {
  try { return p.isNull() ? 'NULL' : nameString(p.add(0x2c).readU32()); } catch (e) { return '?'; }
}
function cacheOwns(c, h, ret) {
  try {
    for (let n = 0; !c.isNull() && n < 32; c = c.add(0x10).readPointer(), n++) {
      const base = c.add(0x0c).readS32(), num = c.add(0x20).readS32();
      if (h >= base && h < base + num)
        return c.add(0x1c).readPointer().add((h - base) * 12).equals(ret);
    }
  } catch (e) {}
  return false;
}
hook(0x10B40530, 'FClassNetCache::GetFromIndex',
  function (args) {
    const x = this.context;
    this.cand = [['eax', x.eax], ['ecx', x.ecx], ['edx', x.edx], ['ebx', x.ebx], ['esi', x.esi],
                 ['edi', x.edi], ['arg0', args[0]], ['arg1', args[1]], ['arg2', args[2]]];
  },
  function (ret) {
    if (!inBunch || ret.isNull()) return;
    let h, field;
    try { field = ret.readPointer(); h = ret.add(4).readS32(); } catch (e) { return; }
    const hit = this.cand.filter(function (c) { return cacheOwns(c[1], h, ret); });
    hit.forEach(function (c) { caches.set(c[1].toString(), c[0]); });
    lookups.push({ rb: rb, h: h, field: field,
                   via: hit.map(function (c) { return c[0] + '=' + c[1]; }).join(',') || 'NO verified cache' });
  });
function dumpClassCache(key) {
  const levels = [];
  for (let c = ptr(key); !c.isNull(); c = c.add(0x10).readPointer()) levels.unshift(c);
  const rows = [];
  levels.forEach(function (c) {
    const base = c.add(0x0c).readS32(), data = c.add(0x1c).readPointer(), num = c.add(0x20).readS32();
    rows.push('  -- ' + objName(c.add(0x18).readPointer()) + '  FieldsBase=' + base + '  Fields=' + num);
    for (let i = 0; i < num; i++) {
      const e = data.add(i * 12);
      rows.push('    ' + (base + i) + '  ' + objName(e.readPointer()) + '  (FieldNetIndex=' + e.add(4).readS32() + ')');
    }
  });
  log('CLIENT CLASS CACHE ' + key + ' (root-first):\n' + rows.join('\n'));
}

// Outbound UDP after JOIN: is the client still driving the connection, or has it
// gone quiet on the load screen? sendto / WSASendTo are ws2_32 exports.
let sends = 0;
function logSend(where, buf, len) {
  if (!joinSeen) return;
  if (sends++ > 60) return;
  let head = '';
  try { head = hexdump(buf, { length: Math.min(len, 24), header: false, ansi: false }).split('\n')[0].trim(); } catch (e) {}
  log('udp ' + where + '  len=' + len + '  ' + head);
}
let ws2;
try { ws2 = Process.getModuleByName('ws2_32.dll'); } catch (e) { ws2 = null; }
['sendto', 'WSASendTo'].forEach(function (fn) {
  const p = ws2 ? ws2.findExportByName(fn) : null;
  if (!p) { send({ attach: 'ws2_32!' + fn, ok: false, err: 'not found' }); return; }
  Interceptor.attach(p, { onEnter: function (args) {
    if (fn === 'sendto') logSend('sendto', args[1], args[2].toInt32());
    else { try { const wb = args[1]; logSend('WSASendTo', wb.add(4).readPointer(), wb.readU32()); } catch (e) {} }
  }});
  send({ attach: 'ws2_32!' + fn, ok: true });
});

send({ ready: true });
