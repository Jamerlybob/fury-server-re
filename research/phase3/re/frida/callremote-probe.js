'use strict';
// m4 7o(11) thread B: NotifyClientDroppedLoadingScreen (GOAvatar.uc:2638,
// `reliable server`) never reaches the server -- every client packet after the
// load-screen drop is ACK-only (research/phase3/README.md 7o(10)/(11)). The
// static hunt (GhidraCallGraphDump seeded at UChannel::SendBunch, 0x10B3CAD0,
// depth 1) found only known senders (the 5 control-channel NMT-message stubs,
// UNetConnection::ReceivedPacket, UControlChannel::Tick, ReplicateActor's
// property-block loop) -- no AActor::CallRemoteFunction. Likely SendBunch is
// virtual and CallRemoteFunction dispatches through the channel's vtable
// (an indirect call Ghidra's static xrefs don't cover), so this hooks
// SendBunch live and backtraces every call instead of guessing further
// (the no-guess rule).
//
// Reuses the confirmed possession-probe.js hook set (ReceivedBunch / EA05 /
// epilogue / ReplicateActor / CreateChannel) for timing context, adds:
//   - UChannel::SendBunch (0x10B3CAD0) ENTER: ChIndex (UChannel/UActorChannel
//     +0x44, function-map.md) + a native backtrace, so a caller Ghidra's
//     static xrefs missed still shows up as a return address to look up.
//   - UObject::ProcessEvent (0x10D71F40) ENTER, deduped by Function pointer:
//     FunctionFlags (+0x8C) and the Func thunk (+0xA8) -- confirms whether a
//     given call is native or the shared script interpreter (same Func value
//     recurring across distinct Functions), a free byproduct, not the target.
//
// Fury.exe build 35256: fixed-base 32-bit image (0x10900000, no ASLR).
// Hook-spacing rule: keep Interceptor hooks >~0x40 bytes apart (all of these
// are >0x1000 apart).
//
// 2026-09-12 addition (7o(11) thread B continued, per STATE.md's next action):
// zero SendBunch calls only proves the send is never attempted -- it doesn't
// say why. GOAvatar.OnLoadingCompleteCheck (GOAvatar.uc:2627) is confirmed by
// the client's own log to run (research/phase3/README.md 7o(9)/(11)), and its
// last line is `GODynamicPlayerController(Controller).NotifyClientDropped-
// LoadingScreen()` -- if `Controller` is None or not a GODynamicPlayerController
// on the client's Pawn at that moment, the cast-then-call throws an "Accessed
// None" script exception and the RPC call itself never executes, which would
// explain zero SendBunch calls without any native call path being missing.
// So: port processevent-probe.js's GNames resolution here, record every
// distinct ProcessEvent Function (already hooked below) with its resolved
// name, and once GNames is known, for any `OnLoadingCompleteCheck` call read
// the calling actor's (the Pawn's) `Controller` property live -- offset found
// by walking the live UClass property list (Children/SuperStruct, function-map.md
// "Structure offsets worth keeping"), not assumed -- then, if non-None, the
// Controller's `Role`/`RemoteRole` (`+0x56`/`+0x55`, CONFIRMED) and its
// actor-channel state (`UNetConnection::Channels[]` at `+0xED0`, CONFIRMED,
// scanned for the slot whose `Actor` (`+0x6C`) matches the Controller pointer
// -- the connection itself comes from `SendBunch`'s own `Channel->Connection`
// at `+0x3C`, captured off the first observed call rather than assumed).

const BASE = ptr('0x10900000');
const LO = ptr('0x10900000'), HI = ptr('0x11600000');
function va(x) { return BASE.add(x - 0x10900000); }
let seq = 0;
function log(tag) { seq++; send({ seq: seq, tag: tag, tid: Process.getCurrentThreadId(), t: Date.now() }); }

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

let rb = 0, reachedSuccess = false, joinSeen = false, landed = 0, inBunch = false;

hook(0x10B3E0F0, 'ActorChannel::ReceivedBunch',
  function () {
    rb++; reachedSuccess = false; joinSeen = true; inBunch = true;
    // OnLoadingCompleteCheck fires ~4-5s in (this session's own logs); GNames
    // itself doesn't need any accumulated data, just enough uptime for the
    // table to exist, so resolve soon after the first bunch to read Controller
    // as close to the event as practical, not 12s stale.
    if (rb === 1) setTimeout(resolveNames, 3000);
  },
  function (ret) { inBunch = false; if (reachedSuccess) landed++; });

hook(0x10B3EA05, 'success-exit', function () { reachedSuccess = true; });
hook(0x10B3EA56, 'epilogue', function () {});

hook(0x10B3EA70, 'ReplicateActor',
  function () { log('>>> ReplicateActor  (client replicating UP)  Channel=' + this.context.ecx); });

hook(0x10971470, 'CreateChannel', function (args) { log('CreateChannel'); });

// UNetConnection::ReceivedPacket (0x10970610, CONFIRMED function-map.md):
// ECX *is* the Connection, fires on every inbound packet from the handshake
// onward -- unlike capturing off SendBunch (this session: zero client sends
// until the very end), this is available almost immediately, well before
// resolveNames() runs.
hook(0x10970610, 'UNetConnection::ReceivedPacket', function (args) {
  if (firstConnection === null) firstConnection = this.context.ecx;
});

// --- FClassNetCache::GetFromIndex (7o(9), proven live) -------------------
// The live Children/SuperStruct property walk below turned out unreliable
// (see its own comment) -- this is the technique 7o(9) already validated:
// the client's own replicated-property handle table, read as it resolves
// handles during a real ReceivedBunch. `Controller` is `repnotify` on
// `Pawn.uc:28` (replicated), and 7o(9) already logged
// `ReplicatedEvent(Controller)` firing on the Pawn's own bunch -- so its
// FFieldNetCache entry, UField* and all, gets read by this exact call during
// ordinary play, no extra probing needed. Once we have that UField* (a real,
// verified UProperty), +0x64 gives its Offset -- one hop, no chain-walking.
const caches = new Map();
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
    let h;
    try { h = ret.add(4).readS32(); } catch (e) { return; }
    this.cand.filter(function (c) { return cacheOwns(c[1], h, ret); })
      .forEach(function (c) { caches.set(c[1].toString(), c[0]); });
  });
// Scans every distinct class-cache chain this session has actually resolved
// (root-first via Super, +0x10) for a field named `nameIdx`. Any chain that
// happens to include the declaring class works -- Controller's Offset is the
// same fixed number for every Pawn subclass once declared at the Pawn level.
function findFieldOffsetByCacheScan(nameIdx) {
  let result = null;
  caches.forEach(function (reg, key) {
    if (result !== null) return;
    for (let c = ptr(key), n = 0; c && !c.isNull() && n < 32 && result === null; n++) {
      const data = safePtr(c, 0x1c), num = safeS32(c, 0x20);
      if (data !== null && num !== null) {
        for (let i = 0; i < num && result === null; i++) {
          const fld = safePtr(data.add(i * 12), 0);
          if (!fld) continue;
          if (safeU32(fld, 0x2c) === nameIdx) result = safeS32(fld, 0x64);
        }
      }
      c = safePtr(c, 0x10);
    }
  });
  return result;
}

// --- the target: every outbound bunch send, whoever the caller turns out to be ---
let sendBunchCalls = 0, firstConnection = null;
hook(0x10B3CAD0, 'UChannel::SendBunch',
  function (args) {
    sendBunchCalls++;
    let chIndex = '?';
    try { chIndex = ptr(this.context.ecx).add(0x44).readS32(); } catch (e) {}
    // Any SendBunch call (even the handshake's control-channel ones) hands us
    // a live Channel*, and every channel on this connection shares one
    // UNetConnection -- so this is the Connection to scan Channels[] on later,
    // no separate discovery needed.
    if (firstConnection === null) {
      try { firstConnection = ptr(this.context.ecx).add(0x3c).readPointer(); } catch (e) {}
    }
    let bt = '';
    try {
      bt = Thread.backtrace(this.context, Backtracer.ACCURATE)
        .map(function (a) {
          const inFury = a.compare(LO) >= 0 && a.compare(HI) < 0;
          return inFury ? ('Fury+' + a.sub(BASE)) : a.toString();
        }).slice(0, 6).join(' <- ');
    } catch (e) { bt = '<backtrace failed: ' + e + '>'; }
    log('[' + sendBunchCalls + '] SendBunch  Channel=' + this.context.ecx
      + '  ChIndex=' + chIndex + '  ret=' + this.returnAddress
      + (this.returnAddress.compare(LO) >= 0 && this.returnAddress.compare(HI) < 0
          ? ' (Fury+' + this.returnAddress.sub(BASE) + ')' : '')
      + '  bt=[' + bt + ']');
  });

// --- ProcessEvent Function/Func, deduped by Function pointer -----------
// Same dedupe as before (one log line per distinct Function, cheap -- 7o(7)
// found logging every call floods the client's main thread and trips its own
// link-dead timer). New: also keep a structured, undeduped-by-actor record
// per distinct Function -- {actor, funcNameIdx} -- so once GNames is known we
// can find "the ProcessEvent call whose Function is named X" and read the
// actor it ran on, not just print a name.
const seenFn = {};
const feEvents = []; // {actor: NativePointer, func: NativePointer, nameIdx}
hook(0x10D71F40, 'UObject::ProcessEvent', function (args) {
  const fn = args[0];
  const key = fn.toString();
  if (seenFn[key]) return;
  seenFn[key] = true;
  try {
    const flags = fn.add(0x8c).readU32();
    const func = fn.add(0xa8).readPointer();
    const nameIdx = fn.add(0x2c).readU32();
    feEvents.push({ actor: this.context.ecx, func: fn, nameIdx: nameIdx });
    log('ProcessEvent  Function=' + fn + '  Flags=0x' + flags.toString(16) + '  Func=' + func
      + '  Actor=' + this.context.ecx + nameSuffix(nameIdx));
  } catch (e) {}
});

// --- AActor::ProcessRemoteFunction (0x10B48050, m4 7o(11) thread C) -----
// Found via AActor::vftable+0xF4 (research/phase3/README.md this pass):
// the interpreter's cross-object "reliable server/client" dispatch does NOT
// go through UObject::ProcessEvent at all for a net function -- it goes here
// first, which decides locally-run vs. CallRemoteFunction (FUN_10B47B90,
// confirmed by decompile: PackageMap/GetClassNetCache/SetChannelActor/
// FOutBunch/SendBunch, matching wire-format.md's RPC-bunch layout exactly).
// Same dedupe-by-Function as the ProcessEvent hook; also records the return
// value (bool) since a same-Function dedupe could otherwise hide a later
// call that took a different branch.
const seenPrf = {};
const prfEvents = []; // {actor, func, nameIdx, ret}
hook(0x10B48050, 'AActor::ProcessRemoteFunction',
  function (args) {
    const fn = args[0];
    this.fn = fn;
    this.actor = this.context.ecx;
  },
  function (ret) {
    const fn = this.fn;
    if (!fn) return;
    let nameIdx = -1;
    try { nameIdx = fn.add(0x2c).readU32(); } catch (e) {}
    prfEvents.push({ actor: this.actor, func: fn, nameIdx: nameIdx, ret: ret.toInt32() });
    const key = fn.toString();
    if (seenPrf[key]) return;
    seenPrf[key] = true;
    log('ProcessRemoteFunction  Function=' + fn + '  Actor=' + this.actor
      + '  ret=' + ret.toInt32() + nameSuffix(nameIdx));
  });

// --- GNames resolution (ported from processevent-probe.js) -------------
// Same TArray<FNameEntry*> {Data, Num, Max} search, same "None" landmark
// check -- neither the address nor the FNameEntry layout is assumed.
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
  if (!gnames || idx === null || idx === undefined || idx < 0 || idx >= gnames.num) return null;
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
function findNameIndex(str) {
  if (!gnames) return -1;
  for (let i = 0; i < gnames.num; i++) { if (nameString(i) === str) return i; }
  return -1;
}

// --- live property-offset lookup (new) ----------------------------------
// Walk a UClass's Children/SuperStruct chain (function-map.md: UField+0x40
// Next, UStruct+0x3C SuperStruct/+0x74 Children, UObject+0x2c Name) looking
// for a field named `nameIdx`, accepted only once its own Class is confirmed
// UProperty via UClass+0xB8 ClassCastFlags & 0x8000 (same verify-before-trust
// pattern as processevent-probe.js's cacheOwns) -- then returns that
// UProperty's +0x64 Offset. `Controller` is declared on the native `Pawn`
// class, not on GOAvatar/GOPawn, hence the SuperStruct walk.
// First pass (this session) found nothing and the original try/catch had a
// real bug -- a bad read on any ONE field aborted the WHOLE search (`return
// null` inside the catch), not just that field. Rewritten so every read is
// individually guarded (a bad field is skipped, not fatal), and it logs what
// it actually walked -- so a second "not found" is either a data fact or a
// pinpointable bug, not a black box.
function safeU32(p, off) { try { return p.add(off).readU32(); } catch (e) { return null; } }
function safeS32(p, off) { try { return p.add(off).readS32(); } catch (e) { return null; } }
function safePtr(p, off) { try { const q = p.add(off).readPointer(); return q.isNull() ? null : q; } catch (e) { return null; } }
function findPropertyOffset(cls, nameIdx, verboseTag) {
  let levels = 0, fieldsSeen = 0;
  for (let c = cls; c && levels < 40; c = safePtr(c, 0x3c), levels++) {
    const cNameIdx = safeU32(c, 0x2c);
    let fieldsHere = 0;
    for (let f = safePtr(c, 0x74); f && fieldsHere < 4000; f = safePtr(f, 0x40), fieldsHere++) {
      fieldsSeen++;
      const fNameIdx = safeU32(f, 0x2c);
      if (fNameIdx === null || fNameIdx !== nameIdx) continue;
      const fCls = safePtr(f, 0x34);
      const castFlags = fCls ? safeU32(fCls, 0xb8) : null;
      log('    ' + verboseTag + ': name match at level ' + levels + ' (class ' + nameSuffix(cNameIdx)
        + ') field=' + f + ' fieldClass=' + fCls + ' ClassCastFlags=' + (castFlags === null ? '?' : '0x' + castFlags.toString(16)));
      if (castFlags === null || (castFlags & 0x8000) === 0) continue; // not a UProperty
      const off = safeS32(f, 0x64);
      if (off !== null) return off;
    }
    log('    ' + verboseTag + ': level ' + levels + ' class' + nameSuffix(cNameIdx) + ' (' + c + ') scanned ' + fieldsHere + ' field(s)');
  }
  log('    ' + verboseTag + ': exhausted ' + levels + ' level(s), ' + fieldsSeen + ' field(s) total, no UProperty match');
  return null;
}
function roleName(b) {
  return ['ROLE_None', 'ROLE_SimulatedProxy', 'ROLE_AutonomousProxy', 'ROLE_Authority', 'ROLE_MAX'][b] || ('?' + b);
}

// --- the actual question: what does Controller look like when
// OnLoadingCompleteCheck runs? ------------------------------------------
function inspectLoadingCompleteCheck(retriesLeft) {
  if (retriesLeft === undefined) retriesLeft = 6; // up to ~12s more if OnLoadingCompleteCheck hasn't fired yet
  const olccIdx = findNameIndex('OnLoadingCompleteCheck');
  const notifyIdx = findNameIndex('NotifyClientDroppedLoadingScreen');
  const controllerIdx = findNameIndex('Controller');
  log('name lookup: OnLoadingCompleteCheck=' + hxOrNeg(olccIdx) + '  NotifyClientDroppedLoadingScreen='
    + hxOrNeg(notifyIdx) + '  Controller=' + hxOrNeg(controllerIdx));

  const olccCalls = feEvents.filter(function (e) { return e.nameIdx === olccIdx; });
  const notifyCalls = feEvents.filter(function (e) { return e.nameIdx === notifyIdx; });
  log('ProcessEvent Function count for OnLoadingCompleteCheck: ' + olccCalls.length
    + '  (1 or 2: GOCombatAvatar\'s override is a distinct Function from GOAvatar\'s base;'
    + ' whether super. re-enters ProcessEvent or jumps directly to the parent bytecode is not known -- either count is fine, we just need one actor pointer)');
  log('ProcessEvent Function count for NotifyClientDroppedLoadingScreen: ' + notifyCalls.length
    + '  (0 would mean the RPC call itself never dispatches -- the accessed-None theory)');
  const prfNotifyCalls = prfEvents.filter(function (e) { return e.nameIdx === notifyIdx; });
  log('ProcessRemoteFunction (0x10B48050) count for NotifyClientDroppedLoadingScreen: '
    + prfNotifyCalls.length + '  rets=[' + prfNotifyCalls.map(function (e) { return e.ret; }).join(',') + ']'
    + '  (this is the real cross-object net-dispatch gate -- ProcessEvent above is only the'
    + ' local-execution path; a nonzero count with ret=0 means it entered and bailed internally,'
    + ' ret=1 means it thinks it either ran locally or sent -- SendBunch count is what actually settles that)');

  if (olccCalls.length === 0 && retriesLeft > 0) {
    log('inspectLoadingCompleteCheck: OnLoadingCompleteCheck has not fired yet, retrying in 2s (' + retriesLeft + ' left)');
    setTimeout(function () { inspectLoadingCompleteCheck(retriesLeft - 1); }, 2000);
    return;
  }
  if (controllerIdx < 0 || olccCalls.length === 0) {
    log('inspectLoadingCompleteCheck: missing a name or no calls seen, stopping here');
    return;
  }
  // Control check: RemoteRole is a known-good native AActor property
  // (function-map.md, +0x55, CONFIRMED by other means). If the class-cache
  // scan can't find this either, the scan itself is broken, not a fact about
  // Controller specifically.
  const remoteRoleIdx = findNameIndex('RemoteRole');
  if (remoteRoleIdx >= 0) {
    log('  control check: RemoteRole via class-cache scan = ' + hxOrNull(findFieldOffsetByCacheScan(remoteRoleIdx)) + ' (expect 0x55)');
  }
  olccCalls.forEach(function (e) {
    const pawn = e.actor;
    let pawnClass = null, controller = null;
    try { pawnClass = pawn.add(0x34).readPointer(); } catch (err) {}
    // Primary: the class-cache scan (7o(9)-proven technique). Fallback: the
    // live Children/SuperStruct walk, kept only as a diagnostic -- its own
    // control check above already showed it unreliable this session, so a
    // null here is expected and not itself news.
    let offset = findFieldOffsetByCacheScan(controllerIdx);
    const viaCache = offset !== null;
    if (offset === null && pawnClass) offset = findPropertyOffset(pawnClass, controllerIdx, 'Controller');
    if (offset !== null) { try { controller = pawn.add(offset).readPointer(); } catch (err) {} }
    log('OnLoadingCompleteCheck actor(Pawn)=' + pawn + '  Class=' + pawnClass
      + '  Controller offset=' + hxOrNull(offset) + ' (via ' + (viaCache ? 'class-cache' : 'Children-walk/none') + ')'
      + '  Controller=' + (controller ? controller : 'NULL/unread'));
    if (!controller || controller.isNull()) return;
    let role = null, remoteRole = null;
    try { remoteRole = controller.add(0x55).readU8(); role = controller.add(0x56).readU8(); } catch (err) {}
    log('  Controller Role=' + (role === null ? '?' : roleName(role))
      + '  RemoteRole=' + (remoteRole === null ? '?' : roleName(remoteRole)));
    if (firstConnection === null) { log('  no Connection captured yet (no SendBunch seen) -- cannot scan Channels[]'); return; }
    let found = null;
    for (let i = 0; i < 1023; i++) { // MAX_CHANNELS = 1023, wire-format.md
      let ch;
      try { ch = firstConnection.add(0xed0 + i * 4).readPointer(); } catch (err) { break; }
      if (ch.isNull()) continue;
      let actorOnCh;
      try { actorOnCh = ch.add(0x6c).readPointer(); } catch (err) { continue; }
      if (actorOnCh.equals(controller)) { found = { i: i, ch: ch }; break; }
    }
    if (!found) { log('  no open channel on Connection=' + firstConnection + ' has Actor==Controller'); return; }
    let flags = null, openAcked = null;
    try { flags = found.ch.add(0x40).readU32(); openAcked = (flags & 1) !== 0; } catch (err) {}
    log('  Controller\'s channel: ChIndex=' + found.i + '  Channel=' + found.ch
      + '  flags=0x' + (flags === null ? '?' : flags.toString(16)) + '  OpenAcked=' + openAcked);
  });
}
function hxOrNeg(v) { return v < 0 ? 'not found' : '0x' + v.toString(16); }
function hxOrNull(v) { return v === null ? 'not found' : '0x' + v.toString(16); }

function resolveNames() {
  const candidates = [];
  Process.getModuleByName('Fury.exe').enumerateRanges('rw-').forEach(function (r) {
    for (let a = 0; a + 12 <= r.size; a += 4) {
      const p = r.base.add(a);
      let data, num, max;
      try { data = p.readPointer(); num = p.add(4).readS32(); max = p.add(8).readS32(); } catch (e) { continue; }
      // Fury.exe's own GNames table has tens of thousands of entries by the
      // time the client is this far in (past JOIN); a low bar here would
      // over-match short-lived unrelated TArrays. 5000 is well under the
      // real count and well above any decoy.
      if (num < 5000 || num > 0x400000 || max < num || data.isNull()) continue;
      let e0;
      try { e0 = data.readPointer(); } catch (e) { continue; }
      const layout = matchNone(e0);
      if (layout) candidates.push({ tarray: p, data: data, num: num, layout: layout });
    }
  });
  log('GNames search: ' + candidates.length + ' candidate(s)' +
      candidates.map(function (c) {
        return '\n    TArray@' + c.tarray + ' Data=' + c.data + ' Num=' + c.num +
               ' strOff=' + hxOrNull(c.layout.off) + ' wide=' + c.layout.wide;
      }).join(''));
  if (candidates.length !== 1) { log('GNames: not exactly one candidate, names left unresolved'); return; }
  gnames = candidates[0];
  log('GNames resolved: Data=' + gnames.data + ' Num=' + gnames.num);
  inspectLoadingCompleteCheck();
}

send({ ready: true });
