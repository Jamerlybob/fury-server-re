'use strict';
// Appearance audit. Spawn/name resolution reused from viewtarget-probe.js.
// Read-only reflection: Children +0x4c is the corrected offset confirmed in
// wire-format.md section 2.1; the old function-map +0x74 is stale.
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


function fields(cls) {
  const result = [];
  const seen = new Set();
  for (let c = cls; !c.isNull(); c = c.add(0x3c).readPointer()) {
    for (let f = c.add(0x4c).readPointer(); !f.isNull(); f = f.add(0x40).readPointer()) {
      if (seen.has(f.toString())) throw new Error('field cycle');
      seen.add(f.toString());
      const fc = f.add(0x34).readPointer();
      if ((fc.add(0xb8).readU32() & 0x8000) === 0) continue;
      result.push({p:f, name:nameString(f.add(0x2c).readU32()),
        type:nameString(fc.add(0x2c).readU32()), offset:f.add(0x64).readU32(),
        size:f.add(0x48).readU32(), dim:f.add(0x44).readU32(),
        // UBoolProperty's type-specific slot is the bit mask (wire-format
        // section 2.2); all packed bools at the same offset need this mask.
        mask:f.add(0x80).readU32()});
    }
  }
  return result;
}
function inspectObject(obj, wanted, label) {
  const fs = fields(obj.add(0x34).readPointer());
  for (const f of fs.filter(f => wanted.includes(f.name))) {
    const addr = obj.add(f.offset);
    const bool = f.type === 'BoolProperty'
      ? ' mask='+hx(f.mask)+' value='+((addr.readU32() & f.mask) !== 0)
      : '';
    log(label+' '+f.name+' type='+f.type+' offset='+hx(f.offset)+' dim='+f.dim+
      ' size='+f.size+bool+' bytes='+hexdump(addr,{length:Math.min(f.size*f.dim,80),header:false,ansi:false}));
    if (f.name === 'BodyData') {
      const st = f.p.add(0x80).readPointer(); // UStructProperty::NetSerializeItem, FUN_10d8d5a0
      log('STRUCT '+nameString(st.add(0x2c).readU32())+' children='+
        JSON.stringify(fields(st).map(x=>({name:x.name,type:x.type,offset:x.offset,size:x.size,dim:x.dim}))));
    }
    if (f.name === 'Mesh') {
      const mesh = addr.readPointer();
      if (!mesh.isNull()) inspectObject(mesh,
        ['SkeletalMesh','HiddenGame','bOwnerNoSee','bOnlyOwnerSee','CastShadow','bCastDynamicShadow','bUpdateSkelWhenNotRendered'], 'Mesh');
    }
  }
}
function afterSpawns() {
  try {
    if (!resolveNames()) return;
    const pawns = spawned.filter(s=>nameString(s.classIdx)==='GOCombatAvatar');
    log('APPEARANCE pawn count='+pawns.length);
    for (const pawn of pawns) inspectObject(pawn.actor,
      ['BodyData','bIsBodyDataComplete','gender','m_skinColorIndex','Mesh','bHidden','bNeedMeshReload','bCameraFirstPerson'], 'Pawn');
    const pcs = spawned.filter(s=>nameString(s.classIdx)==='GOCombatPlayerController');
    log('APPEARANCE PC count='+pcs.length);
    for (const pc of pcs) inspectObject(pc.actor, ['Pawn','cameraDistance','Camera'], 'PC');
  } catch(e) { log('AUDIT ERROR '+e.stack); }
}
send({ready:true});
