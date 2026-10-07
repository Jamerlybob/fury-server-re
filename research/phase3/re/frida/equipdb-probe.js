'use strict';
// m4 mesh-invisibility audit, continued a third time. meshparts-probe.js found
// six of nine body slots stay NULL and named two shared, not-yet-read-live
// candidate mechanisms in GOEquipmentDatabase (STATE.md, rule 4: no cause
// assumed): whether facialStyleData/hairStyleData contain an entry for
// assetID 1, and whether defaultMaleMeshes[4..7] were ever populated by
// Initialise(). GOEquipmentDatabase is reached only via the native-only
// GOSingletons.GetSharedSystems() (no confirmed address for that native), so
// this probe finds the live instance a different way: it hooks
// UObject::ProcessEvent (0x10D71F40, callee entry, confirmed in
// processevent-probe.js/7o(7)) and watches for the three GOEquipmentDatabase
// methods GOStitchedPawn.LoadMeshComponent calls per slot
// (GetFacialAssetString/GetHairAssetString/GetEquipmentDefaultAssetStrings,
// GOEquipmentDatabase.uc:189,262,379). ECX at that call *is* the live
// GOEquipmentDatabase singleton -- no separate lookup needed. The object's
// class is verified by name before trusting it (not assumed from the called
// method's name alone).
//
// Overhead note (processevent-probe.js/7o(7) rev1 paid for this already):
// ProcessEvent fires for every scripted event in the game, tens of thousands
// of calls/minute. Per-call work here is a bare Map increment/set, no send();
// results are gathered into one message after the hold, same shape as
// meshparts-probe.js's single post-hold dump.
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

// Same minimal ReceivedBunch/success-exit hooks as meshparts-probe.js, kept
// only for timing/context in the trace.
let rb = 0;
hook(0x10B3E0F0, 'ActorChannel::ReceivedBunch',
  function () { rb++; log('[' + rb + '] ENTER ReceivedBunch'); },
  function (ret) { log('[' + rb + '] RETURN'); });
hook(0x10B3EA05, 'success-exit', function () { log('  -> SUCCESS exit 0x10B3EA05'); });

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

// --- ProcessEvent watch: cheap per-call bookkeeping only, no send(). ---
// counts: every distinct Function Name# seen, call count -- lets the dump
// below confirm (or refute) that our three target methods are called at all,
// not just capture one sample of each.
const counts = new Map();
const firstSeen = new Map(); // nameIdx -> { ecx, parms0 }
hook(0x10D71F40, 'UObject::ProcessEvent', function (args) {
  const func = args[0];
  const nameIdx = u32(func.add(0x2c));
  if (nameIdx === null) return;
  counts.set(nameIdx, (counts.get(nameIdx) || 0) + 1);
  if (firstSeen.has(nameIdx)) return;
  let parms0 = null;
  try { parms0 = args[1].readS32(); } catch (e) {}
  firstSeen.set(nameIdx, { ecx: this.context.ecx, parms0: parms0 });
});

// --- GNames: same scan+verify technique as meshparts-probe.js ---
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
  firstSeen.forEach(function (v, k) { if (k > maxIdx) maxIdx = k; });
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
  log('GNames search: ' + candidates.length + ' candidate(s), max seen Name#=' + hx(maxIdx));
  if (candidates.length !== 1) { log('GNames: not exactly one candidate, names left unresolved'); return false; }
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
        mask:f.add(0x80).readU32()});
    }
  }
  return result;
}

function className(obj) {
  try { return nameString(obj.add(0x34).readPointer().add(0x2c).readU32()); }
  catch (e) { return null; }
}

// FString is TArray<TCHAR>: Data ptr @0, ArrayNum @4, ArrayMax @8. This
// build's TCHAR is confirmed UTF-16 independently (GNames, 7o(8)); no new
// encoding guess is being made here. Raw hex is printed alongside the decode
// so a wrong guess is visible, not silently trusted.
function readFString(addr) {
  const data = addr.readPointer();
  const num = addr.add(4).readS32();
  let text = null;
  if (!data.isNull() && num > 0 && num < 260) {
    try { text = data.readUtf16String(num - 1); } catch (e) { try { text = data.readCString(num - 1); } catch (e2) {} }
  }
  const dumpLen = Math.max(0, Math.min((num > 0 ? num * 2 : 8), 64));
  let raw = '';
  try { raw = dumpLen > 0 ? hexdump(data, { length: dumpLen, header: false, ansi: false }) : '<empty>'; } catch (e) { raw = '<unreadable>'; }
  return { data: data, num: num, text: text, raw: raw };
}

function dumpTArray(addr, label) {
  const data = addr.readPointer();
  const num = addr.add(4).readS32();
  const max = addr.add(8).readS32();
  log(label + '  Data=' + data + '  Count=' + num + '  Max=' + max);
  return { data: data, num: num, max: max };
}

function isModulePointer(p) {
  return !p.isNull() && p.compare(BASE) >= 0 && p.compare(BASE.add(Process.getModuleByName('Fury.exe').size)) < 0;
}

function validUObject(obj) {
  try {
    if (obj.isNull() || (obj.toUInt32() & 3) !== 0) return false;
    if (!isModulePointer(obj.readPointer())) return false;
    const cls = obj.add(0x34).readPointer();
    if (cls.isNull() || !isModulePointer(cls.readPointer())) return false;
    const clsClass = cls.add(0x34).readPointer();
    if (clsClass.isNull() || nameString(clsClass.add(0x2c).readU32()) !== 'Class') return false;
    const objectName = nameString(obj.add(0x2c).readU32());
    const objectClass = nameString(cls.add(0x2c).readU32());
    return objectName !== null && objectClass !== null;
  } catch (e) { return false; }
}

// Locate the engine's global UObject TArray without assuming its address.
// A candidate must have plausible TArray bounds, pass stratified UObject
// samples (module vtable, valid UClass, UClass.class == "Class" through the
// independently resolved GNames), and contain exactly one object whose class
// is GOEquipmentDatabase. The target-name requirement is a search filter; the
// structural checks are what distinguish GObjObjects from arbitrary TArrays.
function findEquipmentDatabase() {
  const candidates = [];
  const plausible = [];
  const freshTargets = [];
  const seenHeaders = new Set();
  function inspect(t, source) {
      const key = t.toString();
      if (seenHeaders.has(key)) return;
      seenHeaders.add(key);
      let data, num, max;
      try { data = t.readPointer(); num = t.add(4).readS32(); max = t.add(8).readS32(); } catch (e) { return; }
      if (data.isNull() || num < 256 || num > 1000000 || max < num || max > 2000000) return;

      let tested = 0, valid = 0;
      const sampleNames = [];
      for (let i = 0; i < 128; i++) {
        const index = Math.floor(i * (num - 1) / 127);
        let obj;
        try { obj = data.add(index * 4).readPointer(); } catch (e) { continue; }
        if (obj.isNull()) continue;
        tested++;
        if (!validUObject(obj)) continue;
        valid++;
        if (sampleNames.length < 8) sampleNames.push(className(obj) + ':' + nameString(obj.add(0x2c).readU32()));
      }
      if (tested < 8 || valid < 8 || valid * 2 < tested) return;

      const summary = { source:source, tarray:t, data:data, num:num, max:max,
        tested:tested, valid:valid, samples:sampleNames };
      if (plausible.length < 16) plausible.push(summary);
      const targets = [];
      for (let i = 0; i < num; i++) {
        let obj;
        try { obj = data.add(i * 4).readPointer(); } catch (e) { break; }
        if (!obj.isNull() && validUObject(obj) && className(obj) === 'GOEquipmentDatabase') targets.push(obj);
      }
      if (targets.length === 1) candidates.push(Object.assign({ target:targets[0] }, summary));
  }
  Process.getModuleByName('Fury.exe').enumerateRanges('rw-').forEach(function (r) {
    for (let a = 0; a + 12 <= r.size; a += 4) {
      const t = r.base.add(a);
      inspect(t, 'inline@' + t);
      try { inspect(t.readPointer(), 'pointer@' + t); } catch (e) {}
    }
  });
  log('GObjObjects plausible structural candidates (bounded): ' + plausible.length);
  plausible.forEach(function (c) {
    log('  plausible ' + c.source + ' header=' + c.tarray + ' Data=' + c.data + ' Count=' + c.num + ' Max=' + c.max +
        ' samples=' + c.valid + '/' + c.tested + ' [' + c.samples.join(', ') + ']');
  });
  log('GObjObjects search: ' + candidates.length + ' candidate(s) containing exactly one GOEquipmentDatabase');
  candidates.forEach(function (c) {
    log('  candidate ' + c.source + ' header=' + c.tarray + ' Data=' + c.data + ' Count=' + c.num + ' Max=' + c.max +
        ' samples=' + c.valid + '/' + c.tested + ' [' + c.samples.join(', ') + '] target=' + c.target);
  });
  if (plausible.length === 1) {
    const c = plausible[0];
    const nameHits = [];
    const shared = [];
    for (let i = 0; i < c.num; i++) {
      let obj;
      try { obj = c.data.add(i * 4).readPointer(); } catch (e) { break; }
      if (obj.isNull() || !validUObject(obj)) continue;
      const cn = className(obj);
      const on = nameString(obj.add(0x2c).readU32());
      if ((cn && cn.indexOf('EquipmentDatabase') >= 0) || (on && on.indexOf('EquipmentDatabase') >= 0))
        nameHits.push('[' + i + '] ' + cn + ':' + on + '@' + obj);
      if (cn === 'GOEquipmentDatabase' && on !== 'Default__GOEquipmentDatabase') freshTargets.push(obj);
      if (cn === 'GOSharedSystems') shared.push(obj);
    }
    log('  EquipmentDatabase class/name inventory: ' + nameHits.length + ' [' + nameHits.join(', ') + ']');
    log('  GOSharedSystems live instances: ' + shared.length);
    shared.forEach(function (obj) {
      const fs = fields(obj.add(0x34).readPointer());
      const init = fs.find(x=>x.name==='isInitialised');
      const travel = fs.find(x=>x.name==='isTravelling');
      const equip = fs.find(x=>x.name==='equipmentDatabase');
      let ep = null;
      try { ep = equip ? obj.add(equip.offset).readPointer() : null; } catch (e) {}
      log('    GOSharedSystems@' + obj +
          ' isInitialised=' + (init ? ((obj.add(init.offset).readU32() & init.mask) !== 0) : '<field missing>') +
          ' isTravelling=' + (travel ? ((obj.add(travel.offset).readU32() & travel.mask) !== 0) : '<field missing>') +
          ' equipmentDatabase=' + ep + ' class=' + (ep && !ep.isNull() ? className(ep) : null));
    });
  }
  log('  Fresh non-default GOEquipmentDatabase instances after full scan: ' + freshTargets.length +
      ' [' + freshTargets.join(', ') + ']');
  if (freshTargets.length === 1) return freshTargets[0];
  return candidates.length === 1 ? candidates[0].target : null;
}

const TARGETS = ['GetFacialAssetString', 'GetHairAssetString', 'GetEquipmentDefaultAssetStrings'];

function dumpEquipmentDatabase(ecx) {
  const cls = ecx.add(0x34).readPointer();
  const fs = fields(cls);
  log('GOEquipmentDatabase instance @' + ecx);

  ['facialStyleData', 'hairStyleData'].forEach(function (name) {
    const f = fs.find(x => x.name === name);
    if (!f) { log('  ' + name + ' FIELD NOT FOUND'); return; }
    const ar = dumpTArray(ecx.add(f.offset), '  ' + name + ' offset=' + hx(f.offset));
    let inner = null, scriptStruct = null;
    try { inner = f.p.add(0x7c).readPointer(); scriptStruct = inner.add(0x7c).readPointer(); } catch (e) {}
    const innerClass = inner && !inner.isNull() ? className(inner) : null;
    const structClass = scriptStruct && !scriptStruct.isNull() ? className(scriptStruct) : null;
    log('    Inner=' + inner + ' class=' + innerClass + ' Struct=' + scriptStruct +
        ' class=' + structClass + ' elemSize=' + (inner && !inner.isNull() ? u32(inner.add(0x48)) : null));
    if (innerClass !== 'StructProperty' || structClass !== 'ScriptStruct' || ar.num < 1 || ar.data.isNull()) return;
    const members = fields(scriptStruct);
    log('    members: ' + members.map(x=>x.name + ':' + x.type + '@' + hx(x.offset) + '/' + x.size).join(', '));
    const elemSize = u32(inner.add(0x48));
    for (let i = 0; i < Math.min(ar.num, 3); i++) {
      const elem = ar.data.add(i * elemSize);
      const values = [];
      members.forEach(function (m) {
        if (m.type === 'ByteProperty') values.push(m.name + '=' + elem.add(m.offset).readU8());
        else if (m.type === 'BoolProperty') values.push(m.name + '=' + ((elem.add(m.offset).readU32() & m.mask) !== 0));
        else if (m.type === 'StrProperty') values.push(m.name + '=' + JSON.stringify(readFString(elem.add(m.offset)).text));
      });
      log('    [' + i + '] ' + values.join('  '));
    }
  });

  ['defaultMaleMeshes', 'defaultFemaleMeshes'].forEach(function (name) {
    const f = fs.find(x => x.name === name);
    if (!f) { log('  ' + name + ' FIELD NOT FOUND'); return; }
    log('  ' + name + ' offset=' + hx(f.offset) + ' dim=' + f.dim + ' elemSize=' + f.size);
    for (let i = 0; i < f.dim; i++) {
      const r = readFString(ecx.add(f.offset + i * f.size));
      log('    [' + i + '] Data=' + r.data + ' Num=' + r.num + ' text=' + JSON.stringify(r.text) + '\n' + r.raw);
    }
  });
}

function afterSpawns() {
  try {
    if (!resolveNames()) return;
    const pawns = spawned.filter(s=>nameString(s.classIdx)==='GOCombatAvatar');
    log('EQUIPDB pawn count=' + pawns.length);
    pawns.forEach(function (p) { log('  pawn UObject validation=' + validUObject(p.actor) + ' class=' + className(p.actor)); });

    // Resolve which Name# corresponds to each target, and how many times it
    // fired (0 is itself informative: the call path never ran at all).
    const byName = new Map();
    firstSeen.forEach(function (v, idx) { byName.set(nameString(idx), { idx: idx, count: counts.get(idx) || 0, ecx: v.ecx, parms0: v.parms0 }); });
    let confirmedEcx = null;
    TARGETS.forEach(function (t) {
      const hit = byName.get(t);
      if (!hit) { log('TARGET ' + t + ': never called (Name# not seen)'); return; }
      const cls = className(hit.ecx);
      log('TARGET ' + t + ' Name#=' + hx(hit.idx) + ' calls=' + hit.count +
          ' ECX=' + hit.ecx + ' ECX.class=' + cls + ' parms0(assetID?)=' + hit.parms0);
      if (cls === 'GOEquipmentDatabase' && !confirmedEcx) confirmedEcx = hit.ecx;
    });

    if (!confirmedEcx) {
      log('No target call resolved through ProcessEvent; trying the self-verifying GObjObjects scan.');
      confirmedEcx = findEquipmentDatabase();
    }
    if (confirmedEcx) dumpEquipmentDatabase(confirmedEcx);
    else log('No uniquely verified GOEquipmentDatabase instance; dumping nothing further.');
  } catch(e) { log('AUDIT ERROR '+e.stack); }
}
send({ready:true});
