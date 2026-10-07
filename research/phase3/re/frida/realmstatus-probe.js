'use strict';
// Read-only verification that the native realm updater parsed the stub body.
// Uses the pinned build-35256 reflection globals established by the milestone-4
// probes.
const GNAMES = ptr('0x116227a0');
const GOBJECTS = ptr('0x116227c4');
let names = null;
let seq = 0;

function log(tag) {
  send({ seq: ++seq, tag: tag, tid: Process.getCurrentThreadId(), t: Date.now() });
}

function nameAt(index) {
  if (!names || index < 0 || index >= names.num) return null;
  try {
    const entry = names.data.add(index * 4).readPointer();
    return entry.isNull() ? null : entry.add(0x10).readUtf16String(128);
  } catch (e) { return null; }
}

function objectName(obj) {
  try { return nameAt(obj.add(0x2c).readU32()); } catch (e) { return null; }
}

function className(obj) {
  try { return objectName(obj.add(0x34).readPointer()); } catch (e) { return null; }
}

function initialiseNames() {
  try {
    const data = GNAMES.readPointer();
    const num = GNAMES.add(4).readS32();
    const max = GNAMES.add(8).readS32();
    if (data.isNull() || num < 5000 || max < num) throw new Error('GNames not ready');
    names = { data: data, num: num };
    if (nameAt(0) !== 'None') throw new Error('GNames sanity check failed');
    log('GNames ready Data=' + data + ' Num=' + num);
  } catch (e) {
    log('name initialisation failed: ' + e.stack);
  }
}

function fields(structObject) {
  const result = [];
  const seen = new Set();
  for (let c = structObject; !c.isNull(); c = c.add(0x3c).readPointer()) {
    for (let f = c.add(0x4c).readPointer(); !f.isNull(); f = f.add(0x40).readPointer()) {
      const key = f.toString();
      if (seen.has(key)) throw new Error('field cycle');
      seen.add(key);
      const fc = f.add(0x34).readPointer();
      if ((fc.add(0xb8).readU32() & 0x8000) === 0) continue;
      result.push({ p: f, name: objectName(f), type: objectName(fc),
        offset: f.add(0x64).readU32(), size: f.add(0x48).readU32() });
    }
  }
  return result;
}

function findLiveRealmUpdate() {
  const data = GOBJECTS.readPointer();
  const num = GOBJECTS.add(4).readS32();
  const max = GOBJECTS.add(8).readS32();
  if (data.isNull() || num < 10000 || max < num) throw new Error('GObjObjects not ready');
  const hits = [];
  for (let i = 0; i < num; i++) {
    let obj;
    try { obj = data.add(i * 4).readPointer(); } catch (e) { break; }
    if (obj.isNull() || className(obj) !== 'GOACRealmUpdate') continue;
    const name = objectName(obj);
    if (name && name.indexOf('Default__') !== 0) hits.push({ obj: obj, name: name, index: i });
  }
  log('GObjObjects Data=' + data + ' Num=' + num + ' live GOACRealmUpdate count=' +
      hits.length + ' [' + hits.map(h => h.index + ':' + h.name + '@' + h.obj).join(', ') + ']');
  if (hits.length !== 1) throw new Error('expected exactly one live GOACRealmUpdate');
  return hits[0].obj;
}

function inspect() {
  try {
    const obj = findLiveRealmUpdate();
    const realmInfo = fields(obj.add(0x34).readPointer()).find(f => f.name === 'realmInfo');
    if (!realmInfo || realmInfo.type !== 'ArrayProperty') throw new Error('realmInfo ArrayProperty not found');
    const array = obj.add(realmInfo.offset);
    const data = array.readPointer();
    const num = array.add(4).readS32();
    const max = array.add(8).readS32();
    log('realmInfo offset=0x' + realmInfo.offset.toString(16) + ' Data=' + data +
        ' Count=' + num + ' Max=' + max);
    if (num > 0 && !data.isNull()) {
      log('realmInfo raw first 16 bytes:\n' +
          hexdump(data, { length: 16, header: false, ansi: false }));
    }
  } catch (e) {
    log('inspection failed: ' + e.stack);
  }
}

initialiseNames();
inspect();
send({ ready: true });
