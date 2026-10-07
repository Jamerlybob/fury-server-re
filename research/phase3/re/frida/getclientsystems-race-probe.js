'use strict';
// Gate 4: does GOGameScoreELM's PostBeginPlay run BEFORE or AFTER
// GetClientSystems()'s cached return value (DAT_1160df98, found by
// decompiling the live-resolved Func VA 0x10dc4e80 -- see
// research/phase3/re/function-map.md "Native function binding" and
// research/phase4a/README.md) is populated? research/phase4a/README.md
// already showed PostBeginPlay fires and m_gameScore still reads null
// afterward. If DAT_1160df98 is still 0x0 at the exact moment PostBeginPlay
// runs, GetClientSystems() returns None during that call, and script's
// "CLIENTGAMEINSTANCE.m_gameScore = self" becomes a silent no-op write
// through a None reference -- an init-order race on this shortcut route,
// not a broken assignment.
//
// Reuses hotkey-probe.js's GNAMES/ProcessEvent-hook pattern (fresh-read
// fix included) plus a tight setInterval poll of the raw global.
const BASE = ptr('0x10900000');
function va(x) { return BASE.add(x - 0x10900000); }
const GNAMES = ptr('0x116227a0');
function nameAt(i) {
  try {
    const data = GNAMES.readPointer();
    return data.add(i * 4).readPointer().add(0x10).readUtf16String(128);
  } catch (_) { return null; }
}
function objectName(o) { try { return nameAt(o.add(0x2c).readU32()); } catch (_) { return null; } }
function className(o) { try { return objectName(o.add(0x34).readPointer()); } catch (_) { return null; } }

const CACHE = ptr('0x1160df98');
function cached() { try { return CACHE.readPointer(); } catch (_) { return null; } }

let seq = 0;
function log(tag) { seq++; send({ seq: seq, t: Date.now(), tag: tag }); }

// Poll tightly so the "first became non-null" timestamp is tight enough to
// compare against the PostBeginPlay hook's own Date.now() reading.
let lastWasNull = cached() === null || cached().isNull();
log('initial DAT_1160df98=' + cached());
const pollTimer = setInterval(function () {
  const c = cached();
  const isNull = c === null || c.isNull();
  if (lastWasNull && !isNull) {
    log('*** DAT_1160df98 became non-null: ' + c + ' class=' + className(c) + ' name=' + objectName(c));
  }
  lastWasNull = isNull;
}, 10);

const TARGETS = ['PostBeginPlay'];
const idxToName = {};
let resolveAttempts = 0;
function tryResolveTargets() {
  resolveAttempts++;
  let num = 0;
  try { num = GNAMES.add(4).readS32(); } catch (_) {}
  const targetIdx = {};
  if (num > 1000) {
    for (let i = 0; i < num; i++) {
      const s = nameAt(i);
      if (s !== null && TARGETS.indexOf(s) !== -1 && !(s in targetIdx)) targetIdx[s] = i;
    }
  }
  if (Object.keys(targetIdx).length === TARGETS.length || resolveAttempts >= 60) {
    log('target indices (num=' + num + ', attempt=' + resolveAttempts + '): ' + JSON.stringify(targetIdx));
    Object.keys(targetIdx).forEach(function (k) { idxToName[targetIdx[k]] = k; });
    return;
  }
  setTimeout(tryResolveTargets, 500);
}
tryResolveTargets();

Interceptor.attach(va(0x10D71F40), {
  onEnter: function (args) {
    const func = args[0];
    let idx;
    try { idx = func.add(0x2c).readU32(); } catch (e) { return; }
    const hitName = idxToName[idx];
    if (hitName === undefined) return;
    const actor = this.context.ecx;
    const cls = className(actor);
    if (cls !== 'GOGameScoreELM') return; // only the actor this gate cares about
    const c = cached();
    log('*** ' + hitName + ' ENTER on GOGameScoreELM  Actor=' + actor
      + '  DAT_1160df98 at this instant=' + c + (c && !c.isNull() ? ' (non-null)' : ' (NULL)'));
  },
  onLeave: function () {
    // no-op; onEnter carries the timestamp we need
  }
});

setTimeout(function () { clearInterval(pollTimer); log('poll window closed'); }, 20000);

send({ ready: true });
