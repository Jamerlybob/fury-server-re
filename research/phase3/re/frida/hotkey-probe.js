'use strict';
// Gate-4 live probe: does CheckUseItem (GODynamicPlayerController.uc:11906)
// even get reached when the ability hotkey/click fires, and does it lead to
// ServerQueueAbility / ServerQueueAbilityNoCache? ability-state-probe.js
// already showed every reference CheckUseItem null-checks is populated and
// every script-level gate it evaluates should pass by default (see
// research/phase4a/README.md), so the answer isn't in static state -- it
// needs to be caught live.
//
// Reuses processevent-probe.js's UObject::ProcessEvent hook
// (0x10D71F40) but filters to a handful of Name# up front instead of
// dedupe-and-cap logging every call, which stalled the client's main thread
// hard enough to trip its own link-dead timeout (processevent-probe.js
// comment, 7o(7) rev 1). GNAMES/GOBJECTS addresses are ability-state-probe.js's
// (0x116227a0 / 0x116227c4), confirmed live in the same build.
const BASE = ptr('0x10900000');
function va(x) { return BASE.add(x - 0x10900000); }
const GNAMES = ptr('0x116227a0');
// Read fresh every call, not cached at load: when the script is loaded into a
// frida.spawn()-suspended process (hotkey-postbeginplay-run.py), GNAMES isn't
// populated yet at load time -- caching data/num here once produced a
// null-pointer snapshot and every later nameAt() call resolved to "null"
// even after the engine finished initializing (seen 2026-09-17, run
// 20260917-213335-spawn.txt). Re-reading the two fields per call costs
// nothing and is correct in both the suspended-spawn and already-running
// attach cases.
function nameAt(i) {
  try {
    const data = GNAMES.readPointer();
    return data.add(i * 4).readPointer().add(0x10).readUtf16String(128);
  } catch (_) { return null; }
}
function objectName(o) { try { return nameAt(o.add(0x2c).readU32()); } catch (_) { return null; } }
function className(o) { try { return objectName(o.add(0x34).readPointer()); } catch (_) { return null; } }

const TARGETS = ['CheckUseItem', 'ServerQueueAbility', 'ServerQueueAbilityNoCache', 'ReportAbilityFailureCode', 'IsAbilityInProgress', 'PostBeginPlay'];
const idxToName = {};
let seq = 0;
function log(tag) { seq++; send({ seq: seq, tag: tag, t: Date.now() }); }

// Same suspended-spawn problem applies to resolving TARGETS -> Name# up
// front: GNAMES.num can read 0 at script-load time, before resume(). Retry
// until the table looks populated (num comfortably above the highest
// TARGETS index we've ever seen, ~32000) or we give up after ~30s.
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

// Sanity check (added after run 1 found zero target hits): confirm the hook
// is actually firing at all, by logging every distinct Name# seen once
// (first-seen dedupe, same technique as processevent-probe.js, so idle/Tick
// spam doesn't flood). If this stays empty too, the hook itself isn't
// intercepting, not that the ability path is unreached.
let peCalls = 0;
const seenNames = new Set();
const MAX_DISTINCT = 400;

Interceptor.attach(va(0x10D71F40), {
  onEnter: function (args) {
    peCalls++;
    const func = args[0];
    let idx;
    try { idx = func.add(0x2c).readU32(); } catch (e) { return; }
    const hitName = idxToName[idx];
    if (hitName !== undefined) {
      const actor = this.context.ecx;
      let p0 = null;
      try { p0 = args[1].readS32(); } catch (e) {}
      log('*** ' + hitName + '  Actor=' + actor + ' class=' + className(actor) + '  arg0(Parms as int32)=' + p0);
      return;
    }
    if (seenNames.has(idx) || seenNames.size >= MAX_DISTINCT) return;
    seenNames.add(idx);
    log('first-seen Name#=' + idx + ' "' + nameAt(idx) + '"  (call #' + peCalls + ')');
  }
});

setTimeout(function () { log('ProcessEvent call count so far: ' + peCalls + ', distinct names: ' + seenNames.size); }, 5000);

send({ ready: true });
