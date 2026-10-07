'use strict';
// Read-only snapshot of the client objects that gate the native HotKey path.
const GNAMES = ptr('0x116227a0');
const GOBJECTS = ptr('0x116227c4');
// Read fresh every call, not cached at load (hotkey-probe.js, 2026-09-17):
// a frida.spawn()-suspended process hasn't populated GNAMES yet at script-load
// time, so a one-time snapshot here reads a null/stale pointer and every
// later lookup silently resolves to "null" for the rest of the run.
function nameAt(i) { try { const data = GNAMES.readPointer(); return data.add(i * 4).readPointer().add(0x10).readUtf16String(128); } catch (_) { return null; } }
function objectName(o) { try { return nameAt(o.add(0x2c).readU32()); } catch (_) { return null; } }
function className(o) { try { return objectName(o.add(0x34).readPointer()); } catch (_) { return null; } }
function fields(c) {
  const out = [], seen = new Set();
  for (; !c.isNull(); c = c.add(0x3c).readPointer()) {
    for (let f = c.add(0x4c).readPointer(); !f.isNull(); f = f.add(0x40).readPointer()) {
      if (seen.has(f.toString())) throw new Error('field cycle');
      seen.add(f.toString());
      const fc = f.add(0x34).readPointer();
      if ((fc.add(0xb8).readU32() & 0x8000) === 0) continue;
      out.push({ name: objectName(f), type: objectName(fc), offset: f.add(0x64).readU32() });
    }
  }
  return out;
}
function live(classWanted) {
  const data = GOBJECTS.readPointer(), num = GOBJECTS.add(4).readS32(), hits = [];
  for (let i = 0; i < num; i++) {
    let o; try { o = data.add(i * 4).readPointer(); } catch (_) { break; }
    if (o.isNull() || className(o) !== classWanted) continue;
    const n = objectName(o);
    if (n && n.indexOf('Default__') !== 0) hits.push(o);
  }
  return hits;
}
function ref(obj, prop) {
  const f = fields(obj.add(0x34).readPointer()).find(x => x.name === prop);
  if (!f) return prop + '=<property missing>';
  const p = obj.add(f.offset).readPointer();
  return prop + '@0x' + f.offset.toString(16) + '=' + p + (p.isNull() ? '' : ' class=' + className(p) + ' name=' + objectName(p));
}
// Gate 4 follow-up (function-map.md "Native function binding"): find the
// GetClientSystems UFunction export live and read the iNative/Func fields
// UFunction::Bind() (0x10D5E2B0) writes, now that those offsets are
// confirmed from static RE. A UClass is itself a GOBJECTS entry whose own
// class is named "Class"; walk GOBJECTS directly rather than reusing live()
// (which filters out anything named "Default__*", which a UClass is not,
// but also expects classWanted to be the *instance* class, not "Class"
// itself -- clearer to special-case this one lookup).
function findClassObject(name) {
  const data = GOBJECTS.readPointer(), num = GOBJECTS.add(4).readS32();
  for (let i = 0; i < num; i++) {
    let o; try { o = data.add(i * 4).readPointer(); } catch (_) { continue; }
    if (o.isNull()) continue;
    if (className(o) === 'Class' && objectName(o) === name) return o;
  }
  return null;
}
// function-map.md's Ghidra-derived note says UStruct::Children is +0x74, but
// fields() above has empirically walked +0x4c (as the head, linked via
// UField::Next +0x40) correctly across many live sessions -- try +0x4c
// first since it's live-validated, and fall back to +0x74 to see which
// one (if either) actually reaches a UFunction-flagged entry.
function findFunction(classObj, name) {
  for (const headOff of [0x4c, 0x74]) {
    let steps = 0;
    for (let f = classObj.add(headOff).readPointer(); !f.isNull(); f = f.add(0x40).readPointer()) {
      if (++steps > 10000) break; // cycle guard: wrong offset could loop forever
      const fc = f.add(0x34).readPointer();
      if ((fc.add(0xb8).readU32() & 0x80000) === 0) continue;
      if (objectName(f) === name) return { fn: f, headOff: headOff };
    }
  }
  return null;
}
rpc.exports = { snapshot() {
const result = [];
try {
  const pawn = live('GOCombatAvatar'), pri = live('GOPlayerReplicationInfo'), pc = live('GOCombatPlayerController');
  result.push('live counts pawn=' + pawn.length + ' pri=' + pri.length + ' pc=' + pc.length);
  if (pawn.length === 1) {
    result.push(ref(pawn[0], 'PlayerInfo'));
    result.push(ref(pawn[0], 'pawnCombatValues'));
    result.push(ref(pawn[0], 'cooldownTimers'));
    const physics = fields(pawn[0].add(0x34).readPointer()).find(x => x.name === 'Physics');
    if (physics) result.push('Physics=' + pawn[0].add(physics.offset).readU8() + ' offset=0x' + physics.offset.toString(16));
  }
  if (pri.length === 1) result.push(ref(pri[0], 'pawnCombatValues'));
  if (pc.length === 1) {
    result.push(ref(pc[0], 'cliCommands'));
    result.push(ref(pc[0], 'PlayerReplicationInfo'));
  }
  // Gate 4 fix 2 check: GOCLI_P_HotKey reads
  // GOSingletons.GetClientSystems().CLIENTGAMEINSTANCE.m_gameScore.currentPhase
  // via GetGameScoreObject/IsGameplayInProgress. Read that chain directly
  // instead of relying on a ProcessEvent hook (CheckUseItem/GOCLI_P_HotKey
  // internals may never route through ProcessEvent at all).
  const gameScoreLive = live('GOGameScoreELM');
  result.push('live GOGameScoreELM count=' + gameScoreLive.length);
  if (gameScoreLive.length === 1) {
    const cpField = fields(gameScoreLive[0].add(0x34).readPointer()).find(x => x.name === 'currentPhase');
    if (cpField) result.push('GOGameScoreELM.currentPhase@0x' + cpField.offset.toString(16) + '=' + gameScoreLive[0].add(cpField.offset).readU8());
  }
  const clientSystems = live('GOClientSystems');
  result.push('live GOClientSystems count=' + clientSystems.length);
  if (clientSystems.length === 1) {
    const csFields = fields(clientSystems[0].add(0x34).readPointer());
    const giField = csFields.find(x => x.name === 'CLIENTGAMEINSTANCE');
    if (!giField) { result.push('CLIENTGAMEINSTANCE=<field missing>'); }
    else {
      const giPtr = clientSystems[0].add(giField.offset).readPointer();
      result.push('CLIENTGAMEINSTANCE@0x' + giField.offset.toString(16) + '=' + giPtr);
      if (!giPtr.isNull()) {
        const giFields = fields(giPtr.add(0x34).readPointer());
        const gsField = giFields.find(x => x.name === 'm_gameScore');
        if (!gsField) { result.push('m_gameScore=<field missing>'); }
        else {
          const gsPtr = giPtr.add(gsField.offset).readPointer();
          result.push(ref(giPtr, 'm_gameScore'));
          if (!gsPtr.isNull()) {
            const gsFields = fields(gsPtr.add(0x34).readPointer());
            const cpField = gsFields.find(x => x.name === 'currentPhase');
            if (!cpField) { result.push('currentPhase=<field missing>'); }
            else { result.push('currentPhase@0x' + cpField.offset.toString(16) + '=' + gsPtr.add(cpField.offset).readU8()); }
          }
        }
      }
    }
  }
  // Ability activation research thread (2026-09-17 cont.): GOAvatar.PerformAbility
  // -> GODynamicPlayerController.PreRequestAbility's first check is
  // IsRestrictedByGameType(GOSingletons.GetGameInfo().GameType), and
  // GetGameInfo() returns GOGameInfo -- a Fury subclass -- while the live
  // PostBeginPlay trace only ever showed a plain engine `GameInfo` actor on
  // this shortcut route. Does a GOGameInfo instance exist anywhere at all?
  const gameInfoLive = live('GOGameInfo');
  result.push('live GOGameInfo count=' + gameInfoLive.length);
  const plainGameInfo = live('GameInfo');
  result.push('live GameInfo (plain engine class) count=' + plainGameInfo.length);

  const gosingletons = findClassObject('GOSingletons');
  if (!gosingletons) { result.push('GOSingletons class object=<not found>'); }
  else {
    result.push('GOSingletons class object=' + gosingletons);
    const gcs = findFunction(gosingletons, 'GetClientSystems');
    if (!gcs) { result.push('GetClientSystems function=<not found>'); }
    else {
      const fn = gcs.fn;
      const flags = fn.add(0x8c).readU32();
      const iNative = fn.add(0x90).readU16();
      const func = fn.add(0xa8).readPointer();
      result.push('GetClientSystems@' + fn + ' (via +0x' + gcs.headOff.toString(16)
        + ' children head) FunctionFlags=0x' + flags.toString(16)
        + ' iNative=' + iNative + ' Func=' + func);
      // Func (0x10dc4e80) decompiles as a shared "return a cached global"
      // stub: `*param_2 = DAT_1160df98`. If that global differs from (or is
      // null vs) the live GOClientSystems instance GOBJECTS enumeration
      // finds, that -- not PostBeginPlay -- is why m_gameScore never landed
      // on the object being read back (research/phase4a/README.md).
      try {
        const cached = ptr('0x1160df98').readPointer();
        result.push('DAT_1160df98 (GetClientSystems cached return value)=' + cached
          + (cached.isNull() ? '' : ' class=' + className(cached) + ' name=' + objectName(cached)));
      } catch (e) { result.push('DAT_1160df98 read failed: ' + e); }
    }
  }
} catch (e) { result.push('ERROR ' + e.stack); }
return result;
} };
