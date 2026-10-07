'use strict';
// m4 7o(13) continued a fifth time: catch the property-application WRITE
// itself inside UActorChannel::ReceivedBunch's per-handle loop, instead of
// another candidate-value scan (STATE.md's next action after the third and
// fourth 7o(13) continuations). Answers cleanly whether the server's forced
// Physics=PHYS_Walking(1) on the Pawn ever reaches client memory at all.
//
// Full disasm pulled from C:/FuryTest/tools/listing-rb.txt (GhidraListing.java,
// FUN_10b3e0f0, already on disk from an earlier session -- no re-run needed).
// The per-handle loop's generic property-apply call:
//
//   10B3E4B0  MOV EAX,[EDI+0x48]      ; Property->ElementSize
//   10B3E4B3  IMUL ESI,EAX           ; ElementIndex * ElementSize
//   10B3E4B6  ADD ESI,[EDI+0x64]     ; + Property->Offset
//   10B3E4C4/E4CA .. E4D2  EBX := struct/array base + ESI   -- the real target Data ptr
//   10B3E4D4  MOV ECX,[ESP+0x14]     ; Channel (preserved since entry, E11A)
//   10B3E4D8  MOV EDX,[ECX+0x3c]     ; Channel->Actor
//   10B3E4DB  MOV ECX,[EDX+0xb0]     ; Actor's PackageMap-ish field (arg2)
//   10B3E4E1  MOV EAX,[EDI]          ; Property's own vtable
//   10B3E4E6  MOV EAX,[EAX+0x134]    ; vtable+0x134 = NetSerializeItem (pinned
//                                    ; 7o(11) thread A: UFloat/UInt/UDoubleProperty
//                                    ; all resolve here)
//   10B3E4EC  PUSH EBX               ; arg3 = Data (the write target)
//   10B3E4ED  PUSH ECX               ; arg2 = Map
//   10B3E4EE  PUSH EDX               ; arg1 = Ar (the bit reader, == outer param_2)
//   10B3E4EF  MOV ECX,EDI            ; this = Property
//   10B3E4F1  CALL EAX               ; UProperty::NetSerializeItem(Ar, Map, Data)
//
// So immediately before the CALL (E4F1): EDI=Property, EBX=target Data
// pointer -- the exact address about to be written. This is the
// single generic apply call site for every property type in the bunch (int,
// float, byte/enum, bool, object ref, struct), not just Physics -- so this
// hook fires once per replicated property per actor, filtered/tagged for
// "Physics" by name at log time rather than narrowed at the hook site.
//
// Property's own Name (FName index) lives at the same UObject-standard offset
// already used elsewhere in this project for other UObject-derived pointers
// (SpawnActor's `cls.add(0x2c)`, the loop-top flag test's `eax.add(0x2c)`) --
// EDI+0x2c, not re-derived here, same offset family. RawHandle EDI+0x5e is
// already pinned (7o(11) thread B, SE-7 test). Offset (EDI+0x64) and
// ElementSize (EDI+0x48) are new this pass, read straight off the disasm
// above, not guessed (rule 4).
//
// Fury.exe build 35256: fixed-base 32-bit image (0x10900000, no ASLR).

const BASE = ptr('0x10900000');
const LO = ptr('0x10900000'), HI = ptr('0x11600000');
function va(x) { return BASE.add(x - 0x10900000); }
let seq = 0;
function log(tag) { seq++; send({ seq: seq, tag: tag, tid: Process.getCurrentThreadId() }); }
function u32(p) { try { return p.readU32(); } catch (e) { return null; } }
function hx(v) { return (typeof v === 'number') ? '0x' + (v >>> 0).toString(16) : '' + v; }
function hexBuf(buf) {
  var b = new Uint8Array(buf);
  var out = [];
  for (var i = 0; i < b.length; i++) out.push(('0' + b[i].toString(16)).slice(-2));
  return out.join(' ');
}

// Catch a real fault in Fury code -- same shape as receivedbunch-probe.js.
Process.setExceptionHandler(function (d) {
  const pc = d.context.pc;
  const inFury = pc.compare(LO) >= 0 && pc.compare(HI) < 0;
  if (d.type !== 'access-violation' && !inFury) return false;
  let bytes = '';
  try { bytes = hexdump(pc.sub(16), { length: 40, header: false, ansi: false }); } catch (e) { bytes = '<unreadable>'; }
  let memop = '';
  try { if (d.memory) memop = d.memory.operation + ' @ ' + d.memory.address; } catch (e) {}
  const c = d.context;
  send({ seq: ++seq, tag: 'EXCEPTION ' + d.type + '  pc=' + pc +
        (inFury ? ' (Fury+' + pc.sub(BASE) + ')' : '') + '  ' + memop +
        '\n    eax=' + c.eax + ' ecx=' + c.ecx + ' edx=' + c.edx + ' esi=' + c.esi + ' edi=' + c.edi +
        '\n' + bytes });
  return false;
});

function hook(addr, name, onEnter, onLeave) {
  try { Interceptor.attach(va(addr), { onEnter: onEnter, onLeave: onLeave }); send({ attach: name, ok: true }); }
  catch (e) { send({ attach: name, ok: false, err: '' + e }); }
}

// GNames name resolution -- pinned 7o(8) (processevent-probe.js), reused
// verbatim in receivedbunch-probe.js and here. Fixed-base image, no ASLR, so
// the same TArray<FNameEntry*> address holds across sessions.
var GNAMES_TARRAY = ptr('0x116227A0');
var gnames = null, gnamesLogged = false;
function ensureGNames() {
  if (gnames) return;
  try {
    var data = GNAMES_TARRAY.readPointer();
    var num = GNAMES_TARRAY.add(4).readS32();
    if (!data.isNull() && num > 0) gnames = { data: data, num: num };
  } catch (e) {}
  if (gnames && !gnamesLogged) {
    gnamesLogged = true;
    log('GNames ready: TArray@' + GNAMES_TARRAY + ' Data=' + gnames.data + ' Num=' + gnames.num);
  }
}
function nameString(idx) {
  ensureGNames();
  if (!gnames || typeof idx !== 'number' || idx < 0 || idx >= gnames.num) return null;
  try {
    var entry = gnames.data.add(idx * 4).readPointer();
    if (entry.isNull()) return null;
    return entry.add(0x10).readUtf16String(128);
  } catch (e) { return null; }
}

let rb = 0;
hook(0x10B3E0F0, 'ActorChannel::ReceivedBunch',
  function () { rb++; log('[' + rb + '] ENTER ReceivedBunch  Bunch=' + this.context.esp.add(4).readPointer()); },
  function (ret) { log('[' + rb + '] RETURN  EAX=' + ret); });

// First run (m4-propapply2) found only 11 total property-apply calls across
// GRI/PRI/PC/Pawn in a 15s window, no "Physics" among them, and the Pawn's own
// channel (rb=4, bDevSpawn/weaponData) got exactly 2 properties before the
// trace moved on to a different rb. That shape matches the already-documented
// 7o(11) seventh-pass finding (a Function-typed class-cache node ending the
// per-handle loop early) rather than "ran out of bits legitimately" -- these
// two reused hooks (from receivedbunch-probe.js, unchanged) distinguish the
// two exits. Spacing check vs the E4E6 hook above: E40B is 0xDB away, E5ED is
// 0x107 away -- both comfortably clear of the ~0x40 packing danger.
hook(0x10B3E40B, 'loop-top flag-test (pre-JZ)', function () {
  var eax = this.context.eax;
  var flags = u32(eax.add(0xb8));
  log('  [' + rb + '] loop-top flag-test  EAX=' + eax + '  [EAX+0xb8]=' + hx(flags) +
      '  bit0x8000=' + ((typeof flags === 'number') ? !!(flags & 0x8000) : '?'));
});
hook(0x10B3E5ED, 'SE-7 landing (break)', function () {
  log('  [' + rb + '] -> SE-7 LANDING (loop breaks here)');
});

// The one hook that matters this pass: reads the about-to-be-written target
// address before the call executes. Hooking the CALL EAX itself (E4F1) failed
// -- 'unable to intercept function at 10B3E4F1' (same relocation shape as the
// already-documented E5A8 case: a 2-byte indirect call with too little room
// after it for Frida's trampoline). Moved 0xB earlier to E4E6 (MOV
// EAX,[EAX+0x134], 6 bytes) -- EDI (Property) and EBX (target address) are
// both already set by this point (E4D2/E4C4 and earlier), so the values read
// are identical to what the call site would give.
//
// onLeave is NOT used here for the "did it land" read: Frida's onLeave for a
// mid-function probe address fires when the *enclosing* function
// (ReceivedBunch itself) returns, not right after this one CALL -- wrong
// granularity for a call that runs many times per ReceivedBunch invocation
// (confirmed live: the first pass, propapply-probe.js's original onLeave
// here, never printed a single APPLIED line). Instead, a second hook at E4F3
// (CMP dword ptr [ESP+0x10],0x0, the instruction right after the CALL
// returns) reads EDI/EBX again -- both are non-volatile across a standard
// __thiscall/__cdecl call, so they still hold Property/target here, letting
// us read the post-write bytes at the exact same address.
let apply = 0;
var lastApply = null;
hook(0x10B3E4E6, 'property-apply call (vtable+0x134)', function () {
  if (rb === 0) return;
  apply++;
  var prop = this.context.edi;
  var target = this.context.ebx;
  var nameIdx = u32(prop.add(0x2c));
  var name = nameString(nameIdx);
  var rawHandle = null;
  try { rawHandle = prop.add(0x5e).readU16(); } catch (e) {}
  var offset = u32(prop.add(0x64));
  var elemSize = u32(prop.add(0x48));
  lastApply = { rb: rb, apply: apply, name: name, rawHandle: rawHandle, target: target };
  var before = '?';
  try { before = hexBuf(target.readByteArray(4)); } catch (e) {}
  log('  [' + rb + '.' + apply + '] APPLY  Property=' + prop + ' name=' + JSON.stringify(name) +
      '  rawHandle=' + rawHandle + '  Offset=' + hx(offset) + '  ElemSize=' + hx(elemSize) +
      '  targetAddr=' + target + '  bytes-before=' + before +
      (name === 'Physics' ? '  *** PHYSICS ***' : ''));
});
hook(0x10B3E4F3, 'post-apply (call returned)', function () {
  if (!lastApply) return;
  var after = '?';
  try { after = hexBuf(lastApply.target.readByteArray(4)); } catch (e) {}
  log('  [' + lastApply.rb + '.' + lastApply.apply + '] APPLIED name=' + JSON.stringify(lastApply.name) +
      '  rawHandle=' + lastApply.rawHandle + '  targetAddr=' + lastApply.target +
      '  bytes-after=' + after +
      (lastApply.name === 'Physics' ? '  *** PHYSICS ***' : ''));
  lastApply = null;
});

send({ ready: true });
