'use strict';
// Frida probe for UActorChannel::ReceivedBunch (0x10B3E0F0) and the m4 spawn/property path.
// Fury.exe build 35256 is a fixed-base 32-bit image (0x10900000, no ASLR), so every
// VA below is exact. Load with receivedbunch-run.py.
//
// RULE: keep Interceptor hooks >~0x40 bytes apart. Three+ trampolines packed into a
// ~10-byte window (an early 7n(9) run had hooks at E234/E23A/E23F/E347) corrupt each
// other and manufacture a bogus access-violation at 0xFFFFFFFF around 0x10B3E23B.
// Space them out, or probe one site per run. The hooks below are all far apart.

const BASE = ptr('0x10900000');
const LO = ptr('0x10900000'), HI = ptr('0x11600000');
function va(x) { return BASE.add(x - 0x10900000); }
let seq = 0;
function log(tag) { seq++; send({ seq: seq, tag: tag, tid: Process.getCurrentThreadId() }); }

// Catch a real fault in Fury code (the engine's outer __except would otherwise
// swallow it). Filtered to drop the MSVC C++ first-chance throw/catch noise that
// ntdll raises all through package load.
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

let rb = 0, reachedSuccess = false;
hook(0x10B3E0F0, 'ActorChannel::ReceivedBunch',
  function () {
    rb++; reachedSuccess = false;
    log('[' + rb + '] ENTER ReceivedBunch  Channel=' + this.context.ecx +
        '  Bunch=' + this.context.esp.add(4).readPointer());
  },
  function (ret) {
    log('[' + rb + '] RETURN  EAX=' + ret + '  successExit(0x10B3EA05)=' + reachedSuccess);
  });

// Terminal markers: EA05 (real success exit test) vs EA56 (shared silent epilogue).
// 81 bytes apart, >0x900 past the entry -> safe.
hook(0x10B3EA05, 'success-exit', function () { reachedSuccess = true; log('  -> SUCCESS exit test 0x10B3EA05'); });
hook(0x10B3EA56, 'epilogue',     function () { log('  -> shared epilogue 0x10B3EA56 (RET 4)'); });

// Context.
hook(0x10B3EA70, 'ReplicateActor', function () { log('ReplicateActor (client replicating up)'); });
hook(0x10971470, 'CreateChannel',  function () { log('CreateChannel'); });

// --- 7n(10c) inside UWorld::SpawnActor (FUN_109C4FC0). 7n(10b) confirmed SE-4:
// --- SpawnActor returns NULL for the PC (GODynamicPlayerController) + Pawn
// --- (GOPawn) channels, non-NULL for GRI + PRI. With bNoFail=1 / bNoCollisionFail=1
// --- the only ungated NULL returns are: (1) Class==0, (2) ClassFlags&0x2000000
// --- deprecated, (3) ClassFlags&1 abstract, (4) !IsChildOf(AActor). Read the
// --- Class + its ClassFlags at the deprecated/abstract test and see the NULL
// --- return fire. EBX = Class, EBP = GWorld at this point (verified from the
// --- prologue: MOV EBX,[ESP+0x64] after SUB 0x4c/PUSH EBX -> [entry+8] = param_3).
function u32(p) { try { return p.readU32(); } catch (e) { return '<unreadable ' + p + '>'; } }
function hx(v) { return (typeof v === 'number') ? '0x' + (v >>> 0).toString(16) : '' + v; }
function hexBuf(buf) {
  var b = new Uint8Array(buf);
  var out = [];
  for (var i = 0; i < b.length; i++) out.push(('0' + b[i].toString(16)).slice(-2));
  return out.join(' ');
}

// 0x109C5023 MOV EAX,[EBX+0xb8] ; 0x109C5029 TEST EAX,0x2000000 (deprecated) ;
// 0x109C5030 TEST AL,1 (abstract). EBX = Class.
hook(0x109C5023, 'SpawnActor class-flag gate', function () {
  var cls = this.context.ebx;
  var flags = u32(cls.add(0xb8));
  var name  = u32(cls.add(0x2c));   // FName index (identity check vs 7n(7))
  var neti  = u32(cls.add(0x18));   // runtime NetIndex
  log('  [' + rb + '] SpawnActor @5023  Class=' + cls + '  ClassFlags=' + hx(flags) +
      '  Name#=' + hx(name) + '  NetIndex=' + hx(neti) +
      ((typeof flags === 'number') ?
        ((flags & 0x1) ? '  => ABSTRACT (cond 3) -> NULL' :
         (flags & 0x2000000) ? '  => DEPRECATED (cond 2) -> NULL' : '  => flags clean') : ''));
});

// 0x109C5060 = LAB_109c5060: XOR EAX,EAX ; restore SEH ; RET 0x2c -- the common
// NULL return for conditions 1-9. 0x3d past 5023 -- probe them in separate runs
// if this packs; here it is the only other 109C4FC0 hook so it is fine.
hook(0x109C5060, 'SpawnActor NULL return', function () {
  log('  [' + rb + '] SpawnActor @5060  -> returning NULL');
});

// SpawnActor return at the call site: 0x10B3E216 MOV EDI,EAX (in ReceivedBunch).
hook(0x10B3E216, 'SE-4 SpawnActor ret', function () {
  var r = this.context.eax;
  reachedSuccess = false;
  log('  [' + rb + '] SE-4 @E216  SpawnActor -> ' + r + (r.isNull() ? '  => SE-4 FIRES (NULL, silent epilogue)' : '  => spawned OK'));
});

// --- Earlier spawn-half waypoints, for reference. Uncomment AT MOST TWO per run,
// --- never two within ~0x40 bytes of each other (see the RULE at the top).
// hook(0x1098CE73, 'SObj lookup', function (c) {});        // SerializeObject: EAX = resolved object or NULL
// hook(0x10B3E18E, 'SE-A test',   function (c) {});        // JZ on (ObjectFlags_hi & 0x600); 0 => bind raw CDO, no spawn
// hook(0x10B3E1BA, 'Location',    function (c) {});        // reached FVector::SerializeCompressed(Location)
// hook(0x10B3E222, 'SpawnActor',  function (c) {});        // EDI = SpawnActor return (0 => SE-4)
// hook(0x10B3E23A, 'SetChannelActor', function (c) {});    // spawn bound, entering property loop

// --- 7o(11) thread B: SE-7 range-test live read. Full disasm pulled via
// --- GhidraListing.java on FUN_10B3E0F0 this session:
// ---   10B3E42F  MOVZX EAX,word ptr [EDI+0x5e]   ; EDI = property ptr, raw handle
// ---   10B3E433  MOVZX ECX,byte ptr [ESP+0xf]    ; partial/extra bit
// ---   10B3E438  ADD EAX,ECX                     ; EAX = iVar6 (candidate applied handle)
// ---   10B3E43A  JS 0x10b3e5ed                   ; negative -> break (SE-7 landing)
// ---   10B3E440  CMP EAX,dword ptr [EBX+0xb8]    ; EBX = Channel (== ECX at entry, MOV EBX,ECX @E112)
// ---   10B3E446  JGE 0x10b3e5ed                  ; iVar6 >= Channel+0xb8 -> break (SE-7 fires)
// --- Hook at E440 (post-ADD, pre-CMP): EAX=iVar6, EBX=Channel, [EBX+0xb8]=threshold,
// --- EDI=property ptr, [EDI+0x5e]=raw handle. Hook the E5ED landing separately to
// --- confirm the break actually happens (vs. falling through to bind the property).
var lastHandle = null, lastBit = null, lastIVar6 = null, lastThreshold = null, lastChannel = null;
hook(0x10B3E440, 'SE-7 range test', function () {
  var channel = this.context.ebx;
  var prop = this.context.edi;
  var iVar6 = this.context.eax.toInt32();
  var threshold = u32(channel.add(0xb8));
  var rawHandle = 0;
  try { rawHandle = prop.add(0x5e).readU16(); } catch (e) { rawHandle = '<unreadable>'; }
  lastHandle = rawHandle; lastBit = iVar6 - rawHandle; lastIVar6 = iVar6;
  lastThreshold = threshold; lastChannel = channel;
  log('  [' + rb + '] SE-7 test  Channel=' + channel + '  Prop=' + prop +
      '  rawHandle=' + rawHandle + '  bit=' + lastBit + '  iVar6=' + iVar6 +
      '  Channel+0xb8=' + hx(threshold) +
      '  => ' + (iVar6 < 0 ? 'JS taken (negative)' :
                 (typeof threshold === 'number' && iVar6 >= threshold) ? 'JGE taken (SE-7 FIRES)' : 'falls through (bind property)'));
});
hook(0x10B3E5ED, 'SE-7 landing (iStack_88=1)', function () {
  log('  [' + rb + '] -> SE-7 LANDING  last: rawHandle=' + lastHandle + ' bit=' + lastBit +
      ' iVar6=' + lastIVar6 + ' Channel+0xb8=' + hx(lastThreshold) + ' Channel=' + lastChannel);
});

// --- 7o(11) thread B continued: raw wire handle before the GetFromIndex lookup.
// --- 7o(8) already established the calling convention for FUN_10B40530
// --- (FClassNetCache::GetFromIndex): ECX = handle (not the cache -- cache is
// --- EAX/EDI at entry). Hook the callee's own entry instead of guessing the
// --- exact call-site address in ReceivedBunch -- robust regardless of how
// --- many call sites the decompiler folded into one C-level call. Gated on
// --- rb>0 so only hits inside an active ReceivedBunch are logged (this probe
// --- attaches nothing else that reaches GetFromIndex in this harness).
let gfiCall = 0;
hook(0x10B40530, 'GetFromIndex entry (raw handle)', function () {
  if (rb === 0) return;
  gfiCall++;
  log('  [' + rb + '.' + gfiCall + '] GetFromIndex ENTER  ECX(handle)=' + this.context.ecx +
      '  EAX(cache)=' + this.context.eax + '  EDI(cache?)=' + this.context.edi);
});

// --- 7o(11) thread B continued: the loop's second-property continuation path.
// --- Full disasm pulled via GhidraListing.java on FUN_10B3E0F0 (listing-rb.txt,
// --- this session). After a property applies, the loop re-derives the NEXT
// --- property by a "more data" bit-reader call then a class-net-cache linked-
// --- list search (STATE.md's `ppuStack_90`/`param_1[0x24]`/`[0x25]` lead was a
// --- mid-apply temp, not the real continuation -- that lives here instead):
// ---   10B3E582  MOV EDI,[ESP+0x2c]         ; EDI = local_80 (class-cache node)
// ---   10B3E588  MOV ECX,[EDI+0x20] ; 10B3E58B MOV EAX,[EDI+0xc] ; ADD EAX,ECX
// ---   10B3E58E  MOV ESI,[EBP+8]            ; ESI = param_2 (bit reader), preserved across the call
// ---   10B3E591..96  EDX = (*ESI)[0xc]  (vtable slot 0xc), EAX = [EDI+0xc]+[EDI+0x20] (length arg)
// ---   10B3E598  PUSH EAX                   ; arg2 = length
// ---   10B3E599  LEA EAX,[ESP+0x2c] ; 10B3E59D PUSH EAX   ; arg1 = &outVar
// ---   10B3E5A0  MOV [ESP+0x30],0           ; outVar := 0 (same slot as &outVar, pre-call)
// ---   10B3E5A8  CALL EDX                   ; vtable[0xc](this=ESI, &outVar, length) -- reads the next handle/bits
// ---   10B3E5AA  CMP [ESI+0x34],0           ; post-call: ESI's own error/overflow flag
// --- No push/pop between E5A0 and E5B0, so at E5AA: &outVar is still [ESP+0x30]
// --- (same slot zeroed pre-call) and the class-cache search key loaded next
// --- (MOV ECX,[ESP+0x28] @E5B0) is [ESP+0x28] -- both readable at one hook,
// --- no need for a second site. Single hook (E440 is 0x6A before, E5ED is
// --- 0x43 after -- both clear of the ~0x40 packing danger).
// -- disabled this run (fourteenth pass already settled this leg): E5AA is
// -- only 0xC bytes before the new E5B6 hook below, inside the packing
// -- danger zone -- one at a time.
// hook(0x10B3E5AA, 'post-call: more-data result + search key', function () {
//   var esi = this.context.esi;               // param_2 (bit reader), preserved across the call
//   var errFlag = u32(esi.add(0x34));
//   var outVar = u32(this.context.esp.add(0x30));    // &outVar == [ESP+0x30] at this point (pre-call zero slot)
//   var searchKey = u32(this.context.esp.add(0x28)); // MOV ECX,[ESP+0x28] executes next
//   log('  [' + rb + '] post-call  ESI(bitReader)=' + esi + '  [ESI+0x34](errFlag)=' + hx(errFlag) +
//       '  [ESP+0x30](outVar)=' + hx(outVar) + '  [ESP+0x28](searchKey)=' + hx(searchKey));
// });

// --- 7o(11) thread B, fifteenth pass: the E5B0-E5EB linked-list search is a
// --- literal inlined FClassNetCache::GetFromIndex (this.Super chain, each
// --- node's own [FieldsBase, FieldsBase+Fields.Num()) range test) --
// --- confirmed structurally from listing-rb.txt:
// ---   10B3E5B0  MOV ECX,[ESP+0x28]   ; ECX = searchKey
// ---   10B3E5B4  MOV EAX,EDI          ; EAX = node, starts at this iteration's leaf (E584's EDI)
// --- LAB_10b3e5b6:
// ---   10B3E5B6  MOV EDX,[EAX+0xc]    ; EDX = node.FieldsBase
// ---   10B3E5B9  CMP ECX,EDX ; JL E5C6           ; searchKey < FieldsBase -> walk to Super
// ---   10B3E5BD  MOV ESI,[EAX+0x20] ; ADD ESI,EDX ; EAX+0xc+EAX+0x20 = node.GetMaxIndex()
// ---   10B3E5C2  CMP ECX,ESI ; JL E5E0            ; searchKey < GetMaxIndex() -> FOUND, go index
// --- LAB_10b3e5c6:
// ---   10B3E5C6  MOV EAX,[EAX+0x10]   ; EAX = node.Super ; JNZ E5B6 (loop), else EAX=0 -> not found (E5CD)
// --- LAB_10b3e5e0 (found): ECX-=FieldsBase (index within node); EAX = node.Fields (at +0x1c),
// --- each entry 12 bytes; result = &Fields[index], stored to [ESP+0x10] and (after the
// --- loop-top deref at E3F4) EDI := Fields[index]'s own first dword -- a UField* whose
// --- +0x34/+0x5e (name/UClass, RepIndex -- both already ID'd, seventh/ninth pass) become
// --- next iteration's property. This *is* the real UE3 GetFromIndex, inlined -- node+0xc/
// --- +0x10/+0x20/+0x1c are FieldsBase/Super/Fields.Num()/Fields, not guessed (rule 4: this
// --- is read off the disassembly, not inferred from behavior).
// ---
// -- disabled this run (fifteenth pass already settled GetFromIndex's walk --
// -- confirmed correct given whatever searchKey it's handed; the open question
// -- is now upstream of it, at the bit-reader call below). Re-enable only if
// -- the walk itself needs re-checking; do not pack it with the E5A8 hook
// -- below (only 0xE bytes apart -- see the spacing RULE at the top).
// hook(0x10B3E5B6, 'GetFromIndex walk: node range test', function () { ... });

// --- 7o(11) thread B, sixteenth pass: what does the client's bit-reader call
// --- (vtable+0xc on ESI, CALL EDX @E5A8) actually resolve to? Every pass so
// --- far only read this call's *result* (outVar/errFlag/searchKey after it
// --- returns) -- never the callee itself. EDX is loaded by E591-96 (MOV EDX,
// --- [(*ESI)+0xc] against the resolved vtable) and is still live through
// --- E5A0-E5A7 (MOV [ESP+0x30],0 -- doesn't touch EDX) and E5A8 (CALL EDX)
// --- -- hooking onEnter anywhere in that span reads the real target VA
// --- without guessing a vtable base (GhidraVtableSlot.java needs a static
// --- base; this is a virtual call through a live object, so the live
// --- target is the only way to get it, consistent with how gfiCall's
// --- ECX/EAX convention was pinned in 7o(8)). Tried E5A8 itself first --
// --- Frida refused ('unable to intercept function at 10B3E5A8'): CALL EDX
// --- is only 2 bytes, not enough for the relocator to claim before hitting
// --- the E5AA/E5B6 jump targets right after it. E5A0 is the MOV
// --- immediately before it (~8 bytes, ends at E5A7) -- same EDX value, room
// --- to hook. Args per the disasm above, read off the not-yet-pushed
// --- stack at this point: arg1 (&outVar) and arg2 (length) are pushed
// --- *before* E5A0 (E599D/E598), so they're already at [ESP+0]/[ESP+4]
// --- here too. this=ESI (the bit reader). Gated on rb>0 like gfiCall.
// --- Replaces the disabled E5B6 hook above for spacing (E5A0 to E5B6 is
// --- only 0x16 -- one at a time, per the RULE).
let biCall = 0;
hook(0x10B3E5A0, 'bit-reader vtbl[0xc] call (pre-CALL, EDX live)', function () {
  if (rb === 0) return;
  biCall++;
  var target = this.context.edx;
  var esi = this.context.esi;
  var outVarPtr = 0, length = 0;
  try { outVarPtr = this.context.esp.readPointer(); } catch (e) {}
  try { length = this.context.esp.add(4).readU32(); } catch (e) {}
  var extra = '';
  if (length === 0x193) {
    // PC's call specifically -- dump everything needed to hand-decode the
    // raw bits ourselves instead of hooking inside the callee (see below).
    var pos = u32(esi.add(0x88));
    var numBits = u32(esi.add(0x84));
    var dataPtr = null;
    try { dataPtr = esi.add(0x78).readPointer(); } catch (e) {}
    var bytesHex = '?', headerHex = '?', tableHex = '?';
    if (dataPtr && typeof pos === 'number') {
      try { bytesHex = hexBuf(dataPtr.add(pos >>> 3).readByteArray(4)); } catch (e) {}
      // Also the whole buffer from byte 0 -- checking whether the header +
      // property1 (Role) upstream of this read consumed the bit count the
      // server intended, or Pos itself has already drifted before we get here.
      try { headerHex = hexBuf(dataPtr.readByteArray(9)); } catch (e) {}
    }
    try { tableHex = hexBuf(ptr('0x115a1c74').readByteArray(8)); } catch (e) {}
    extra = '  Pos=' + pos + ' (byte=' + (pos >>> 3) + ' bitIdx=' + (pos & 7) + ')' +
        '  NumBits=' + numBits + '  Data+byte..+3=' + bytesHex + '  maskTable[0..7]=' + tableHex +
        '  Data[0..8]=' + headerHex;
  }
  log('  [' + rb + '.' + biCall + '] bit-reader CALL  target=' + target +
      '  this(ESI)=' + esi + '  &outVar=' + outVarPtr + '  length=' + hx(length) + extra);
});

// --- 7o(11) thread B, sixteenth pass continued: the bit-reader itself
// --- (FUN_10D91440, target VA confirmed live above) pulled via GhidraListing
// --- this session (listing-bitreader.txt) -- a textbook UE3 ranged-int
// --- SerializeInt, LSB-first, mask doubling each iteration:
// ---   entry: ECX=this(bit reader), EDI=&Result (zeroed), EBP=Max(length)
// ---   if Max<=1: return 0 immediately (no bits read)
// --- LAB_10d91460 (per-bit loop, EAX=running mask, starts at 1):
// ---   10D91464  MOV ESI,[ECX+0x88]     ; ESI = Pos (bit-stream cursor)
// ---   10D9146A  CMP ESI,[ECX+0x84] ; JGE overflow  ; Pos>=NumBits -> [ECX+0x34]=1 (error flag, matches earlier passes)
// ---   10D91472  MOV EBX,[ECX+0x78]     ; EBX = Data (raw byte buffer)
// ---   10D91475..7A  EDX=Pos ; SAR 3 ; DL=Data[Pos>>3]      ; DL = byte containing this bit
// ---   10D9147D  AND ESI,0x7           ; ESI = Pos&7 (bit index within byte)
// ---   10D91480  TEST [ESI+0x115a1c74],DL  ; DAT_115a1c74[bitIdx] & DL -- bit-mask table, entry0=0x01
// ---   10D91486  JZ +4                 ; bit clear -> skip
// ---   10D91488  OR [EDI],EAX          ; bit set -> Result |= mask
// ---   10D9148A  [ECX+0x88] += 1       ; Pos++ (consume the bit)
// ---   10D91493  EAX += EAX            ; mask *= 2
// ---   10D91495  EDX = [EDI] + EAX     ; EDX = Result + (mask*2)
// ---   10D91497  CMP EDX,EBP ; JC loop ; Result+mask*2 < Max -> read another bit, else done
// --- This is algorithmically identical to Fury.Net.BitWriter.WriteInt's
// --- encode loop (ninth pass already verified byte-for-byte) -- structurally
// --- correct, not guessed (rule 4: read off this session's disassembly).
// --- ECX+0x78/0x84/0x88 = Data/NumBits/Pos, ECX+0x34 = overflow flag (ties
// --- back to the SE-7/errFlag readings from earlier passes -- same field).
// ---
// --- First attempt: a *standing* hook on the per-bit test (E480), filtered
// --- to EBP==0x193 in the callback body. This hung the client on every
// --- rerun (never reached ENTER ReceivedBunch, stuck resending HELLO
// --- forever) -- FUN_10D91440 is a generic bitstream-int primitive, called
// --- constantly by unrelated engine code (package/table loading, string
// --- serialization, etc.) long before and around the handshake, not just
// --- our ReceivedBunch call. A *standing* Interceptor.attach there pays
// --- Frida's native<->JS crossing cost on every one of those unrelated
// --- hits -- enough of them to stall the client past whatever timeout
// --- governs its own CHALLENGE handling, so it never progresses. Confirmed
// --- by elimination: reverted to just the E5A0 hook above, reran clean;
// --- re-added this standing E480 hook alone, hung again, 3 consecutive
// --- reruns (killed stray dotnet.exe between each -- not a leftover-process
// --- artifact).
// ---
// --- Not hooking FUN_10D91440 or its per-bit test (E480) live at all, even
// --- scoped/gated -- it's a generic bitstream-int primitive the engine
// --- calls constantly outside our window too (package/table loading,
// --- string serialization), so ANY standing Interceptor.attach on it (entry
// --- or mid-body) pays Frida's native<->JS crossing cost on those unrelated
// --- hits as well. Confirmed by elimination: 3 consecutive reruns hung
// --- before ever reaching ENTER ReceivedBunch (stuck resending HELLO)
// --- whenever a hook lived on either address; reverting to E5A0-only
// --- reran clean each time (stray dotnet.exe ruled out as the cause -- killed
// --- between reruns, hung again with the hook back).
// ---
// --- Instead: the E5A0 hook above now dumps everything needed to hand-decode
// --- PC's raw bits ourselves (Pos, Data bytes, mask table) without ever
// --- entering the callee -- same information, zero extra hook sites.

// --- 7o(11) thread B, tenth pass: identify the class-cache node (EDI) that bounds
// --- each per-iteration ranged-int handle read. Full disasm pulled from
// --- C:/FuryTest/tools/listing-rb.txt (already on disk, GhidraListing.java over
// --- FUN_10B3E0F0 from an earlier session -- no re-run needed):
// ---   10B3E584  MOV EDI,[ESP+0x2c]   ; EDI = this iteration's class-cache node
// ---   10B3E588  MOV ECX,[EDI+0x20]   ; ECX = node's own Fields.Count
// ---   10B3E58B  MOV EAX,[EDI+0xc]    ; EAX = node's own FieldsBase
// ---   10B3E596  ADD EAX,ECX          ; EAX = FieldsBase+Fields.Count = node's OWN GetMaxIndex()
// ---   10B3E598  PUSH EAX             ; length arg to (*bitReader.vtbl[0xc])(&outVar, length)
// --- If EDI is always the leaf node (GOCombatPlayerController, FieldsBase=388,
// --- Fields=15 -> length=403), this matches our server's ActorReplicator/
// --- BitWriter exactly (ninth pass). If EDI is some earlier/smaller node picked
// --- up by the loop's own search cursor, length will be far under 403 -- a
// --- narrower ranged-int read than the encoder used, which would decode
// --- garbage for every bit after it (a candidate explanation for searchKey=38).
// --- Hook at E598 (onEnter, pre-PUSH): ADD already executed, so EAX=length,
// --- EDI=node; [EDI+0xc]/[EDI+0x20] read again for cross-check. The
// --- (FieldsBase,Fields.Count) tuple is matched against
// --- research/phase3/re/client-classcache-35256.txt to name the node -- no
// --- need to guess the struct's other fields.
// let iter = 0;
// hook(0x10B3E598, 'per-iter length (class-cache node)', function () {}); // -- disabled this run,
// -- 0x12 (18) bytes from E5AA above (re-enabled this run instead) -- see prior
// -- run's result in research/phase3/README.md 7o(11) tenth pass: node was the
// -- correct leaf (FieldsBase=388, Fields=15, length=403) for PC's 2nd read.

// --- 7o(11) thread B continued again: does the class-cache search (E5B0-E5EB,
// --- keyed on the post-call searchKey above) find a node for PC, where GRI/
// --- PRI/Pawn's *don't* need to (their 2nd property comes from [ESP+0x10]
// --- already holding a valid node from earlier setup)? [ESP+0x10] IS
// --- ppuStack_90 -- loaded into ECX right at the top-of-loop guard:
// ---   10B3E3F0  MOV ECX,[ESP+0x10]   ; ECX = ppuStack_90 (0 if the search/
// ---                                  ; setup produced no next node)
// ---   10B3E3F4  MOV EDI,[ECX]        ; deref -> piVar9 (crashes if ECX==0,
// ---                                  ; so this address is reached with ECX
// ---                                  ; already loaded but not yet null-tested)
// --- Live result (previous run, this hook alone): PC's 2nd loop-top DOES get
// --- a nonzero ECX (a real node, e.g. 0xed59030 -- heap-shaped, not garbage)
// --- -- same shape as GRI/PRI/Pawn's continuing 2nd iteration. So the search
// --- itself succeeds for PC too. The break is downstream: either the deref
// --- EDI=[ECX] is NULL (E3F6 JZ E5F5) or the flag test at E401 fails.
// ---   10B3E3FE  MOV EAX,[EDI+0x34]          ; only reached if EDI != 0
// ---   10B3E401  TEST [EAX+0xb8],0x8000
// ---   10B3E40B  JZ 0x10b3e5f5                ; flag bit clear -> break
// --- Hook at E40B (onEnter, before the JZ): reaching it at all proves EDI
// --- survived the null check; EAX + the flag word tell us if the bit itself
// --- is what fails for PC's 2nd property specifically. 0x35 past E440 (under
// --- the usual 0x40 margin but comfortably more than a trampoline needs, and
// --- E5AA/E5ED are both far -- single hook this run, watch for EXCEPTION logs).
hook(0x10B3E40B, 'top-of-loop: flag-bit test (pre-JZ)', function () {
  var eax = this.context.eax;
  var flags = u32(eax.add(0xb8));
  var vtbl = u32(eax);
  var nameIdx = u32(eax.add(0x2c));
  log('  [' + rb + '] loop-top flag-test  EDI survived null-check  EAX([EDI+0x34])=' + eax +
      '  [EAX+0xb8]=' + hx(flags) + '  bit0x8000=' + ((typeof flags === 'number') ? !!(flags & 0x8000) : '?') +
      '  vtbl=[EAX]=' + hx(vtbl) + '  Name#=[EAX+0x2c]=' + hx(nameIdx) + nameSuffix(nameIdx));
});

// --- 7o(11) thread B continued yet again: identify what [EDI+0x34] (== EAX
// --- above, == piVar9[0xd] since 0xd*4==0x34) actually is. SpawnActor's own
// --- class-flag gate (hook above, `cls.add(0x2c)`) treats +0x2c as a UObject's
// --- FName index and +0xb8 as ClassFlags on the same kind of pointer -- same
// --- offsets, so if EAX is a UClass/UStruct this should resolve to a real
// --- name. GNames located and pinned in 7o(8) (processevent-probe.js,
// --- research/phase3/README.md "GNames located at runtime"): fixed-base
// --- image, no ASLR, so the same TArray<FNameEntry*> address holds this
// --- session too -- hardcoded rather than re-scanned.
// Script loads (and this file runs top-to-bottom) before frida.resume(pid),
// so GNames' TArray is still zeroed at load time -- init lazily, on first use
// from inside a hook, well after the engine has populated it.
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
    log('GNames ready: TArray@' + GNAMES_TARRAY + ' Data=' + gnames.data + ' Num=' + gnames.num +
        '  sanity Name#0=' + JSON.stringify(nameStringRaw(0)));
  }
}
function nameStringRaw(idx) {
  if (!gnames || typeof idx !== 'number' || idx < 0 || idx >= gnames.num) return null;
  try {
    var entry = gnames.data.add(idx * 4).readPointer();
    if (entry.isNull()) return null;
    return entry.add(0x10).readUtf16String(128); // FNameEntry+0x10, UTF-16 (7o(8))
  } catch (e) { return null; }
}
function nameString(idx) { ensureGNames(); return nameStringRaw(idx); }
function nameSuffix(idx) {
  var s = nameString(idx);
  return s === null ? '' : ' "' + s + '"';
}

send({ ready: true });
