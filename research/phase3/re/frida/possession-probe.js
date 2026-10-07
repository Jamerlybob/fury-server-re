'use strict';
// 7o recon probe: after all four m4 actor channels reach EA05 (7n(10)), does the
// client (a) keep talking to the server, and (b) start replicating a pawn UP
// (ReplicateActor) = it possessed something and is sending moves?
//
// No new RE VAs needed. Reuses the confirmed ReceivedBunch / EA05 / epilogue /
// ReplicateActor / CreateChannel sites, plus ws2_32 sendto/WSASendTo (exported,
// Frida-resolvable) to watch the client's outbound UDP after JOIN.
//
// Fury.exe build 35256: fixed-base 32-bit image (0x10900000, no ASLR).
// Hook-spacing rule: keep Interceptor hooks >~0x40 bytes apart.

const BASE = ptr('0x10900000');
const LO = ptr('0x10900000'), HI = ptr('0x11600000');
function va(x) { return BASE.add(x - 0x10900000); }
let seq = 0;
function log(tag) { seq++; send({ seq: seq, tag: tag, tid: Process.getCurrentThreadId() }); }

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
    rb++; reachedSuccess = false; joinSeen = true;
    log('[' + rb + '] ENTER ReceivedBunch  Channel=' + this.context.ecx);
  },
  function (ret) {
    if (reachedSuccess) landed++;
    log('[' + rb + '] RETURN  EAX=' + ret + '  EA05=' + reachedSuccess + '  landed=' + landed);
  });

hook(0x10B3EA05, 'success-exit', function () { reachedSuccess = true; log('  -> SUCCESS exit 0x10B3EA05'); });
hook(0x10B3EA56, 'epilogue',     function () { log('  -> silent epilogue 0x10B3EA56'); });

// The decisive 7o signals -----------------------------------------------------
// ReplicateActor = the client is the writer: it possessed a pawn / has an
// autonomous proxy and is pushing state (ServerMove et al) up to the server.
hook(0x10B3EA70, 'ReplicateActor',
  function () { log('>>> ReplicateActor  (client replicating UP)  Channel=' + this.context.ecx); },
  function (ret) { log('>>> ReplicateActor RETURN  EAX=' + ret); });

// CreateChannel: which channels the client opens on its own initiative.
hook(0x10971470, 'CreateChannel', function () { log('CreateChannel'); });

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
    // sendto(s, buf, len, flags, to, tolen); WSASendTo(s, lpBuffers, dwCount, ...)
    if (fn === 'sendto') logSend('sendto', args[1], args[2].toInt32());
    else { try { const wb = args[1]; logSend('WSASendTo', wb.add(4).readPointer(), wb.readU32()); } catch (e) {} }
  }});
  send({ attach: 'ws2_32!' + fn, ok: true });
});

send({ ready: true });
