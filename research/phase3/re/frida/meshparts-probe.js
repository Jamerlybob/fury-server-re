'use strict';
// m4 mesh-invisibility audit. The CharacterManager trace established that Fury
// intentionally stitches the supplied body parts into the Pawn.Mesh component;
// NULL entries in the remaining meshComponents slots are expected. This probe
// now follows that exact component through its RTTI-identified scene info,
// skeletal scene proxy, view relevance and draw slots. A clean client starts at
// cameraDistance=0, so the optional thirdperson mode moves the camera early to
// separate normal first-person owner hiding from later renderer rejection.
const BASE = ptr('0x10900000');
const LO = ptr('0x10900000'), HI = ptr('0x11600000');
function va(x) { return BASE.add(x - 0x10900000); }
let seq = 0;
let diagnosticCameraDistance = null;
let diagnosticWireframe = false;
let targetSceneProxy = null;
let activeTargetRelevanceThread = null;
const renderHits = {};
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

// RTTI-backed FSkeletalMeshSceneProxy vftable entries. Once afterSpawns has
// resolved the pawn component's FPrimitiveSceneInfo -> Proxy pointer, count
// only calls whose ECX is that exact proxy. This distinguishes "the scene
// knows about it" from the component actually reaching relevance/draw code.
for (const [addr, name] of [
  [0x10AF5860, 'SceneProxy.v+0x0c'],
  [0x10AF57D0, 'SceneProxy.v+0x14'],
  [0x10AF5800, 'SceneProxy.v+0x18'],
  [0x10AF5BF0, 'SceneProxy.v+0x1c'],
  [0x10AF6160, 'SceneProxy.v+0x20'],
  [0x10AF6700, 'SceneProxy.v+0x24'],
  [0x10AF6CD0, 'SceneProxy.v+0x2c'],
  [0x10AF5830, 'SceneProxy.v+0x30'],
  [0x10AF94F0, 'SceneProxy.v+0x44'],
  [0x10AF94A0, 'SceneProxy.v+0x48'],
  [0x10AF6CA0, 'SceneProxy.v+0x4c'],
]) {
  renderHits[name] = 0;
  hook(addr, name, function (args) {
    if (targetSceneProxy === null || !this.context.ecx.equals(targetSceneProxy)) return;
    this.renderTargetHit = true;
    if (addr === 0x10AF6CD0) {
      this.relevanceOut = args[0];
      activeTargetRelevanceThread = Process.getCurrentThreadId();
      try { if (renderHits[name] < 3) {
        const special=this.context.ecx.add(0x104).readPointer();
        log('RENDER RELEVANCE state special+104='+special+' label='+objectLabel(special)+
          ' global116092a8='+hx(va(0x116092A8).readU32())+
          (special.isNull() ? '' : ' specialBytes='+hexdump(special.add(0x220),
            {length:48,header:false,ansi:false})));
      }} catch (e) { log('RENDER RELEVANCE state read failed: '+e); }
    }
    const n = ++renderHits[name];
    if (n <= 3) log('RENDER HIT '+name+' #'+n+' proxy='+this.context.ecx+
      ' args='+args[0]+','+args[1]+','+args[2]+','+args[3]);
  }, function () {
    if (this.renderTargetHit && addr === 0x10AF6CD0) {
      try { if (renderHits[name] <= 3) log('RENDER RELEVANCE bits='+hx(this.relevanceOut.readU32())); }
      catch (e) { log('RENDER RELEVANCE read failed: '+e); }
      activeTargetRelevanceThread = null;
    }
  });
}

hook(0x10A1B760, 'FPrimitiveSceneProxy::IsShown', function () {
  if (Process.getCurrentThreadId() !== activeTargetRelevanceThread) return;
  this.targetCall = true;
  this.logCall = renderHits['SceneProxy.v+0x2c'] < 3;
  if (!this.logCall) return;
  try {
    const base=this.context.edi, view=this.context.esi, viewState=view.readPointer();
    log('ISSHOWN ENTER base='+base+' baseFlags='+hx(base.add(0xf0).readU32())+
      ' cull='+base.add(0x100).readFloat()+' view='+view+
      ' viewState='+viewState+' viewFlags='+hx(viewState.add(0x18).readU32()));
  } catch (e) { log('ISSHOWN ENTER read failed: '+e); }
}, function (ret) {
  if (this.targetCall && this.logCall) log('ISSHOWN RETURN '+ret.toInt32());
});

function safeFString(p) {
  try {
    if (p.isNull()) return '<null FString>';
    const data = p.readPointer();
    const count = p.add(4).readS32();
    if (data.isNull() || count <= 1) return '';
    if (count > 1024) return '<bad FString count '+count+'>';
    return data.readUtf16String(count - 1);
  } catch (e) { return '<unreadable FString: '+e+'>'; }
}

// Native CharacterManager path recovered statically in the 2026-09-13/14
// audit. These hooks are observational: they establish how far one pawn's
// nine-name request gets and surface the retail build's stripped log messages.
hook(0x10D12410, 'debug log', function (args) {
  try {
    const fmt = args[1].readUtf16String(512);
    if (fmt && (fmt.includes('CharacterManager') || fmt.includes('TextureCombiner'))) {
      log('NATIVE LOG '+fmt);
    }
  } catch (e) {}
});
hook(0x10E123E0, 'CharacterManager::RequestMesh',
  function () { log('ENTER CharacterManager::RequestMesh pawn(ESI)='+this.context.esi+' manager(ECX)='+this.context.ecx); },
  function (ret) { log('LEAVE CharacterManager::RequestMesh ret='+ret); });
hook(0x10F63D10, 'mesh request constructor', function (args) {
  log('ENTER mesh request constructor pawn(ECX)='+this.context.ecx+' request(arg0)='+args[0]);
});
hook(0x10F635B0, 'CharacterManagerLoader::StartAsyncLoading', function (args) {
  log('ENTER StartAsyncLoading slot='+args[2].toInt32()+' name='+JSON.stringify(safeFString(args[1])));
});
hook(0x10F638E0, 'CharacterManagerLoader::StartDirectLoading', function (args) {
  log('ENTER StartDirectLoading slot='+args[1].toInt32()+' name='+JSON.stringify(safeFString(this.context.eax)));
});
hook(0x10E1C9D0, 'CharacterManagerWorkerThread::PreBuild',
  function (args) { log('ENTER PreBuild worker(ECX)='+this.context.ecx+' request='+args[0]+' meshes='+args[1]); },
  function (ret) { log('LEAVE PreBuild ret='+ret); });
hook(0x10E1C360, 'CharacterManagerWorkerThread::Run',
  function () { log('ENTER WorkerThread::Run worker(ECX)='+this.context.ecx); },
  function () { log('LEAVE WorkerThread::Run'); });
hook(0x10E1D070, 'CharacterManagerWorkerThread::PostBuild',
  function () { log('ENTER WorkerThread::PostBuild'); },
  function (ret) { log('LEAVE WorkerThread::PostBuild ret='+ret); });
hook(0x10E12B00, 'CharacterManager::InitializeMeshComponent',
  function (args) {
    log('ENTER InitializeMeshComponent request='+args[0]+' builtMesh='+args[1]+' clearFlags='+args[2]);
    if (diagnosticWireframe) {
      try {
        const pawn=args[0].readPointer(), component=pawn.add(0x3b4).readPointer();
        component.add(0x324).writeS32(1);
        log('DIAGNOSTIC forced bForceWireframe=1 before SetSkeletalMesh component='+component);
      } catch (e) { log('DIAGNOSTIC wireframe write failed: '+e); }
    }
  },
  function (ret) { log('LEAVE InitializeMeshComponent ret='+ret); });

const capturedUvs = [];
hook(0x10E22250, 'SkeletalMeshBuilder::FinalizeLOD', function (args) {
  try {
    const mesh = args[0], vertexBuffer = args[1];
    const lodData = mesh.add(0xb0).readPointer(), lodCount = mesh.add(0xb4).readS32();
    for (let lodIndex = 0; lodIndex < lodCount && lodIndex < 16; lodIndex++) {
      const lod = lodData.add(lodIndex*4).readPointer();
      if (!lod.add(0x10).readPointer().equals(vertexBuffer)) continue;
      const vertexCount = lod.add(0x90).readU32(), vertices = vertexBuffer.add(0x10).readPointer();
      if (vertices.isNull() || vertexCount === 0 || vertexCount > 1000000) {
        log('FinalizeLOD['+lodIndex+'] UV capture skipped count='+vertexCount+' data='+vertices);
        return;
      }
      const uv = [], stride = 0x28;
      let minU=Infinity,maxU=-Infinity,minV=Infinity,maxV=-Infinity,outside=0,nonFinite=0,finite=0;
      for (let i=0; i<vertexCount; i++) {
        const p=vertices.add(i*stride), u=p.add(0x18).readFloat(), v=p.add(0x1c).readFloat();
        uv.push([u,v]);
        if (u !== u || v !== v || Math.abs(u) === Infinity || Math.abs(v) === Infinity) { nonFinite++; continue; }
        finite++;
        if (finite === 1) { minU=maxU=u; minV=maxV=v; }
        else { if (u<minU) minU=u; if (u>maxU) maxU=u; if (v<minV) minV=v; if (v>maxV) maxV=v; }
        if (u<0 || u>1 || v<0 || v>1) outside++;
      }
      capturedUvs[lodIndex]=uv;
      log('FinalizeLOD['+lodIndex+'] UVs count='+vertexCount+' finite='+finite+
        ' nonFinite='+nonFinite+' u=['+minU+','+maxU+'] v=['+minV+','+maxV+'] outside01='+outside+
        ' firstVertices='+hexdump(vertices,{length:Math.min(vertexCount*stride,120),header:false,ansi:false}));
      return;
    }
    log('FinalizeLOD could not match vertexBuffer='+vertexBuffer+' in mesh='+mesh);
  } catch (e) { log('FinalizeLOD UV capture failed: '+e); }
});

// Same minimal ReceivedBunch/success-exit hooks as appearance-probe.js, kept
// only for timing/context in the trace.
let rb = 0;
hook(0x10B3E0F0, 'ActorChannel::ReceivedBunch',
  function () { rb++; log('[' + rb + '] ENTER ReceivedBunch'); },
  function (ret) { log('[' + rb + '] RETURN'); });
hook(0x10B3EA05, 'success-exit', function () { log('  -> SUCCESS exit 0x10B3EA05'); });

const spawned = []; // { classIdx, actor }
let earlyCameraScheduled = false;
function setDiagnosticCameraEarly() {
  try {
    if (diagnosticCameraDistance === null || !resolveNames()) return;
    for (const s of spawned.filter(x=>nameString(x.classIdx)==='GOCombatPlayerController')) {
      const distance=fields(s.actor.add(0x34).readPointer()).find(f=>f.name==='cameraDistance');
      if (!distance) continue;
      s.actor.add(distance.offset).writeFloat(diagnosticCameraDistance);
      log('DIAGNOSTIC early cameraDistance set to '+diagnosticCameraDistance+' pc='+s.actor);
    }
  } catch (e) { log('DIAGNOSTIC early camera failed: '+e); }
}
hook(0x109C4FC0, 'UWorld::SpawnActor',
  function (args) { this.klass = args[1]; },
  function (ret) {
    if (ret.isNull()) { log('SpawnActor -> NULL'); return; }
    const actor = ptr(ret.toString());
    const classIdx = u32(this.klass.add(0x2c));
    spawned.push({ classIdx: classIdx, actor: actor });
    log('SpawnActor  Class#=' + hx(classIdx) + '  -> Actor@' + actor);
    if (spawned.length === 1) {
      setTimeout(afterSpawns, 6000);
      if (!earlyCameraScheduled) {
        earlyCameraScheduled=true;
        setTimeout(setDiagnosticCameraEarly,1000);
        setTimeout(setDiagnosticCameraEarly,2000);
        setTimeout(setDiagnosticCameraEarly,3000);
      }
    }
  });

// --- GNames: same scan+verify technique as appearance-probe.js ---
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
        mask:f.add(0x80).readU32()});
    }
  }
  return result;
}

const PART_NAMES = ['BP_Face','BP_Hair','BP_Chest','BP_Shoulder','BP_Arms','BP_Hands','BP_Legs','BP_Feet','BP_Helm'];
const inspectedMeshes = new Set();
const inspectedMaterials = new Set();
const inspectedTextures = new Set();

function objectLabel(obj) {
  try {
    if (obj.isNull()) return 'NULL';
    const cls = obj.add(0x34).readPointer();
    return (nameString(cls.add(0x2c).readU32()) || '?')+' '+
      (nameString(obj.add(0x2c).readU32()) || '?')+'@'+obj;
  } catch (e) { return '<unreadable object '+obj+'>'; }
}

function analyzeDxt5Alpha(mip, label) {
  try {
    const byteCount = mip.add(8).readU32();
    const data = mip.add(0x24).readPointer();
    if (data.isNull() || byteCount === 0 || byteCount > 0x1000000 || (byteCount % 16) !== 0) {
      log(label+' DXT5 alpha skipped bytes='+byteCount+' data='+data);
      return;
    }
    const bytes = new Uint8Array(data.readByteArray(byteCount));
    let pixels = 0, zero = 0, belowClip = 0, opaque = 0, sum = 0, min = 255, max = 0;
    for (let off = 0; off < bytes.length; off += 16) {
      const a0 = bytes[off], a1 = bytes[off+1];
      const pal = [a0,a1,0,0,0,0,0,0];
      if (a0 > a1) {
        for (let j = 1; j <= 6; j++) pal[j+1] = Math.round(((7-j)*a0 + j*a1) / 7);
      } else {
        for (let j = 1; j <= 4; j++) pal[j+1] = Math.round(((5-j)*a0 + j*a1) / 5);
        pal[6] = 0; pal[7] = 255;
      }
      let bits = 0;
      for (let j = 0; j < 6; j++) bits += bytes[off+2+j] * Math.pow(256,j);
      for (let px = 0; px < 16; px++) {
        const alpha = pal[Math.floor(bits / Math.pow(8,px)) % 8];
        pixels++; sum += alpha;
        if (alpha === 0) zero++;
        if (alpha < 85) belowClip++;
        if (alpha === 255) opaque++;
        if (alpha < min) min = alpha;
        if (alpha > max) max = alpha;
      }
    }
    log(label+' DXT5 alpha pixels='+pixels+' min='+min+' max='+max+' mean='+(sum/pixels).toFixed(2)+
      ' zero='+zero+' belowClip85='+belowClip+' opaque='+opaque);
    for (let lod=0; lod<capturedUvs.length; lod++) {
      if (!capturedUvs[lod]) continue;
      const width=mip.add(0x30).readU32(), height=mip.add(0x34).readU32();
      let sampled=0, sampledBelow=0, sampledZero=0, sampledSum=0;
      for (const pair of capturedUvs[lod]) {
        if (!Number.isFinite(pair[0]) || !Number.isFinite(pair[1])) continue;
        let u=pair[0]-Math.floor(pair[0]), v=pair[1]-Math.floor(pair[1]);
        let x=Math.min(width-1,Math.max(0,Math.floor(u*width)));
        let y=Math.min(height-1,Math.max(0,Math.floor(v*height)));
        const block=((Math.floor(y/4)*Math.ceil(width/4))+Math.floor(x/4))*16;
        const a0=bytes[block],a1=bytes[block+1],pal=[a0,a1,0,0,0,0,0,0];
        if (a0>a1) { for(let j=1;j<=6;j++) pal[j+1]=Math.round(((7-j)*a0+j*a1)/7); }
        else { for(let j=1;j<=4;j++) pal[j+1]=Math.round(((5-j)*a0+j*a1)/5); pal[6]=0;pal[7]=255; }
        let bits=0; for(let j=0;j<6;j++) bits+=bytes[block+2+j]*Math.pow(256,j);
        const px=(y%4)*4+(x%4), alpha=pal[Math.floor(bits/Math.pow(8,px))%8];
        sampled++;sampledSum+=alpha;if(alpha<85)sampledBelow++;if(alpha===0)sampledZero++;
      }
      log(label+' LOD'+lod+' UV-sampled alpha count='+sampled+' mean='+(sampled ? sampledSum/sampled : NaN).toFixed(2)+
        ' zero='+sampledZero+' belowClip85='+sampledBelow);
    }
  } catch (e) { log(label+' DXT5 alpha failed: '+e); }
}

function inspectTexture(tex, label) {
  if (tex.isNull() || inspectedTextures.has(tex.toString())) return;
  inspectedTextures.add(tex.toString());
  log(label+' object='+objectLabel(tex));
  const wanted = ['SizeX','SizeY','Format','Mips','SRGB','NeverStream','CompressionSettings','LODGroup',
    'Resource','RequestedMips','ResidentMips'];
  for (const f of fields(tex.add(0x34).readPointer()).filter(f => wanted.includes(f.name))) {
    const addr = tex.add(f.offset);
    if (f.name === 'Mips' || f.type === 'ArrayProperty') {
      const data = addr.readPointer(), count = addr.add(4).readS32(), max = addr.add(8).readS32();
      log(label+' '+f.name+' type='+f.type+' data='+data+' count='+count+' max='+max);
      if (f.name === 'Mips' && !data.isNull() && count > 0 && count < 32) {
        try {
          log(label+' Mips storage='+hexdump(data,{length:Math.min(count*4,32),header:false,ansi:false}));
          for (let i = 0; i < Math.min(count,5); i++) {
            const mip = data.add(i*4).readPointer();
            log(label+' Mips['+i+'] ptr='+mip+' bytes='+hexdump(mip,{length:64,header:false,ansi:false}));
            if (i === 0 && label.endsWith('.Diffuse')) analyzeDxt5Alpha(mip, label);
          }
        } catch (e) { log(label+' Mips inspection failed: '+e); }
      }
    } else if (f.type === 'BoolProperty') {
      log(label+' '+f.name+' mask='+hx(f.mask)+' value='+((addr.readU32() & f.mask) !== 0));
    } else {
      log(label+' '+f.name+' type='+f.type+' bytes='+hexdump(addr,{length:Math.min(Math.max(f.size*f.dim,4),16),header:false,ansi:false}));
    }
  }
}

function inspectBaseMaterial(mat, label) {
  if (mat.isNull()) return;
  const wanted = ['OpacityMaskClipValue','BlendMode','LightingModel','TwoSided','bUsedAsLightFunction',
    'bUsedAsSpecialEngineMaterial','bUsedWithSkeletalMesh','bUsedWithGPUCloth','Wireframe',
    'bUsesDistortion','bUsesSceneColor','bIsMasked','MaterialResource','DefaultMaterialInstances'];
  for (const f of fields(mat.add(0x34).readPointer()).filter(f => wanted.includes(f.name))) {
    const addr = mat.add(f.offset);
    if (f.type === 'BoolProperty') {
      log(label+' '+f.name+' mask='+hx(f.mask)+' value='+((addr.readU32() & f.mask) !== 0));
    } else {
      log(label+' '+f.name+' type='+f.type+' bytes='+hexdump(addr,{length:Math.min(Math.max(f.size*f.dim,4),16),header:false,ansi:false}));
    }
  }
}

function inspectFloatBuffer(data, floatCount, label) {
  try {
    let finite=0, nonFinite=0, min=Infinity, max=-Infinity, maxAbs=0;
    for (let i=0; i<floatCount; i++) {
      const value=data.add(i*4).readFloat();
      if (value !== value || Math.abs(value) === Infinity) { nonFinite++; continue; }
      finite++;
      if (finite === 1) min=max=value;
      else { if(value<min)min=value;if(value>max)max=value; }
      if(Math.abs(value)>maxAbs)maxAbs=Math.abs(value);
    }
    log(label+' floats='+floatCount+' finite='+finite+' nonFinite='+nonFinite+' range=['+min+','+max+'] maxAbs='+maxAbs);
  } catch (e) { log(label+' float scan failed: '+e); }
}

function inspectMaterial(mat, label) {
  if (mat.isNull() || inspectedMaterials.has(mat.toString())) return;
  inspectedMaterials.add(mat.toString());
  log(label+' object='+objectLabel(mat));
  const wanted = ['Parent','VectorParameterValues','ScalarParameterValues','TextureParameterValues',
    'TaurusTextureParameterValues','bHasStaticPermutationResource','StaticPermutationResource','Resources'];
  for (const f of fields(mat.add(0x34).readPointer()).filter(f => wanted.includes(f.name))) {
    const addr = mat.add(f.offset);
    if (f.type === 'ArrayProperty') {
      const data = addr.readPointer(), count = addr.add(4).readS32(), max = addr.add(8).readS32();
      log(label+' '+f.name+' count='+count+' max='+max+' data='+data);
      if (f.name === 'TextureParameterValues' && !data.isNull() && count > 0 && count < 32) {
        for (let i = 0; i < count; i++) {
          const item = data.add(i * 12);
          const paramName = nameString(item.readU32()) || ('Name#'+item.readU32());
          const tex = item.add(8).readPointer();
          log(label+' TextureParameterValues['+i+'] '+paramName+'='+objectLabel(tex));
          inspectTexture(tex, label+'.'+paramName);
        }
      }
    } else if (f.name === 'Parent') {
      const parent = addr.readPointer();
      log(label+' Parent='+objectLabel(parent));
      inspectBaseMaterial(parent, label+'.Parent');
    } else if (f.type === 'BoolProperty') {
      log(label+' '+f.name+' mask='+hx(f.mask)+' value='+((addr.readU32() & f.mask) !== 0));
    } else {
      log(label+' '+f.name+' type='+f.type+' bytes='+hexdump(addr,{length:Math.min(Math.max(f.size*f.dim,4),32),header:false,ansi:false}));
    }
  }
}

function inspectSkeletalMesh(mesh, label) {
  if (mesh.isNull() || inspectedMeshes.has(mesh.toString())) return;
  inspectedMeshes.add(mesh.toString());
  log(label+' object='+objectLabel(mesh));
  const wanted = ['LoadForGemini','LoadForTaurus','IsSceneryMesh','IsPlayerMesh','Bounds','Materials',
    'Origin','RotOrigin','RefSkeleton','SkeletalDepth','LODModels','RefBasesInvMatrix','LODInfo',
    'bForceCPUSkinning','LastRenderTime','MaxInstanceDistanceFactor'];
  for (const f of fields(mesh.add(0x34).readPointer()).filter(f => wanted.includes(f.name))) {
    const addr = mesh.add(f.offset);
    if (f.type === 'ArrayProperty' || f.name === 'LODModels') {
      const data = addr.readPointer(), count = addr.add(4).readS32(), max = addr.add(8).readS32();
      log(label+' '+f.name+' type='+f.type+' count='+count+' max='+max+' data='+data);
      if (f.name === 'Materials' && !data.isNull() && count > 0 && count < 32) {
        for (let i = 0; i < count; i++) inspectMaterial(data.add(i*4).readPointer(), label+'.Materials['+i+']');
      }
      if (f.name === 'LODModels' && !data.isNull() && count > 0 && count < 16) {
        try {
          for (let i = 0; i < count; i++) {
            const lod = data.add(i*4).readPointer();
            log(label+' LODModels['+i+'] ptr='+lod+' bytes='+hexdump(lod,{length:192,header:false,ansi:false}));
            const vertexBuffer = lod.add(0x10).readPointer();
            if (!vertexBuffer.isNull()) {
              log(label+' LODModels['+i+'] vertexBuffer='+vertexBuffer+' bytes='+
                hexdump(vertexBuffer,{length:96,header:false,ansi:false}));
            }
          }
        } catch (e) { log(label+' LODModels inspection failed: '+e); }
      }
    } else if (f.type === 'BoolProperty') {
      log(label+' '+f.name+' mask='+hx(f.mask)+' value='+((addr.readU32() & f.mask) !== 0));
    } else {
      log(label+' '+f.name+' type='+f.type+' offset='+hx(f.offset)+' bytes='+
        hexdump(addr,{length:Math.min(Math.max(f.size*f.dim,4),48),header:false,ansi:false}));
    }
  }
}

function inspectComponent(comp, label) {
  const fs = fields(comp.add(0x34).readPointer());
  const wanted = ['SkeletalMesh','Materials','ForcedLodModel','ParentAnimComponent','Owner','bAttached',
    'Scale','Scale3D','Translation','HiddenGame','bOwnerNoSee','bOnlyOwnerSee','CastShadow','bHideSkin',
    'MeshObject','Bounds','SceneInfo','CullDistance','LastRenderTime','PredictedLODLevel','RequiredBones',
    'SpaceBases','LocalAtoms','bForceWireframe','bForceRefpose','bDisplayBones','bUpdateSkelWhenNotRendered',
    'bUseRawData','SceneIndex','DepthPriorityGroup','ViewOwnerDepthPriorityGroup','bUseViewOwnerDepthPriorityGroup',
    'LightEnvironment','ShadowParent','bCastDynamicShadow','bAcceptsLights','bAcceptsDynamicLights','bUsePrecomputedShadows'];
  for (const f of fs.filter(f => wanted.includes(f.name))) {
    const addr = comp.add(f.offset);
    if (f.name === 'Materials') {
      // TArray<MaterialInstance>: data ptr, count, max at +0/+4/+8.
      const data = addr.readPointer();
      const count = addr.add(4).readS32();
      log(label+' Materials data='+data+' count='+count);
      if (!data.isNull() && count > 0 && count < 32) {
        for (let i = 0; i < count; i++) {
          const material = data.add(i*4).readPointer();
          log(label+' Materials['+i+']='+objectLabel(material));
          inspectMaterial(material, label+'.Materials['+i+']');
        }
      }
      continue;
    }
    if (f.name === 'SkeletalMesh') {
      const mesh = addr.readPointer();
      log(label+' SkeletalMesh='+objectLabel(mesh));
      inspectSkeletalMesh(mesh, label+'.SkeletalMesh');
      continue;
    }
    if (f.type === 'ObjectProperty' || f.type === 'ComponentProperty') {
      log(label+' '+f.name+'='+objectLabel(addr.readPointer()));
      continue;
    }
    if (f.type === 'ArrayProperty') {
      const data=addr.readPointer(),count=addr.add(4).readS32(),max=addr.add(8).readS32();
      log(label+' '+f.name+' data='+data+' count='+count+' max='+max);
      if (!data.isNull() && count>0 && count<10000 && f.name==='SpaceBases') inspectFloatBuffer(data,count*16,label+'.SpaceBases');
      if (!data.isNull() && count>0 && count<10000 && f.name==='LocalAtoms') inspectFloatBuffer(data,count*8,label+'.LocalAtoms');
      continue;
    }
    const bool = f.type === 'BoolProperty'
      ? ' mask='+hx(f.mask)+' value='+((addr.readU32() & f.mask) !== 0)
      : '';
    log(label+' '+f.name+' type='+f.type+' offset='+hx(f.offset)+' dim='+f.dim+
      ' size='+f.size+bool+' bytes='+hexdump(addr,{length:Math.min(Math.max(f.size*f.dim,4),80),header:false,ansi:false}));
  }
}

function inspectMeshComponents(pawn) {
  const fs = fields(pawn.add(0x34).readPointer());
  const mc = fs.find(f => f.name === 'meshComponents');
  if (!mc) { log('meshComponents FIELD NOT FOUND'); return; }
  log('meshComponents offset='+hx(mc.offset)+' dim='+mc.dim+' elemSize='+mc.size);
  const base = pawn.add(mc.offset);
  for (let i = 0; i < mc.dim; i++) {
    const compPtr = base.add(i * 4).readPointer();
    const partName = PART_NAMES[i] || ('idx'+i);
    if (compPtr.isNull()) { log('meshComponents['+i+'] ('+partName+') = NULL'); continue; }
    log('meshComponents['+i+'] ('+partName+') = '+compPtr);
    inspectComponent(compPtr, 'meshComponents['+i+']('+partName+')');
  }
}

function inspectMeshComponentNames(pawn) {
  const fs = fields(pawn.add(0x34).readPointer());
  const names = fs.find(f => f.name === 'm_meshComponentNames');
  if (!names) { log('m_meshComponentNames FIELD NOT FOUND'); return; }
  log('m_meshComponentNames offset='+hx(names.offset)+' dim='+names.dim+' elemSize='+names.size);
  const base = pawn.add(names.offset);
  for (let i = 0; i < names.dim; i++) {
    const fstr = base.add(i * names.size);
    const data = fstr.readPointer();
    const count = fstr.add(4).readS32();
    const max = fstr.add(8).readS32();
    let value = '';
    if (!data.isNull() && count > 1 && count <= 1024) {
      try { value = data.readUtf16String(count - 1); }
      catch (e) { value = '<unreadable: '+e+'>'; }
    }
    log('m_meshComponentNames['+i+'] ('+(PART_NAMES[i] || ('idx'+i))+') count='+count+
      ' max='+max+' data='+data+' value='+JSON.stringify(value));
  }
}

function inspectObject(obj, wanted, label) {
  const fs = fields(obj.add(0x34).readPointer());
  for (const f of fs.filter(f => wanted.includes(f.name))) {
    const addr = obj.add(f.offset);
    if (f.type === 'ObjectProperty' || f.type === 'ComponentProperty') {
      log(label+' '+f.name+' type='+f.type+' offset='+hx(f.offset)+' value='+objectLabel(addr.readPointer()));
      continue;
    }
    const bool = f.type === 'BoolProperty'
      ? ' mask='+hx(f.mask)+' value='+((addr.readU32() & f.mask) !== 0)
      : '';
    log(label+' '+f.name+' type='+f.type+' offset='+hx(f.offset)+' dim='+f.dim+
      ' size='+f.size+bool+' bytes='+hexdump(addr,{length:Math.min(f.size*f.dim,80),header:false,ansi:false}));
  }
}

function readNamedField(obj, fieldName) {
  const f=fields(obj.add(0x34).readPointer()).find(x=>x.name===fieldName);
  if (!f) return fieldName+'=<missing>';
  const addr=obj.add(f.offset);
  if (f.type==='BoolProperty') return fieldName+'='+((addr.readU32()&f.mask)!==0);
  if (f.type==='FloatProperty') return fieldName+'='+addr.readFloat();
  return fieldName+'@'+hx(f.offset)+'='+hx(addr.readU32());
}

function visibilitySample(pawn, pc, label) {
  try {
    const meshField=fields(pawn.add(0x34).readPointer()).find(f=>f.name==='Mesh');
    const mesh=meshField ? pawn.add(meshField.offset).readPointer() : ptr(0);
    log('VISIBILITY '+label+' '+readNamedField(pawn,'bCameraFirstPerson')+' '+
      readNamedField(mesh,'bOwnerNoSee')+' '+(pc ? readNamedField(pc,'cameraDistance') : 'cameraDistance=<no PC>'));
  } catch(e) { log('VISIBILITY '+label+' failed: '+e); }
}

function afterSpawns() {
  try {
    if (!resolveNames()) return;
    const pawns = spawned.filter(s=>nameString(s.classIdx)==='GOCombatAvatar');
    const pcs = spawned.filter(s=>nameString(s.classIdx)==='GOCombatPlayerController');
    if (diagnosticCameraDistance !== null && pcs.length === 1) {
      const pc = pcs[0].actor;
      const distance = fields(pc.add(0x34).readPointer()).find(f=>f.name==='cameraDistance');
      if (distance) {
        pc.add(distance.offset).writeFloat(diagnosticCameraDistance);
        log('DIAGNOSTIC cameraDistance set to '+diagnosticCameraDistance);
      } else log('DIAGNOSTIC cameraDistance field not found');
    }
    log('MESHPARTS pawn count='+pawns.length);
    for (const pawn of pawns) {
      inspectObject(pawn.actor, ['bIsBodyDataComplete','gender','bNeedMeshReload','LightEnvironment'], 'Pawn');
      // Direct Mesh field check: is it the same object as meshComponents[0]
      // (GOStitchedPawn.uc:1367-1372 default-properties aliasing), a
      // *different* valid object, or also null?
      const fs = fields(pawn.actor.add(0x34).readPointer());
      for (const f of fs.filter(f=>f.offset>=0x220 && f.offset<=0x240)) {
        log('PAWN FIELD NEAR +0x234 name='+f.name+' type='+f.type+' offset='+hx(f.offset)+
          ' mask='+hx(f.mask)+' bytes='+hexdump(pawn.actor.add(f.offset),
            {length:Math.min(Math.max(f.size*f.dim,4),16),header:false,ansi:false}));
      }
      const meshField = fs.find(f => f.name === 'Mesh');
      if (meshField) {
        const meshPtr = pawn.actor.add(meshField.offset).readPointer();
        log('Pawn.Mesh field offset='+hx(meshField.offset)+' ptr='+meshPtr);
        if (!meshPtr.isNull()) {
          inspectComponent(meshPtr, 'Pawn.Mesh');
          const componentFields = fields(meshPtr.add(0x34).readPointer());
          const sceneInfoField = componentFields.find(f=>f.name==='SceneInfo');
          const meshObjectField = componentFields.find(f=>f.name==='MeshObject');
          if (sceneInfoField) {
            const sceneInfo = meshPtr.add(sceneInfoField.offset).readPointer();
            if (!sceneInfo.isNull()) {
              // FPrimitiveSceneInfo is polymorphic here: +0 is its own
              // vftable, +4 is FScene*, +8 is FPrimitiveSceneProxy*, and
              // +0xc points back to this component. The +4 identity was
              // resolved from RTTI after the first live dump.
              targetSceneProxy = sceneInfo.add(8).readPointer();
              log('RENDER TARGET component='+meshPtr+' sceneInfo='+sceneInfo+
                ' sceneInfoVftable='+sceneInfo.readPointer()+' scene='+sceneInfo.add(4).readPointer()+
                ' proxy='+targetSceneProxy+' proxyVftable='+
                (targetSceneProxy.isNull() ? '<null>' : targetSceneProxy.readPointer())+
                ' sceneInfoBytes='+hexdump(sceneInfo,{length:128,header:false,ansi:false}));
            }
          }
          if (meshObjectField) {
            const meshObject = meshPtr.add(meshObjectField.offset).readPointer();
            log('RENDER TARGET meshObject='+meshObject+' vftable='+
              (meshObject.isNull() ? '<null>' : meshObject.readPointer()));
          }
          setTimeout(()=>log('RENDER COUNTS t+16s '+JSON.stringify(renderHits)),10000);
          setTimeout(()=>log('RENDER COUNTS t+36s '+JSON.stringify(renderHits)),30000);
        }
      } else {
        log('Pawn.Mesh FIELD NOT FOUND');
      }
      inspectMeshComponentNames(pawn.actor);
      inspectMeshComponents(pawn.actor);
      const pc=pcs.length ? pcs[0].actor : null;
      visibilitySample(pawn.actor,pc,'t+6s');
      setTimeout(()=>visibilitySample(pawn.actor,pc,'t+11s'),5000);
      setTimeout(()=>visibilitySample(pawn.actor,pc,'t+16s'),10000);
      setTimeout(()=>visibilitySample(pawn.actor,pc,'t+26s'),20000);
      setTimeout(()=>visibilitySample(pawn.actor,pc,'t+36s'),30000);
    }
  } catch(e) { log('AUDIT ERROR '+e.stack); }
}
rpc.exports = {
  setwireframe: function (enabled) { diagnosticWireframe=!!enabled; return diagnosticWireframe; },
  setcameradistance: function (distance) {
    diagnosticCameraDistance=Number(distance);
    return diagnosticCameraDistance;
  }
};
send({ready:true});
