"""
Independent v407/Fury .u parser -- milestone 4 step 7n static half-step,
extended in 7o(5) to walk Children/NextField.

Does NOT use the UELib fork. Parses the package summary, generation table, name
table, export table and (as of 7o(5)) the import table straight from the file
bytes, so its numbers are an independent check on ScriptPackageSet / --packages
and on --classcache's handle ordering.

Answers (7n):
  1. Per-package NetObjectCount (last generation)  -> cross-check ObjectBase math.
  2. Export-table 0-based position of Default__GameReplicationInfo /
     Default__PlayerReplicationInfo in Engine.u  -> is it 5342 (the fork's "exp")?
  3. The UObject body's leading NetIndex int32 for those two CDOs -> is it 5326 /
     9421 (the fork's "NetIndex")?  i.e. is the +16 real or a fork parse artifact.

Answers (7o(5)): does the fork's EnumerateFields() (Children -> NextField walk)
reproduce the native field order for Actor/Controller/PlayerController -- the
one hypothesis 7o(4) left standing, checked here by walking the raw bytes
instead of the fork's object graph.

Byte layout for the walk (v407/licensee 36, derived from reading the fork's own
UObject/UField/UStruct/UProperty/UFunction Deserialize() against its
version-gate table -- not executed, just read as a spec -- since re-running the
fork here to derive the layout would be the same circularity 7o(4) hit).

First pass at this got it wrong: it assumed NetIndex is immediately followed by
Super/NextField for every field, and got Actor's handle 0 as the function
NotifyRecycleArena instead of the property Physics. The missing piece was
UObject.Deserialize itself (the base every field's Deserialize() calls first):
after NetIndex it does `if (ExportTable.ClassIndex == 0) return;` -- true only
for a UClass export -- else it calls DeserializeProperties(), an inline
UDefaultProperty tag loop terminated by a 'None' name. Every Property/Function/
State/Enum/Const export has ClassIndex != 0 (it references Property/Function/
State/... itself, never 0), so it always takes that branch, and for a script
*definition* object (not a CDO) the tag list is always empty -- one 'None' tag,
8 bytes, verified per field rather than assumed (verify_empty_default_props).
A UClass export (ClassIndex == 0, e.g. Actor/Controller/PlayerController
themselves) skips this entirely.

  - v407 >= CompactIndexDeprecated(178): every object/name index is a plain
    LE int32, not a UE1/2 compact index. This also means UName is two int32s
    (name-table index, then instance-number+1 since v407 >= NumberAddedToName
    (343)) -- consistent with the export table's existing name_idx/name_num.
  - Every object's body opens with NetIndex (int32) -- this assumes the object
    has neither RF_HasStack nor is a UComponent template, true for every class/
    property/function/state definition in scope here (those flags describe
    live instances, never compile-time field metadata; documented assumption,
    not a guessed wire format -- rule 4).
  - Then, only for a non-class export: the empty DeserializeProperties tag (8
    bytes), verified not assumed.
  - v407 < SuperReferenceMovedToUStruct(756): UField.Deserialize reads Super
    (int32) then NextField (int32) next, for every field type.
  - UStruct.Deserialize (class/function/state/struct bodies) continues:
    ScriptText (int32, since !cooked && UE4Version<117) then Children (int32).
    FriendlyName is NOT here (v407 >= MovedFriendlyNameToUFunction(160), it
    moved to UFunction and isn't needed for the walk anyway).
  - UProperty.Deserialize continues (after the shared UField part): ArrayDim
    (int32) then PropertyFlags -- a plain (unswapped) uint64 since v407 >=
    PropertyFlagsSizeExpandedTo64Bits(190).
  - UFunction.Deserialize calls UStruct's Deserialize (through ScriptText,
    Children, CppText, Line, TextPos, ByteScriptSize, then the
    ByteScriptSize-byte bytecode section, skipped raw and uninterpreted) then
    continues: NativeToken (ushort) + OperPrecedence (byte) + FunctionFlags,
    a plain uint32 (ReadFlags32, the generic Read(out UnrealFlags<T>)
    overload) -- Release64(64) is long past by v407 so the paramsSize/
    paramsCount/returnValueOffset fields it would otherwise add don't apply.

See field_body_offset() for where Super/NextField actually start, and
read_property_flags() / read_function_flags() for the two flag reads.
"""
import struct, sys, os

# Default: the repo's committed compiled script. Override with argv[1].
SCRIPT_DIR = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
    os.path.dirname(__file__), "..", "..", "..", "GOGame", "ScriptFinalRelease")
ORDER = ["Core", "Engine", "GameFramework", "FuryUI", "GOGame", "ServerFramework",
         "GOAnim", "GOEffect", "GOCLI", "GOGameType", "GOAI"]

class R:
    def __init__(self, b): self.b = b; self.p = 0
    def u32(self):
        v = struct.unpack_from("<I", self.b, self.p)[0]; self.p += 4; return v
    def i32(self):
        v = struct.unpack_from("<i", self.b, self.p)[0]; self.p += 4; return v
    def u64(self):
        v = struct.unpack_from("<Q", self.b, self.p)[0]; self.p += 8; return v
    def skip(self, n): self.p += n
    def fstring(self):
        ln = self.i32()
        if ln == 0: return ""
        if ln > 0:
            s = self.b[self.p:self.p+ln-1]; self.p += ln; return s.decode("latin1")
        n = -ln
        s = self.b[self.p:self.p+(n-1)*2]; self.p += n*2
        return s.decode("utf-16-le")

def parse_summary(r):
    tag = r.u32()
    assert tag == 0x9E2A83C1, f"bad tag {tag:08X}"
    ver = r.u32(); file_ver = ver & 0xFFFF; lic_ver = ver >> 16
    total_header = r.i32()          # v >= 249
    folder = r.fstring()
    pkg_flags = r.u32()
    name_count = r.i32(); name_off = r.i32()
    exp_count  = r.i32(); exp_off  = r.i32()
    imp_count  = r.i32(); imp_off  = r.i32()
    # v407 < 415 -> NO DependsOffset
    guid = r.b[r.p:r.p+16]; r.skip(16)
    fury_post_guid = r.u32()        # Fury delta #1
    gen_count = r.i32()
    gens = []
    for _ in range(gen_count):
        g_exp = r.i32(); g_name = r.i32(); g_net = r.i32()   # NetObjectCount v>=322
        gens.append((g_exp, g_name, g_net))
    return dict(file_ver=file_ver, lic_ver=lic_ver, total_header=total_header,
               folder=folder, pkg_flags=pkg_flags,
               name_count=name_count, name_off=name_off,
               exp_count=exp_count, exp_off=exp_off,
               imp_count=imp_count, imp_off=imp_off,
               guid=guid.hex(), fury_post_guid=fury_post_guid, gens=gens)

def parse_names(b, off, count):
    r = R(b); r.p = off
    names = []
    for _ in range(count):
        nm = r.fstring()
        r.u64()   # flags, 8 bytes at v>=195
        names.append(nm)
    return names, r.p

def parse_exports(b, off, count, names):
    """v407 Fury FObjectExport. Returns list of dicts + end offset."""
    r = R(b); r.p = off
    out = []
    for i in range(count):
        start = r.p
        class_idx = r.i32()
        super_idx = r.i32()
        outer_idx = r.i32()
        name_idx = r.i32(); name_num = r.i32()
        archetype_idx = r.i32()                 # v>=220
        obj_flags_raw = r.u64()                 # v>=195, halves swapped
        obj_flags = ((obj_flags_raw >> 32) | (obj_flags_raw << 32)) & 0xFFFFFFFFFFFFFFFF
        serial_size = r.i32()
        serial_off = r.i32()                    # always at v>=249
        comp_count = r.i32()                    # ComponentMap, v in [UE3,543)
        r.skip(comp_count * (8 + 4))
        export_flags = r.u32()                  # v>=247
        gen_net_count = r.i32()                 # v>=322
        gen_net = [r.i32() for _ in range(gen_net_count)]
        pkg_guid = b[r.p:r.p+16]; r.skip(16)
        # v407 < 475 -> no PackageFlags field
        fury_trailer = r.u32()                  # Fury delta #2
        nm = names[name_idx] if 0 <= name_idx < len(names) else f"?{name_idx}"
        if name_num > 0:
            nm = f"{nm}_{name_num-1}"
        out.append(dict(idx=i, name=nm, class_idx=class_idx, outer_idx=outer_idx,
                        serial_size=serial_size, serial_off=serial_off,
                        obj_flags=obj_flags, rec_start=start, rec_end=r.p))
    return out, r.p

def parse_imports(b, off, count, names):
    """v407 FObjectImport: ClassPackage(UName) ClassName(UName) Outer(int32)
    ObjectName(UName). No Fury-specific trailer observed here (unlike exports --
    imports carry no flags/generations to append one to)."""
    r = R(b); r.p = off
    def uname():
        i = r.i32(); r.i32()  # instance number, unused for class/package names
        return names[i] if 0 <= i < len(names) else f"?{i}"
    out = []
    for i in range(count):
        cls_pkg = uname()
        cls_name = uname()
        outer_idx = r.i32()
        obj_name = uname()
        out.append(dict(idx=i, class_package=cls_pkg, class_name=cls_name,
                        outer_idx=outer_idx, name=obj_name))
    return out, r.p

def class_type_name(exp, exports, imports):
    """Resolve an export's class index to a type name: 0 = it's a UClass
    itself; >0 = same-package export; <0 = same-package import (the common
    case for Function/State/*Property, which live in Core.u)."""
    ci = exp["class_idx"]
    if ci == 0:
        return "Class"
    if ci > 0:
        j = ci - 1
        return exports[j]["name"] if 0 <= j < len(exports) else f"exp?{j}"
    j = -ci - 1
    return imports[j]["name"] if 0 <= j < len(imports) else f"imp?{j}"

def verify_empty_default_props(b, names, exp):
    """UObject.Deserialize (the base every field's Deserialize() calls first,
    before UField gets a turn) is: NetIndex; `if (ExportTable.ClassIndex == 0)
    return;`; else DeserializeProperties() -- a UDefaultProperty tag loop
    terminated by a 'None' name.

    First version of this parser skipped straight from NetIndex to Super and
    got every non-class field wrong by 8 bytes (Actor's handle 0 came out as
    a function, 'NotifyRecycleArena', instead of the property 'Physics') --
    every Property/Function/State/Enum/Const export has ClassIndex != 0 (it
    references Property/Function/State/... itself), so it always takes this
    branch. For a script *definition* object (not a CDO) that tag list is
    empty -- one 'None' name (8 bytes: nameIdx + instance number) and nothing
    else -- but that's verified here per field, not assumed, so a field that
    actually carries default-property data surfaces as a loud error (rule 4)
    instead of silently misparsing everything after it."""
    r = R(b); r.p = exp["serial_off"] + 4
    name_idx = r.i32(); r.i32()
    name = names[name_idx] if 0 <= name_idx < len(names) else None
    if name != "None":
        raise RuntimeError(
            f"export {exp['idx']} ({exp['name']!r}): expected an empty "
            f"DeserializeProperties tag list (a lone 'None'), got {name!r} -- "
            "this field carries real default-property data, not handled here")

def field_body_offset(b, names, exp):
    """Byte offset of Super -- right after NetIndex, plus the 8-byte empty
    DeserializeProperties tag for any non-class object (see
    verify_empty_default_props). A UClass export (ClassIndex == 0) skips that
    entirely: UObject.Deserialize returns immediately after NetIndex."""
    if exp["class_idx"] == 0:
        return exp["serial_off"] + 4
    verify_empty_default_props(b, names, exp)
    return exp["serial_off"] + 4 + 8

def read_field_header(b, names, exp):
    """Super, NextField -- the 2 int32s common to every UField (v407 <
    SuperReferenceMovedToUStruct(756), so both live here, not in UStruct)."""
    r = R(b); r.p = field_body_offset(b, names, exp)
    super_idx = r.i32(); next_field_idx = r.i32()
    return super_idx, next_field_idx

def read_struct_children(b, names, exp):
    """A class/function/state/struct body's own Children pointer -- 2 more
    int32s (ScriptText, Children) past the common field header."""
    base = field_body_offset(b, names, exp)
    r = R(b); r.p = base + 8   # past Super, NextField
    r.i32()                    # ScriptText
    children_idx = r.i32()
    return children_idx

def read_property_flags(b, names, exp):
    """PropertyFlags: after Super/NextField (8) + ArrayDim (4), a plain
    (unswapped -- that swap is an export-table-header quirk, not a body-field
    one; UProperty.Deserialize reads it with a plain ReadUInt64) little-endian
    uint64, since v407 >= PropertyFlagsSizeExpandedTo64Bits(190)."""
    base = field_body_offset(b, names, exp)
    r = R(b); r.p = base + 8 + 4
    return r.u64()

def read_function_flags(b, names, exp):
    """FunctionFlags: UFunction.Deserialize calls base (UStruct) first --
    Super/NextField(8) + ScriptText(4) + Children(4) + CppText(4) + Line(4) +
    TextPos(4) + ByteScriptSize(4) + the ByteScriptSize-byte bytecode section
    (skipped raw, uninterpreted -- v407 < AddedDataScriptSizeToUStruct(639) so
    the fork walks it token by token instead of skipping by size, but the
    token walk consumes exactly ByteScriptSize bytes by construction) -- then
    NativeToken(ushort,2) + OperPrecedence(byte,1) + FunctionFlags (plain
    uint32, ReadFlags32 -- the generic Read(out UnrealFlags<T>) overload)."""
    base = field_body_offset(b, names, exp)
    r = R(b); r.p = base + 8 + 4 + 4 + 4 + 4 + 4
    byte_script_size = r.i32()
    p = r.p + byte_script_size + 2 + 1
    return struct.unpack_from("<I", b, p)[0]

CPF_NET = 0x00000020
FUNC_NET = 0x00000040

def walk_children(children_idx, exports, names, b):
    """Follow Children -> NextField. Same-package only (a class's own fields
    are always compiled into that class's own package) -- a negative (import)
    ref here would mean that assumption is wrong, so raise rather than guess."""
    out = []
    idx = children_idx
    seen = set()
    while idx != 0:
        if idx < 0:
            raise RuntimeError(f"unexpected cross-package field ref {idx}")
        pos = idx - 1
        if pos in seen:
            raise RuntimeError(f"cycle in Children/NextField chain at export {pos}")
        seen.add(pos)
        exp = exports[pos]
        out.append(exp)
        _, idx = read_field_header(b, names, exp)
    return out

PROPERTY_SUFFIX = "Property"

def is_net_field(exp, type_name, names, b):
    """A handle only exists for a *replicated* property (CPF_Net, 0x20) or a
    *replicated* (RPC) function (FUNC_Net, 0x40) -- ClassNetCache.cs's own
    header comment, RE'd at the instruction level in 7o(3). Plain non-net
    functions (and non-net properties, if any) sit in the same Children chain
    but never get a handle -- the first version of this check treated 'any
    Function' as a net field and got Actor's handle 0 wrong (NotifyRecycleArena
    instead of Physics) before this filter was added."""
    if type_name.endswith(PROPERTY_SUFFIX):
        return (read_property_flags(b, names, exp) & CPF_NET) != 0
    if type_name == "Function":
        return (read_function_flags(b, names, exp) & FUNC_NET) != 0
    return False

def find_class_export(exports, name):
    hits = [e for e in exports if e["name"] == name and e["class_idx"] == 0]
    if len(hits) != 1:
        raise RuntimeError(f"expected exactly one Class export named {name!r}, found {len(hits)}")
    return hits[0]

def build_native_span(pkg_bytes, exports, imports, names, class_names):
    """Walk each class's own Children chain (NOT inherited), filter to net
    fields, and concatenate root-first -- reproduces the flat handle order
    --classcache reports, straight from bytes."""
    flat = []
    for cname in class_names:
        cexp = find_class_export(exports, cname)
        children_idx = read_struct_children(pkg_bytes, names, cexp)
        chain = walk_children(children_idx, exports, names, pkg_bytes)
        own = [(e, e["name"], class_type_name(e, exports, imports)) for e in chain]
        net = [(n, t) for (e, n, t) in own if is_net_field(e, t, names, pkg_bytes)]
        flat.append((cname, net))
    return flat

# 7o(8) NOTE: this is the *serialized* Children order, which the raw walk
# reproduces. The live client numbers each class level in the REVERSE of it
# (research/phase3/re/client-classcache-35256.txt), and --classcache now does
# too, so run_7o5() is a file-order check, not a client-handle check.
# 7o(5): the flat handle table --classcache prints for PlayerController
# (research/phase3/README.md 7o(2)-(4); re-verified by rerunning --classcache
# the same session this table was transcribed -- see devlog #39).
EXPECTED_PC_HANDLES = [
    "Physics", "RemoteRole", "Role", "Owner", "Base", "bHidden", "bTearOff",
    "bSyncJustZNegativeToRBPhysics", "bHardAttach", "bCollideActors",
    "bCollideWorld", "bBlockActors", "bProjTarget", "bNetOwner", "Instigator",
    "Location", "Rotation", "Velocity", "RelativeLocation", "RelativeRotation",
    "DrawScale",
    "ServerRestartPlayer", "ClientSetRotation", "ClientSetLocation", "Pawn",
    "PlayerReplicationInfo",
    "RemoveDebugText", "AddDebugText", "ClientSetHostUniqueId",
    "ClientWasKicked", "ClientSetRichPresence", "ClientSetBlockOnAsyncLoading",
    "ClientFlushLevelStreaming", "ClientCommitMapChange", "ClientPrepareMapChange",
    "ServerUpdateLevelVisibility", "ClientUpdateLevelStreamingStatus",
    "ClientForceGarbageCollection", "ClientSetCinematicMode",
    "ClientStopForceFeedbackWaveform", "ClientPlayForceFeedbackWaveform",
    "ServerCauseEvent", "ClientIgnoreLookInput", "ClientIgnoreMoveInput",
    "ServerSetSpectatorLocation", "ServerVerifyViewTarget", "ClientSetViewTarget",
    "ClientGameEnded", "ClientRestart", "ServerNotifyLoadedWorld",
    "ClientSetProgressTime", "ClientSetProgressMessage",
    "ClientClearProgressMessages", "ServerSpeech", "ServerUpdatePing",
    "LongClientAdjustPosition", "ServerSetNetSpeed", "ClientAdjustPosition",
    "ClientAckGoodMove", "ClientCapBandwidth", "ShortClientAdjustPosition",
    "VeryShortClientAdjustPosition", "ServerDrive", "ServerMove",
    "OldServerMove", "DualServerMove", "ClientSetCameraMode", "ServerCamera",
    "ClientFOV", "ClientPlayActorFaceFXAnim", "Kismet_ClientStopSound",
    "Kismet_ClientPlaySound", "ClientHearSound", "ClientPlaySound",
    "ClientSetHUD", "ServerAcknowledgePossession", "GivePawn", "AskForPawn",
    "ClientGotoState", "ServerSetUniquePlayerId", "ClientReset",
    "ClientSetRemainingTime", "ServerShortTimeout", "ServerValidationResponse",
    "ClientValidate", "ClientTravel", "ClientDrawCoordinateSystem",
    "TargetViewRotation", "TargetEyeHeight", "ClientNetMoveModifier",
]

def run_7o5(script_dir):
    print("\n--- 7o(5): raw Children/NextField walk vs --classcache ---")
    path = os.path.join(script_dir, "Engine.u")
    b = open(path, "rb").read()
    s = parse_summary(R(b))
    names, _ = parse_names(b, s["name_off"], s["name_count"])
    exports, _ = parse_exports(b, s["exp_off"], s["exp_count"], names)
    imports, _ = parse_imports(b, s["imp_off"], s["imp_count"], names)
    spans = build_native_span(b, exports, imports, names, ["Actor", "Controller", "PlayerController"])
    flat = [n for _, net in spans for (n, _) in net]
    print(f"raw walk: {sum(len(net) for _, net in spans)} net field(s) "
          f"across {[c for c, _ in spans]}")
    for cname, net in spans:
        print(f"  -- {cname} -- {len(net)} own net field(s)")
    if flat == EXPECTED_PC_HANDLES:
        print(f"MATCH: all {len(flat)} positions agree with --classcache, byte-for-byte, "
              "no fork code involved. EnumerateFields() fidelity confirmed.")
    else:
        print(f"MISMATCH at position(s):")
        for i, (a, b_) in enumerate(zip(flat, EXPECTED_PC_HANDLES)):
            if a != b_:
                print(f"    [{i}] raw={a!r}  classcache={b_!r}")
        if len(flat) != len(EXPECTED_PC_HANDLES):
            print(f"    length differs: raw={len(flat)} classcache={len(EXPECTED_PC_HANDLES)}")

def body_netindex(b, serial_off):
    """UObject::Serialize at v407: for an object with no RF_HasStack the body
    begins with NetIndex (int32). CDOs have no stack frame."""
    return struct.unpack_from("<i", b, serial_off)[0]

def main():
    print(f"{'pkg':<16} {'fileVer':>7} {'licVer':>6} {'expCount':>9} "
          f"{'lastGenNet':>11} {'hdrOK':>6}")
    bases = {}
    base = 0
    engine_exports = None
    engine_bytes = None
    for name in ORDER:
        path = os.path.join(SCRIPT_DIR, name + ".u")
        b = open(path, "rb").read()
        s = parse_summary(R(b))
        names, name_end = parse_names(b, s["name_off"], s["name_count"])
        exports, exp_end = parse_exports(b, s["exp_off"], s["exp_count"], names)
        last_gen_net = s["gens"][-1][2] if s["gens"] else -1
        hdr_ok = (exp_end <= s["total_header"] + 8) and (name_end <= s["total_header"])
        print(f"{name:<16} {s['file_ver']:>7} {s['lic_ver']:>6} "
              f"{s['exp_count']:>9} {last_gen_net:>11} {str(hdr_ok):>6}   "
              f"base={base}  guid={s['guid']}  postGuid={s['fury_post_guid']:08X}")
        bases[name] = base
        base += last_gen_net
        if name == "Engine":
            engine_exports = exports
            engine_bytes = b
    print(f"\ntotal net objects (sum of last-gen NetObjectCount): {base}")
    print(f"Engine ObjectBase (== Core last-gen NetObjectCount): {bases['Engine']}")

    print("\n--- Engine.u CDO lookup ---")
    for cls in ("Default__GameReplicationInfo", "Default__PlayerReplicationInfo"):
        hits = [e for e in engine_exports if e["name"] == cls]
        if not hits:
            print(f"  {cls}: NOT FOUND"); continue
        e = hits[0]
        ni = body_netindex(engine_bytes, e["serial_off"])
        flat_pos = bases["Engine"] + e["idx"]
        flat_ni = bases["Engine"] + ni
        print(f"  {cls}")
        print(f"    export position (0-based) : {e['idx']}")
        print(f"    body leading int32 (NetIndex?): {ni}")
        print(f"    delta (pos - netindex)    : {e['idx'] - ni}")
        print(f"    flat from export pos      : {flat_pos}")
        print(f"    flat from body NetIndex   : {flat_ni}")
        print(f"    serial_off={e['serial_off']} serial_size={e['serial_size']} "
              f"obj_flags=0x{e['obj_flags']:016X}")

    # sanity: show a few exports around the GRI CDO so we can eyeball the +16
    gri = [e for e in engine_exports if e["name"] == "Default__GameReplicationInfo"]
    if gri:
        k = gri[0]["idx"]
        print("\n  context around Default__GameReplicationInfo:")
        for e in engine_exports[k-3:k+4]:
            print(f"    [{e['idx']}] {e['name']}")

    run_7o5(SCRIPT_DIR)

if __name__ == "__main__":
    main()
