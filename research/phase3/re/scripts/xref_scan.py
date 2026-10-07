#!/usr/bin/env python3
"""
xref_scan.py -- crude constant cross-reference finder for a 32-bit PE.

Phase 3 reconnaissance pass over Fury.exe (build 35256). Stdlib only, no
disassembler. This is deliberately dumb: it treats the code section as a
byte haystack and looks for the little-endian VA of a string as a 4-byte
immediate (the operand of `push imm32` / `mov reg,imm32` / `mov [esp+x],imm32`
that feeds a debugf/appErrorf call).

For each anchor string:
  * find every .text offset whose 4 bytes == LE(string VA)
  * classify the immediately-preceding opcode byte (0x68 push, 0xB8-0xBF mov
    reg, 0xC7 mov r/m -- weak signal, still useful)
  * cluster refs that sit within CLUSTER_WINDOW bytes of each other
  * for each cluster, walk backwards to the nearest plausible function
    prologue and forwards to the nearest ret (0xC3 / 0xC2 imm16) followed by
    int3 padding; report approx [start,end) as file offset + VA
  * dump 64 bytes of hex before the first ref in the cluster

Output is Markdown-ish text to stdout; redirect into replication-candidates.md
sections or use --json for machine-readable.

Usage:
    python xref_scan.py <exe> [--tsv replication-strings.tsv] [--json]
"""
import json
import re
import struct
import sys

from pe_sections import parse_pe

CLUSTER_WINDOW = 0x200

# Prologue signatures, longest first. x86 cdecl/thiscall MSVC 2005.
PROLOGUES = [
    (b"\x55\x8b\xec\x83\xec", "push ebp; mov ebp,esp; sub esp,imm8"),
    (b"\x55\x8b\xec\x81\xec", "push ebp; mov ebp,esp; sub esp,imm32"),
    (b"\x55\x8b\xec\x6a\xff", "push ebp; mov ebp,esp; push -1 (SEH)"),
    (b"\x55\x8b\xec\x53", "push ebp; mov ebp,esp; push ebx"),
    (b"\x55\x8b\xec\x56", "push ebp; mov ebp,esp; push esi"),
    (b"\x55\x8b\xec\x51", "push ebp; mov ebp,esp; push ecx"),
    (b"\x55\x8b\xec", "push ebp; mov ebp,esp"),
    (b"\x53\x56\x57", "push ebx; push esi; push edi (frameless)"),
    (b"\x56\x57", "push esi; push edi"),
    (b"\x8b\xff\x55\x8b\xec", "mov edi,edi; push ebp; mov ebp,esp (hotpatch)"),
]

# Anchor selection: strings that clearly live inside the replication reader
# / package map / channel code. Regex, case-insensitive, matched against the
# string column of the TSV.
ANCHOR_RE = re.compile(
    r"(ReceivedPacket>|ReceivedBunch|UChannel::|UControlChannel::|"
    r"UActorChannel|Attempt to replicate|Role=%i RemoteRole|"
    r"UPackageMap::|UPackageMapSeekFree!|PackageResolveFailed|"
    r"UPendingLevel::|SendJoin|WELCOME LEVEL|HAVE GUID|NETSPEED %i|"
    r"bunch overflow|SendRawBunch>|AssertValid>|missing ack|"
    r"AddNetPackage|middle of variable replication)", re.I)


def load_anchors(tsv_path):
    anchors = []
    with open(tsv_path, encoding="utf-8") as f:
        next(f)  # header
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 5:
                continue
            off, va, enc, sec, s = parts[0], parts[1], parts[2], parts[3], parts[4]
            if ANCHOR_RE.search(s):
                anchors.append(dict(off=int(off, 16), va=int(va, 16),
                                    enc=enc, sec=sec, s=s))
    return anchors


def find_refs(text_bytes, text_base_off, va):
    needle = struct.pack("<I", va)
    refs = []
    start = 0
    while True:
        i = text_bytes.find(needle, start)
        if i < 0:
            break
        prev = text_bytes[i - 1] if i > 0 else None
        kind = "?"
        if prev == 0x68:
            kind = "push imm32"
        elif prev is not None and 0xB8 <= prev <= 0xBF:
            kind = "mov r32,imm32"
        elif i >= 3 and text_bytes[i - 3:i - 1] == b"\xc7\x44":
            kind = "mov [esp+x],imm32"
        elif i >= 2 and text_bytes[i - 2] == 0xC7:
            kind = "mov r/m32,imm32"
        elif prev == 0x3D:
            kind = "cmp eax,imm32"
        refs.append(dict(off=text_base_off + i, va_operand_at=text_base_off + i,
                         prev_byte=prev, kind=kind))
        start = i + 1
    return refs


def cluster(refs):
    if not refs:
        return []
    refs = sorted(refs, key=lambda r: r["off"])
    clusters = [[refs[0]]]
    for r in refs[1:]:
        if r["off"] - clusters[-1][-1]["off"] <= CLUSTER_WINDOW:
            clusters[-1].append(r)
        else:
            clusters.append([r])
    return clusters


def _boundary_strength(data, off):
    """0 = no boundary before `off`; 1 = ret only (weak, C3 is ambiguous with
    e.g. `add ebx,eax`=03 C3 / `cmp eax,ebx`=3B C3 without a disassembler);
    2 = >=2 int3 pad bytes immediately before (strong, MSVC aligns functions
    with CC fill)."""
    if off >= 2 and data[off - 1] == 0xCC and data[off - 2] == 0xCC:
        return 2
    for back in range(1, 12):
        p = off - back
        if p < 0:
            return 0
        b = data[p]
        if b == 0xCC:
            continue
        if b == 0xC3:
            return 1
        if b == 0xC2:
            return 1
        return 0
    return 0


def nearest_prologue(data, before_off, window=0x1800):
    """Closest-preceding prologue that is itself preceded by a function
    boundary (padding / ret). Falls back to closest-preceding prologue of
    any kind, flagged low-confidence, if none qualifies."""
    lo = max(0, before_off - window)
    region = data[lo:before_off]
    strong = []
    weak = []
    any_pro = []
    for sig, desc in PROLOGUES:
        start = 0
        while True:
            idx = region.find(sig, start)
            if idx < 0:
                break
            abs_off = lo + idx
            any_pro.append((abs_off, sig, desc))
            st = _boundary_strength(data, abs_off)
            if st == 2:
                strong.append((abs_off, sig, desc))
            elif st == 1:
                weak.append((abs_off, sig, desc))
            start = idx + 1
    if strong:
        pool, conf = strong, "strong"
    elif weak:
        pool, conf = weak, "weak"
    else:
        pool, conf = any_pro, "none"
    if not pool:
        return None
    pool.sort(key=lambda t: (t[0], len(t[1])))
    best = pool[-1]
    return (best[0], best[1], best[2], conf)


def nearest_ret_then_pad(data, after_off, window=0x1600):
    hi = min(len(data), after_off + window)
    region = data[after_off:hi]
    for i in range(len(region) - 1):
        b = region[i]
        if b == 0xC3:
            # ret; look for int3 padding or another prologue right after
            nxt = region[i + 1:i + 4]
            if nxt[:1] == b"\xcc" or nxt[:3] in (s for s, _ in PROLOGUES):
                return after_off + i + 1, "ret"
        if b == 0xC2 and i + 2 < len(region):
            nxt = region[i + 3:i + 4]
            if nxt == b"\xcc":
                return after_off + i + 3, "ret imm16"
    return None, None


def hexdump(data, off, length):
    chunk = data[off:off + length]
    out = []
    for i in range(0, len(chunk), 16):
        row = chunk[i:i + 16]
        h = " ".join("%02x" % b for b in row)
        a = "".join(chr(b) if 0x20 <= b < 0x7f else "." for b in row)
        out.append("  %08x  %-47s  %s" % (off + i, h, a))
    return "\n".join(out)


def main():
    argv = sys.argv[1:]
    exe = r"C:\FuryTest\build35256\Binaries\Fury.exe"
    tsv = "replication-strings.tsv"
    as_json = "--json" in argv
    pos = [a for a in argv if not a.startswith("--")]
    if pos:
        exe = pos[0]
    if "--tsv" in argv:
        tsv = argv[argv.index("--tsv") + 1]

    pe = parse_pe(exe)
    with open(exe, "rb") as f:
        data = f.read()
    text_sec = next(s for s in pe["sections"] if s["name"] == ".text")
    t0 = text_sec["rawptr"]
    t1 = t0 + text_sec["rawsize"]
    text_bytes = data[t0:t1]
    ib = pe["image_base"]

    def off_to_va(o):
        return ib + text_sec["vaddr"] + (o - t0)

    anchors = load_anchors(tsv)
    results = []
    for a in anchors:
        refs = find_refs(text_bytes, t0, a["va"])
        clusters = cluster(refs)
        centry = dict(string=a["s"], string_va=a["va"], string_off=a["off"],
                      n_refs=len(refs), clusters=[])
        for cl in clusters:
            first = cl[0]["off"]
            last = cl[-1]["off"]
            pro = nearest_prologue(data, first)
            ret = nearest_ret_then_pad(data, last)
            centry["clusters"].append(dict(
                n=len(cl),
                ref_offsets=[r["off"] for r in cl],
                ref_vas=[off_to_va(r["off"]) for r in cl],
                ref_kinds=[r["kind"] for r in cl],
                prologue_off=pro[0] if pro else None,
                prologue_va=off_to_va(pro[0]) if pro else None,
                prologue_desc=("%s  [boundary: %s]" % (pro[2], pro[3])) if pro else None,
                prologue_conf=pro[3] if pro else None,
                func_end_off=ret[0] if ret[0] else None,
                func_end_va=off_to_va(ret[0]) if ret[0] else None,
                func_end_kind=ret[1],
                approx_size=(ret[0] - pro[0]) if (pro and ret[0]) else None,
                context_dump_off=(pro[0] - 16) if pro else (first - 64),
            ))
        results.append(centry)

    if as_json:
        print(json.dumps(results, indent=2))
        return

    print("# xref scan -- %s" % exe)
    print("# ImageBase 0x%08X  .text file[0x%08X,0x%08X) VA 0x%08X" % (
        ib, t0, t1, ib + text_sec["vaddr"]))
    print()
    for r in results:
        print("=" * 78)
        print("STRING  %r" % r["string"][:110])
        print("  VA 0x%08X  file 0x%08X  refs=%d  clusters=%d" % (
            r["string_va"], r["string_off"], r["n_refs"], len(r["clusters"])))
        for ci, c in enumerate(r["clusters"]):
            print("  --- cluster %d (%d ref%s) ---" % (
                ci, c["n"], "" if c["n"] == 1 else "s"))
            for o, v, k in zip(c["ref_offsets"], c["ref_vas"], c["ref_kinds"]):
                print("      ref @ file 0x%08X  VA 0x%08X  [%s]" % (o, v, k))
            if c["prologue_off"] is not None:
                print("      nearest prologue: file 0x%08X  VA 0x%08X  (%s)  "
                      "%d bytes before first ref" % (
                          c["prologue_off"], c["prologue_va"],
                          c["prologue_desc"],
                          c["ref_offsets"][0] - c["prologue_off"]))
            else:
                print("      nearest prologue: NONE in window")
            if c["func_end_off"] is not None:
                print("      nearest end:      file 0x%08X  VA 0x%08X  (%s)" % (
                    c["func_end_off"], c["func_end_va"], c["func_end_kind"]))
            if c["approx_size"] is not None:
                print("      approx function:  [0x%08X, 0x%08X)  ~%d bytes  "
                      "VA [0x%08X, 0x%08X)" % (
                          c["prologue_off"], c["func_end_off"], c["approx_size"],
                          c["prologue_va"], c["func_end_va"]))
            print("      context (64B from 0x%08X):" % c["context_dump_off"])
            print(hexdump(data, max(0, c["context_dump_off"]), 80))
        print()


if __name__ == "__main__":
    main()
