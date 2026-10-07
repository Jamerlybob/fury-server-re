#!/usr/bin/env python3
"""7o(2)/7o(11): decode the client's ch3 (PlayerController) function-call bunches.

Points at an `--capture` dir from `possession-run.py`/`callremote-run.py` and
classifies every bunch the client sends on channel 3 (its own
PlayerController). Handle -> function-name labels come from a **live
`--classcache` dump**, not a hardcoded table: 7o(2)'s original PC_FN dict was
pinned to that session's handle numbering and went stale the moment later
passes (7o(5)/7o(8)/thread B's enum-width fix) changed it -- e.g. ServerMove
was handle 63 then, handle 52 now. Re-deriving it from `--classcache` every
run means this decoder can't drift out of sync with the server again.

Usage:
    python decode_ch3_rpc.py <capture_dir> [--class GOCombatPlayerController]
                              [--dll <path to Fury.ArenaServer.dll>]
                              [--maxindex N]   # override, skips the live dump
"""
import argparse
import glob
import os
import pathlib
import re
import subprocess

MAX_PACKETID = 16384
MAX_CHANNELS = 1023

REPO = pathlib.Path(__file__).resolve().parents[3]
DEFAULT_DLL = REPO / r"server/src/Fury.ArenaServer/bin/Debug/net10.0/Fury.ArenaServer.dll"

MAXINDEX_RE = re.compile(r"^###\s+\S+\s+\(GetMaxIndex\s*=\s*(\d+)")
HANDLE_RE = re.compile(r"^\s*(\d+)\s+(?:fn\s+)?(\S+)")


def load_handle_names(dll_path, class_name):
    """Run `--classcache <class_name>` live and parse its handle table.

    Returns (names: {handle: name}, maxindex). Raises if the class header
    line isn't found -- a silent wrong maxindex would corrupt every decode.
    """
    out = subprocess.run(
        ["dotnet", "exec", str(dll_path), "--classcache", class_name],
        cwd=str(REPO), capture_output=True, text=True, check=True).stdout
    names, maxindex = {}, None
    for line in out.splitlines():
        m = MAXINDEX_RE.match(line)
        if m:
            maxindex = int(m.group(1))
            continue
        m2 = HANDLE_RE.match(line)
        if m2:
            names[int(m2.group(1))] = m2.group(2)
    if maxindex is None:
        raise RuntimeError(f"'### {class_name}' header not found in --classcache output "
                            f"-- is the class name right? First line: {out.splitlines()[:1]}")
    return names, maxindex


class BitReader:
    def __init__(self, data):
        self.bits = [(b >> i) & 1 for b in data for i in range(8)]
        self.pos = 0

    def raw(self, n):
        v = 0
        for i in range(n):
            v |= self.bits[self.pos] << i
            self.pos += 1
        return v

    def ranged_int(self, maxv):
        val, mask = 0, 1
        while val + mask < maxv:
            if self.bits[self.pos]:
                val += mask
            self.pos += 1
            mask <<= 1
        return val

    def left(self):
        return len(self.bits) - self.pos


def decode_handle(payload, nbits, maxindex, lead):
    """Emulate FBitReader::SerializeInt(max) bounded to the available bits."""
    val, mask, pos = 0, 1, lead
    while val + mask < maxindex and pos < nbits:
        if payload[pos]:
            val += mask
        pos += 1
        mask <<= 1
    return val, pos - lead, payload[pos:]


def decode_packet(data, label, maxindex, names, channel):
    r = BitReader(data)
    pid = r.ranged_int(MAX_PACKETID)
    lines = []
    while r.left() > 0:
        if r.left() <= 8 and all(b == 0 for b in r.bits[r.pos + 1:]):
            break
        if r.raw(1):  # ACK record
            r.ranged_int(MAX_PACKETID)
            continue
        b_control = r.raw(1)
        b_open = b_close = 0
        if b_control:
            b_open, b_close = r.raw(1), r.raw(1)
        b_reliable = r.raw(1)
        ch = r.ranged_int(MAX_CHANNELS)
        seq = r.ranged_int(1024) if b_reliable else None
        ctype = r.ranged_int(8) if (b_reliable or b_open) else None
        nbits = r.ranged_int(512 * 8)
        start = r.pos
        payload = [r.bits[start + i] for i in range(nbits)]
        r.pos = start + nbits
        if ch != channel:
            continue
        pb = "".join(map(str, payload))
        det = []
        for lead in (0, 1, 2):
            if lead >= nbits:
                break
            h, hb, rest = decode_handle(payload, nbits, maxindex, lead)
            det.append(f"lead{lead}:h={h}({names.get(h, '?')},{hb}b,rest={''.join(map(str, rest))})")
        lines.append(f"  pkt {pid} {label}: ch{channel} rel={b_reliable} seq={seq} ctype={ctype} "
                     f"nbits={nbits} payload={pb}  " + "  ".join(det))
    return lines


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("capture_dir")
    ap.add_argument("--class", dest="class_name", default="GOCombatPlayerController")
    ap.add_argument("--dll", default=str(DEFAULT_DLL))
    ap.add_argument("--maxindex", type=int, default=None,
                     help="override GetMaxIndex instead of pulling it live")
    ap.add_argument("--channel", type=int, default=3,
                    help="actor channel carrying the PlayerController (default: 3)")
    args = ap.parse_args()

    if args.maxindex is not None:
        names, maxindex = {}, args.maxindex
        print(f">> --maxindex override given, handle names unavailable (labels will show '?')")
    else:
        names, maxindex = load_handle_names(args.dll, args.class_name)
        print(f">> live --classcache {args.class_name}: GetMaxIndex={maxindex}, {len(names)} handles named")

    files = sorted(glob.glob(os.path.join(args.capture_dir, "rx_*.bin")),
                   key=lambda p: int(p.rsplit("_", 1)[1].split(".")[0]))
    seen = {}
    for p in files:
        for ln in decode_packet(open(p, "rb").read(), os.path.basename(p), maxindex, names,
                                args.channel):
            key = ln.split("payload=")[1].split(" ")[0]
            if key not in seen:
                seen[key] = ln
                print(ln)
    print(f"\n{len(files)} rx datagrams, {len(seen)} distinct ch3 payload(s)")


if __name__ == "__main__":
    main()
