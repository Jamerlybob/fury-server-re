"""
Phase 3 -- bit-decode sink.py capture payloads.

The Fury arena protocol is UE3 networking over UDP: each packet is an LSB-first
bit stream. Layout (early-UE3):

    [ 14 bits ]  PacketId          (LSB-first, MAX_PACKETID = 16384)
    [ ~8-9 B  ]  bunch header      (bOpen / bClose / bReliable / ChIndex /
                                    ChSequence / ChType / bunch size)
    [   ...   ]  bunch data        -- for the control channel (ch 0) this is a
                                    length-prefixed ASCII line:
                                        <VERB> KEY=VALUE KEY=VALUE ...
                                    (UE2 / early-UE3 UControlChannel text form;
                                     NOT the binary NMT_* messages)

This helper does not fully parse bunch headers (that is the server build's job).
It reads the 14-bit PacketId, then tries the 8 byte-alignments of the remaining
bit stream and prints whichever renders the control-channel text.

Usage:  python decode_capture.py captures/step1/cap_c1.bin.001
        python decode_capture.py captures/step1/*.bin.*
"""
import re
import sys
import glob


def bits_lsb(data: bytes):
    for b in data:
        for i in range(8):
            yield (b >> i) & 1


def read_uint(bititer, n: int) -> int:
    v = 0
    for i in range(n):
        v |= next(bititer) << i
    return v


def realign(data: bytes, bitstart: int) -> bytes:
    out = bytearray()
    acc = nb = 0
    for bit in list(bits_lsb(data))[bitstart:]:
        acc |= bit << nb
        nb += 1
        if nb == 8:
            out.append(acc)
            acc = nb = 0
    return bytes(out)


def decode(path: str):
    data = open(path, "rb").read()
    pid = data[0] | ((data[1] & 0x3F) << 8) if len(data) >= 2 else data[0]
    best = None
    for bs in range(14, 22):
        chunk = realign(data, bs)
        m = re.search(rb"[ -~]{6,}", chunk)
        if m and (best is None or len(m.group()) > len(best[1])):
            best = (bs, m.group(), chunk[: m.start()])
    text = best[1].decode(errors="replace") if best else "(no ascii run)"
    hdr = best[2].hex() if best else ""
    print(f"{path}")
    print(f"  len={len(data)}  PacketId={pid}  raw={data.hex()}")
    print(f"  bunch-ish header={hdr}  text={text!r}")


def main():
    args = sys.argv[1:] or ["captures/step1/cap_c1.bin.001"]
    paths = []
    for a in args:
        paths.extend(sorted(glob.glob(a)) or [a])
    for p in paths:
        decode(p)


if __name__ == "__main__":
    main()
