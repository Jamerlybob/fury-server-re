#!/usr/bin/env python3
"""Decode a single captured datagram that carries an actor-channel bunch.

Bit layout per research/phase3/re/wire-format.md: LSB-first bits, UE3's
value-dependent SerializeInt (§0), packet header + bunch header (§6), and for a
CHTYPE_Actor bOpen bunch the channel-open record (§1) = object ref (§4) +
compressed Location (+ optional compressed Rotation) followed by the
(handle, value)* property block (§2).

Property values are NOT self-describing on the wire (their type comes from the
class-net-cache), so this tool decodes the block assuming every value is a
3-bit ENetRole enum -- correct for the current --actors probe set (Role /
RemoteRole only). Pass --enum-bits N to change that width, or --raw to stop
after the open record.

Usage:
    python decode_actor_bunch.py <file.bin> [--enum-bits N] [--raw]
    python decode_actor_bunch.py --hex "18 80 0d 20 00 ed 00 0f 0d 00 00 50 43 c4 02"
"""
import argparse
import sys

MAX_PACKETID = 16384
MAX_CHANNELS = 1023
CHTYPE = {0: "None", 1: "Control", 2: "Actor", 3: "File", 4: "Voice"}


class BitReader:
    def __init__(self, data: bytes):
        self.bits = [(b >> i) & 1 for b in data for i in range(8)]
        self.pos = 0

    def raw(self, n: int) -> int:
        v = 0
        for i in range(n):
            v |= self.bits[self.pos] << i
            self.pos += 1
        return v

    def ranged_int(self, maxv: int) -> int:
        """FBitReader::SerializeInt -- width depends on the value so far (§0)."""
        val, mask = 0, 1
        while val + mask < maxv:
            if self.bits[self.pos]:
                val += mask
            self.pos += 1
            mask <<= 1
        return val

    def at_end(self) -> bool:
        return self.pos >= len(self.bits)


def decode_compressed_vector(r: BitReader):
    bits = r.ranged_int(20)
    bias = 1 << (bits + 1)
    mx = 1 << (bits + 2)
    x = r.ranged_int(mx) - bias
    y = r.ranged_int(mx) - bias
    z = r.ranged_int(mx) - bias
    return (x, y, z), bits


def decode_compressed_rotator(r: BitReader):
    out = []
    for _ in range(3):
        present = r.raw(1)
        out.append((r.raw(8) << 8) if present else 0)
    return tuple(out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("file", nargs="?", help="captured datagram (rx_*/tx_*.bin)")
    src.add_argument("--hex", help="raw bytes as a hex string (spaces ok)")
    ap.add_argument("--enum-bits", type=int, default=3, help="assumed width of each property value (default 3 = ENetRole)")
    ap.add_argument("--raw", action="store_true", help="stop after the channel-open record")
    args = ap.parse_args()

    if args.hex:
        data = bytes.fromhex(args.hex.replace(" ", ""))
    else:
        with open(args.file, "rb") as fh:
            data = fh.read()

    print(f"{len(data)} bytes: {data.hex()}")
    r = BitReader(data)

    pkt_id = r.ranged_int(MAX_PACKETID)
    print(f"PacketId       {pkt_id}")

    rec = 0
    while not r.at_end():
        # stop on the trailing terminator bit + zero pad
        if len(r.bits) - r.pos <= 8 and all(b == 0 for b in r.bits[r.pos + 1:]):
            print(f"terminator     bit={r.bits[r.pos]} at {r.pos}, {len(r.bits) - r.pos - 1} pad bit(s)")
            break
        rec += 1
        is_ack = r.raw(1)
        if is_ack:
            print(f"[{rec}] ACK        AckPacketId {r.ranged_int(MAX_PACKETID)}")
            continue

        b_control = r.raw(1)
        b_open = b_close = 0
        if b_control:
            b_open = r.raw(1)
            b_close = r.raw(1)
        b_reliable = r.raw(1)
        ch_index = r.ranged_int(MAX_CHANNELS)
        ch_seq = r.ranged_int(1024) if b_reliable else None
        ch_type = r.ranged_int(8) if (b_reliable or b_open) else None
        data_bits = r.ranged_int(512 * 8)

        print(f"[{rec}] BUNCH      ch={ch_index} open={b_open} close={b_close} rel={b_reliable} "
              f"seq={ch_seq} type={ch_type}({CHTYPE.get(ch_type, '?')}) dataBits={data_bits}")

        start = r.pos
        if b_open and ch_type == 2:
            is_chan = r.raw(1)
            if is_chan:
                print(f"     open record: ObjectRef = channel #{r.ranged_int(0x3FF)}")
            else:
                print(f"     open record: ObjectRef = flat NetIndex {r.ranged_int(0x80000000)}")
            loc, vbits = decode_compressed_vector(r)
            print(f"     Location (SerializeCompressed, Bits={vbits}) = {loc}")
            # rotation is only present iff the archetype's bNetInitialRotation --
            # not knowable from the wire; try it only if bits remain and --raw off
            if not args.raw:
                block_end = start + data_bits
                item = 0
                while r.pos < block_end:
                    remaining = block_end - r.pos
                    handle = r.ranged_int(31)  # GRI GetMaxIndex; adjust per class
                    if r.pos + args.enum_bits > block_end:
                        print(f"     (stopped: {remaining} bit(s) left, < handle+value)")
                        break
                    val = r.raw(args.enum_bits)
                    item += 1
                    print(f"     prop[{item}] handle={handle} value(enum{args.enum_bits})={val}")
        else:
            print(f"     (payload {data_bits} bits -- not an Actor open bunch, not decoded)")
        r.pos = start + data_bits

    return 0


if __name__ == "__main__":
    sys.exit(main())
