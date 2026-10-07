"""Phase 3 -- full bunch decoder for the Fury arena control channel.

Unlike decode_capture.py (step 1, which only brute-scanned byte alignments for
the ASCII), this parses the bunch header with the layout DERIVED AND VERIFIED in
milestone 2 -- re-encoding the client's own HELLO with these exact fields
reproduces the captured 53 bytes (server/ --selftest). Layout, LSB-first:

    PacketId        WriteInt(id, 16384)      -> 14 bits
    --- then, repeated, either an ACK or a bunch ---
    IsAck           1 bit
      if IsAck:  AckPacketId  WriteInt(id, 16384)  (+ trailing per-packet bits)
      else (bunch):
        bControl      1 bit  (= bOpen | bClose)
          bOpen       1 bit  (only if bControl)
          bClose      1 bit  (only if bControl)
        bReliable     1 bit
        ChIndex       WriteInt(idx, 1024)    -> 10 bits
        ChSequence    WriteInt(seq, 1024)    -> 10 bits  (reliable bunches)
        bHasPackageMap 1 bit
        reserved      2 bits
        BunchDataBits WriteInt(nbits, 4096)  -> 12 bits
        <BunchDataBits of payload>           control ch: 1+ FStrings
    --- end of packet: a 1 bit, then zero pad to the byte ---

Usage:  python decode_bunch.py <file> [<file> ...]
        python decode_bunch.py ../captures/m2-challenge/rx_*.bin
"""
import glob
import sys

MAX_PACKETID = 16384
MAX_CHANNELS = 1024
MAX_CHSEQUENCE = 1024
MAX_BUNCH_DATA_BITS = 4096


class BitR:
    def __init__(self, data):
        self.data = data
        self.pos = 0
        self.n = len(data) * 8

    def bit(self):
        byte = self.data[self.pos >> 3]
        b = (byte >> (self.pos & 7)) & 1
        self.pos += 1
        return b

    def bits(self, k):
        v = 0
        for i in range(k):
            v |= self.bit() << i
        return v

    def read_int(self, maxval):
        value = 0
        mask = 1
        while (value + mask) < maxval:
            if self.bit():
                value |= mask
            mask <<= 1
        return value

    def read_fstring(self):
        length = self.bits(32)
        if length == 0:
            return ""
        if length & 0x80000000:  # negative => UTF-16
            length = (0x100000000 - length)
            raw = bytes(self.bits(16) & 0xFF for _ in range(length))
        else:
            raw = bytes(self.bits(8) for _ in range(length))
        return raw.split(b"\x00", 1)[0].decode("latin-1")

    def bits_left(self):
        return self.n - self.pos


def decode(path):
    data = open(path, "rb").read()
    r = BitR(data)
    print(f"\n{path}  ({len(data)} bytes)")
    print(f"  hex: {data.hex()}")
    if len(data) < 2:
        print(f"  PacketId(only) = {data[0] if data else '-'}")
        return
    pid = r.read_int(MAX_PACKETID)
    print(f"  PacketId = {pid}")
    idx = 0
    while r.bits_left() >= 8:  # stop at the trailing pad byte
        idx += 1
        start = r.pos
        is_ack = r.bit()
        if is_ack:
            ack_id = r.read_int(MAX_PACKETID)
            print(f"  [{idx}] ACK  AckPacketId={ack_id}   (then {r.bits_left()} bits: "
                  f"{''.join(str(r.bit()) for _ in range(min(r.bits_left(), 24)))}...)")
            # ack trailing layout not modelled; bail to avoid misparsing
            break
        b_control = r.bit()
        b_open = r.bit() if b_control else 0
        b_close = r.bit() if b_control else 0
        b_reliable = r.bit()
        ch_index = r.read_int(MAX_CHANNELS)
        ch_seq = r.read_int(MAX_CHSEQUENCE) if b_reliable else 0
        b_haspkgmap = r.bit()
        resv = r.bits(2)
        data_bits = r.read_int(MAX_BUNCH_DATA_BITS)
        hdr_bits = r.pos - start
        print(f"  [{idx}] BUNCH open={b_open} close={b_close} reliable={b_reliable} "
              f"ch={ch_index} seq={ch_seq} pkgmap={b_haspkgmap} resv={resv:02b} "
              f"dataBits={data_bits} (hdr {hdr_bits} bits)")
        end = r.pos + data_bits
        # control channel: read consecutive FStrings until we hit dataBits
        if ch_index == 0:
            while r.pos < end - 7:
                s = r.read_fstring()
                print(f"        text: {s!r}")
        r.pos = end
    tail = r.bits_left()
    print(f"  (+{tail} trailing bits to byte boundary)")


def main():
    args = sys.argv[1:] or ["../captures/m2-challenge/rx_001.bin"]
    paths = []
    for a in args:
        paths.extend(sorted(glob.glob(a)) or [a])
    for p in paths:
        decode(p)


if __name__ == "__main__":
    main()
