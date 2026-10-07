#!/usr/bin/env python3
"""
extract_strings.py -- filtered string extraction from a PE's data sections.

Phase 3 reconnaissance pass over Fury.exe (build 35256). Stdlib only.

Walks .rdata + .data (configurable), pulls ASCII and UTF-16LE strings of
length >= MIN_LEN, then keeps ONLY those matching the replication-relevant
term list (case-insensitive substring). Emits a TSV:

    file_offset<TAB>va<TAB>encoding<TAB>section<TAB>string

Deliberately does NOT dump every string -- the point of the pass is a
curated catalogue, not a multi-MB dump.

Usage:
    python extract_strings.py <exe> [--sections .rdata,.data] [--min 5]
                              [--out out.tsv] [--all-context]
"""
import re
import sys

from pe_sections import parse_pe, section_of_rva

MIN_LEN = 5

# Case-insensitive substring terms. Kept broad on purpose; the reviewer
# prunes. Ordered roughly by how load-bearing they are for milestone 4.
TERMS = [
    "actorchannel", "uactorchannel", "controlchannel", "uchannel",
    "receivedbunch", "receivedrawbunch", "replicateactor", "replicateproperties",
    "packagemap", "serializeobject", "serializename", "netguid", "netindex",
    "netconnection", "unetconnection", "bunch", "netserialize",
    "replicat",  # catches Replicate / Replication / bReplicateMovement
    "bnetinitial", "bnetdirty", "bnetowner", "remoterole", "role_",
    "btearoff", "channels", "max_channels", "chindex", "chsequence",
    "reliable", "bopen", "bclose", "outbunch", "inbunch", "pendinglevel",
    "tcpnetdriver", "udpnetdriver", "netdriver", "spawnactor", "relevan",
    "dormantactor", "dormant", "propertymap", "classreps", "replist",
    "apperrorf", "overflow", "ackpacket", "nakpacket",
    "prioritizeactors", "getnetpriority", "bandwidth",
    "downloadmanager", "guid", "packageflags", "forcenetupdate",
    "clientadjustposition", "servermove", "playermove", "adjustposition",
    "bskipactorpropertyreplication", "actor is not",
    "unmapped", "no class", "resolve",
    "welcome", "netspeed", "nmt_", "join",
]

# Terms that produce a lot of low-value noise unless we also gate on a
# second replication-ish word appearing in the same string.
NOISY = {"guid", "channels", "reliable", "overflow", "resolve", "join",
         "role_", "dormant", "bandwidth"}
SECOND = re.compile(
    r"(bunch|channel|actor|replicat|net|package|serialize|rpc|bnet|"
    r"remoterole|guid|driver|connection|property|prioriti)", re.I)

# Hard drops -- unrelated subsystems that happen to share a keyword
# (lighting/sound/voip channels, nav-mesh GUIDs, GUI exec thunks, COM GUID
# helpers, XML). Case-insensitive substring.
EXCLUDE = [
    "lightingchannels", "no lighting channels", "acceptslights",
    "voipdownchannels", "voipupchannels", "chatchannels",
    "(%d channels at %d hz)", "number of channels", "%d channels",
    "<channels>", "samepathnodeguid", "shares guid", "nav %s shares",
    "cocreateguid", "stringfromguid2", "getchannelstring",
    "execadjustposition", "execgetabilityguidata", "execlistabilityguidata",
    "gotxt_abi_clientabilityguidata", "abi_clientabilityguidata",
    "gogui",  # GUI exec thunks
    "getplayerreplicationinfo",  # plain accessor thunks, not netcode
    "execareuniquenetidsequal", "execupdateping",
    "</channels>", "kactor", "blockrigidbody",
    "getrelevantlights", "fgetrelevantlights",
]

ASCII_RE = re.compile(rb"[\x20-\x7e]{%d,}" % MIN_LEN)


def extract_ascii(blob, base_off):
    for m in ASCII_RE.finditer(blob):
        yield base_off + m.start(), m.group().decode("latin1")


def extract_utf16(blob, base_off):
    # UTF-16LE: printable ascii char followed by 0x00, repeated.
    i = 0
    n = len(blob)
    while i + 1 < n:
        if 0x20 <= blob[i] <= 0x7E and blob[i + 1] == 0x00:
            j = i
            chars = []
            while j + 1 < n and 0x20 <= blob[j] <= 0x7E and blob[j + 1] == 0x00:
                chars.append(chr(blob[j]))
                j += 2
            if len(chars) >= MIN_LEN:
                yield base_off + i, "".join(chars)
            i = j + 2
        else:
            i += 1


def keep(s):
    low = s.lower()
    for x in EXCLUDE:
        if x in low:
            return False
    hit = None
    for t in TERMS:
        if t in low:
            hit = t
            break
    if hit is None:
        return False
    if hit in NOISY and not SECOND.search(s):
        return False
    # Drop obvious false-positive families.
    if hit == "replicat" and "replicate" in low and "actor" not in low \
       and "properties" not in low and "movement" not in low \
       and "bunch" not in low and "channel" not in low:
        # keep short/interesting ones, drop generic
        if len(s) > 60:
            return False
    return True


def main():
    argv = sys.argv[1:]
    exe = r"C:\FuryTest\build35256\Binaries\Fury.exe"
    sections = [".rdata", ".data"]
    out = None
    i = 0
    positional = []
    while i < len(argv):
        a = argv[i]
        if a == "--sections":
            sections = argv[i + 1].split(",")
            i += 2
        elif a == "--min":
            global MIN_LEN
            MIN_LEN = int(argv[i + 1])
            i += 2
        elif a == "--out":
            out = argv[i + 1]
            i += 2
        elif a.startswith("--"):
            i += 1
        else:
            positional.append(a)
            i += 1
    if positional:
        exe = positional[0]

    pe = parse_pe(exe)
    with open(exe, "rb") as f:
        data = f.read()
    ib = pe["image_base"]

    rows = []
    seen = set()
    for sec in pe["sections"]:
        if sec["name"] not in sections:
            continue
        start = sec["rawptr"]
        end = start + sec["rawsize"]
        blob = data[start:end]
        for off, s in extract_ascii(blob, start):
            if not keep(s):
                continue
            key = (off, s)
            if key in seen:
                continue
            seen.add(key)
            rva = off  # true for .text/.rdata/.data in this image (delta 0),
            # but compute properly anyway:
            rva = sec["vaddr"] + (off - sec["rawptr"])
            rows.append((off, ib + rva, "ascii", sec["name"], s))
        for off, s in extract_utf16(blob, start):
            if not keep(s):
                continue
            key = (off, s)
            if key in seen:
                continue
            seen.add(key)
            rva = sec["vaddr"] + (off - sec["rawptr"])
            rows.append((off, ib + rva, "utf16", sec["name"], s))

    rows.sort()
    lines = ["file_offset\tva\tencoding\tsection\tstring"]
    for off, va, enc, sec, s in rows:
        s_clean = s.replace("\t", "\\t").replace("\r", "").replace("\n", "\\n")
        lines.append("0x%08X\t0x%08X\t%s\t%s\t%s" % (off, va, enc, sec, s_clean))
    text = "\n".join(lines) + "\n"
    if out:
        with open(out, "w", encoding="utf-8") as f:
            f.write(text)
        print("wrote %d rows -> %s" % (len(rows), out))
    else:
        sys.stdout.write(text)
        print("\n# %d rows" % len(rows), file=sys.stderr)


if __name__ == "__main__":
    main()
