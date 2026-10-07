#!/usr/bin/env python3
"""Decode Auran's GOTXT .bin data tables (Fury client build 35256) to TSV.

  python research/phase2/gotxt-decode.py

Reads   GOGame/Content/Export/Client/*.bin          (197 tables, not in git)
        research/decompiled/GOGame/GOTXTAccess_*.uc  (for column names)
Writes  research/data/<TABLE>.tsv                    (163 structural tables, committed)
        research/data/loc/<TABLE>.tsv                (34 localisation blobs, git-ignored)
        research/data/_manifest.md                   (every table: schema, counts, binding)

The GOTXT container format was reverse-engineered 2026-09-08 (Phase 2); see
research/phase2/README.md and research/data/README.md. The per-record native
serialiser is stripped from the shipped script, so this is a clean-room decoder
validated by the fact that all 197 files parse consuming exactly to EOF.

Container layout (little-endian):
  u32 schemaEnd (== 14 + colCount)   u32 dataOffset   u32 keyCount
  u8  keyInfo (index-key width; not needed to read rows)   u8 colCount
  u8[colCount] columnType
  [schemaEnd..dataOffset)  random-access index (key + u32 offset per key) - skipped
  [dataOffset..EOF)        rows, columns concatenated, no padding, read until EOF
                           (composite-key tables have more leaf rows than keyCount)

Column types in use: 01 bool(1)  02 byte(1)  08 int32(4)  0a float(4)
                     0b inline NUL-terminated ANSI    0d inline NUL-terminated UTF-16LE
"""
import csv, difflib, glob, os, re, struct, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CLIENT = os.path.join(ROOT, "GOGame", "Content", "Export", "Client")
DECOMP = os.path.join(ROOT, "research", "decompiled", "GOGame")
OUTDIR = os.path.join(ROOT, "research", "data")

TYPE_NAME = {0x01: "bool", 0x02: "byte", 0x08: "int32", 0x0a: "float",
             0x0b: "str", 0x0d: "wstr"}
FIXED = {0x01: 1, 0x02: 1, 0x08: 4, 0x0a: 4}

# Localisation blobs: pure translated text, kept on disk (like Fansite_Kit/), not
# version-controlled. Everything else is the data model and is committed.
LOC_MONOLITHS = {"ABI_EffectToolTips", "ABI_SimpleAbilityToolTips",
                 "ABI_VerboseAbilityToolTips", "CMN_StringTable"}


def is_loc(table):
    return table.endswith(("_DE", "_FR", "_RU")) or table in LOC_MONOLITHS


# --------------------------------------------------------------------------- #
# container decoder
# --------------------------------------------------------------------------- #
class GotxtError(Exception):
    pass


def parse(buf):
    if len(buf) < 14:
        raise GotxtError(f"file too short ({len(buf)} bytes)")
    schema_end, data_off, key_count = struct.unpack_from("<III", buf, 0)
    key_info, col_count = buf[12], buf[13]
    types = list(buf[14:14 + col_count])
    if len(types) != col_count:
        raise GotxtError("truncated schema")
    if schema_end != 14 + col_count:
        raise GotxtError(f"schemaEnd {schema_end} != {14 + col_count}")
    if data_off > len(buf):
        raise GotxtError(f"dataOffset {data_off} past EOF {len(buf)}")
    bad = [hex(t) for t in types if t not in TYPE_NAME]
    if bad:
        raise GotxtError(f"unknown column type(s) {bad}")

    pos, rows, r = data_off, [], -1
    while pos < len(buf):
        r += 1
        start = pos
        row = []
        for t in types:
            if t in FIXED:
                n = FIXED[t]
                raw = buf[pos:pos + n]
                if len(raw) != n:
                    raise GotxtError(f"row {r}: EOF in {TYPE_NAME[t]}")
                if t == 0x08:
                    row.append(struct.unpack("<i", raw)[0])
                elif t == 0x0a:
                    row.append(repr(struct.unpack("<f", raw)[0]))
                else:
                    row.append(raw[0])
                pos += n
            elif t == 0x0b:
                end = buf.find(b"\x00", pos)
                if end < 0:
                    raise GotxtError(f"row {r}: unterminated ANSI string")
                row.append(buf[pos:end].decode("latin-1"))
                pos = end + 1
            else:  # 0x0d
                end = pos
                while True:
                    nul = buf.find(b"\x00\x00", end)
                    if nul < 0:
                        raise GotxtError(f"row {r}: unterminated wide string")
                    if (nul - pos) % 2 == 0:
                        break
                    end = nul + 1
                row.append(buf[pos:nul].decode("utf-16-le"))
                pos = nul + 2
        if pos == start:
            raise GotxtError(f"row {r}: zero-width row")
        rows.append(row)
    return {"data_off": data_off, "key_count": key_count, "key_info": key_info,
            "types": types, "rows": rows}


# --------------------------------------------------------------------------- #
# column names from the decompiled `struct native GOTXT_*` definitions
# --------------------------------------------------------------------------- #
TMAP = {"int": 0x08, "byte": 0x02, "float": 0x0a, "bool": 0x01, "string": "S"}
STRUCT_RE = re.compile(r"struct\s+native\s+(GOTXT_\w+)\s*\{(.*?)\n\};", re.S)
VAR_RE = re.compile(r"^\s*var(?:\([^)]*\))?\s+((?:\w+\s+)*?)(\w[\w.]*)\s+(\w+);\s*$", re.M)

# tables the decompiled script exposes no typed List<>() struct for -> positional
POSITIONAL = {"AVA_AuthorityLevelDescriptions", "AWA_AbilityTierModifiers",
              "AWA_GameTypeModifiers", "CMN_GameParameters",
              "CMN_LocaleParameters", "CMN_Fonts"}
# sig+semantics are unambiguous but the name is too far for the fuzzy matcher
OVERRIDE = {
    "AVA_Auc_PassiveSearchCategories": "GOTXT_AVA_AuctionPassiveEffect",
    "AVA_Auc_ReactiveSearchCategories": "GOTXT_AVA_AuctionReactiveEffect",
    "AVA_MailSystemSenders": "GOTXT_AVA_MailSenderSystem",
}


def parse_structs():
    out = {}
    for path in glob.glob(os.path.join(DECOMP, "GOTXTAccess*.uc")):
        txt = open(path, encoding="latin-1").read()
        for m in STRUCT_RE.finditer(txt):
            fields = []
            for vm in VAR_RE.finditer(m.group(2)):
                typ, name = vm.group(2), vm.group(3)
                fields.append((name, TMAP.get(typ, "?")))
            while fields and fields[-1][0].upper() == "PADDING":
                fields.pop()
            out[m.group(1)] = fields
    return out


def sig_ok(fields, types):
    if len(fields) != len(types):
        return False
    for (_, sc), ct in zip(fields, types):
        if sc == "S":
            if ct not in (0x0b, 0x0d):
                return False
        elif sc == "?":
            if ct not in (0x08, 0x02):
                return False
        elif sc != ct:
            return False
    return True


def _norm(s):
    return s.lower().replace("_", "").rstrip("s")


def columns_for(table, types, structs):
    positional = [f"c{i}_{TYPE_NAME[t]}" for i, t in enumerate(types)]
    if table in POSITIONAL:
        return positional, "positional (no typed struct in script)"
    if table in OVERRIDE:
        s = OVERRIDE[table]
        if sig_ok(structs[s], types):
            return [n for n, _ in structs[s]], f"struct {s} (override)"
    cands = [s for s, f in structs.items() if sig_ok(f, types)]
    if not cands:
        return positional, "positional (no signature match)"
    tn = _norm(table)
    cands.sort(key=lambda s: difflib.SequenceMatcher(
        None, tn, _norm(s[6:])).ratio(), reverse=True)
    best = cands[0]
    ratio = difflib.SequenceMatcher(None, tn, _norm(best[6:])).ratio()
    if ratio < 0.5:
        return positional, f"positional (weak match, best guess {best} r={ratio:.2f})"
    tag = "struct" if ratio >= 0.72 else "struct (weak name)"
    return [n for n, _ in structs[best]], f"{tag} {best}"


# --------------------------------------------------------------------------- #
def main():
    structs = parse_structs()
    os.makedirs(OUTDIR, exist_ok=True)
    os.makedirs(os.path.join(OUTDIR, "loc"), exist_ok=True)
    man = []
    n_struct = n_pos = 0
    for path in sorted(glob.glob(os.path.join(CLIENT, "*.bin"))):
        table = os.path.basename(path)[:-4]
        buf = open(path, "rb").read()
        try:
            res = parse(buf)
        except GotxtError as e:
            print(f"FAIL {table}: {e}")
            man.append((table, len(buf), "-", "-", "-", f"PARSE FAIL: {e}", []))
            continue
        cols, note = columns_for(table, res["types"], structs)
        n_struct += note.startswith("struct")
        n_pos += note.startswith("positional")
        sub = "loc" if is_loc(table) else ""
        dest = os.path.join(OUTDIR, sub, table + ".tsv")
        with open(dest, "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh, delimiter="\t", lineterminator="\n")
            w.writerow(cols)
            for row in res["rows"]:
                w.writerow(row)
        typestr = "".join(f"{t:02x}" for t in res["types"])
        man.append((table, len(buf), res["key_count"], len(res["rows"]),
                    typestr, note, cols))

    man.sort()
    with open(os.path.join(OUTDIR, "_manifest.md"), "w", encoding="utf-8") as fh:
        fh.write("# GOTXT data tables - extraction manifest\n\n")
        fh.write(f"Generated by `research/phase2/gotxt-decode.py` from the "
                 f"build-35256 client. {len(man)} tables.\n\n")
        fh.write("`loc/` tables (translated text: `*_DE/_FR/_RU` + the four "
                 "English monoliths) are git-ignored; regenerate from a client "
                 "copy.\n\n")
        fh.write("| table | bin bytes | keys | rows | column types | binding |\n")
        fh.write("|---|--:|--:|--:|---|---|\n")
        for t, sz, k, n, ty, note, _ in man:
            loc = " *(loc/)*" if is_loc(t) else ""
            fh.write(f"| {t}{loc} | {sz} | {k} | {n} | `{ty}` | {note} |\n")
        fh.write("\n## Columns per table\n\n")
        for t, sz, k, n, ty, note, cols in man:
            fh.write(f"**{t}** - {', '.join(cols)}\n\n")

    print(f"{len(man)} tables -> {os.path.relpath(OUTDIR, ROOT)}/  "
          f"({n_struct} struct-named, {n_pos} positional)")
    print(f"  {sum(1 for m in man if not is_loc(m[0]))} committed, "
          f"{sum(1 for m in man if is_loc(m[0]))} in loc/ (git-ignored)")


if __name__ == "__main__":
    sys.exit(main())
