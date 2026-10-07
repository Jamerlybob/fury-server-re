#!/usr/bin/env python3
"""
pe_sections.py -- hand-rolled PE section-table parser (no pefile dependency).

Part of the Phase 3 reconnaissance pass over Fury.exe (build 35256).
Tool constraint: Python stdlib only, no disassembler, no pip installs.

Parses the DOS header -> PE signature -> COFF file header -> optional header
(ImageBase, entry point) -> section table. Prints one row per section with
name / VirtualAddress (RVA) / VirtualSize / PointerToRawData (file offset) /
SizeOfRawData / characteristics, plus the ImageBase and an offset<->VA
conversion cheatsheet.

Usage:
    python pe_sections.py <path-to-exe> [--md]

--md emits the Markdown used for fury-exe-sections.md; default is plain text.
"""
import struct
import sys

IMAGE_SCN = {
    0x00000020: "CODE",
    0x00000040: "IDATA",       # initialized data
    0x00000080: "UDATA",       # uninitialized data (BSS)
    0x02000000: "DISCARDABLE",
    0x10000000: "SHARED",
    0x20000000: "EXECUTE",
    0x40000000: "READ",
    0x80000000: "WRITE",
}


def parse_pe(path):
    with open(path, "rb") as f:
        data = f.read()

    if data[:2] != b"MZ":
        raise ValueError("not an MZ/PE file")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("PE signature not found at e_lfanew=0x%X" % e_lfanew)

    coff = e_lfanew + 4
    (machine, num_sections, timedatestamp, ptr_symtab, num_syms,
     size_opt_hdr, characteristics) = struct.unpack_from("<HHIIIHH", data, coff)

    opt = coff + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    is_pe32_plus = (magic == 0x20B)

    # Offsets within the optional header
    (major_lv, minor_lv) = struct.unpack_from("<BB", data, opt + 2)
    size_of_code = struct.unpack_from("<I", data, opt + 4)[0]
    size_of_init_data = struct.unpack_from("<I", data, opt + 8)[0]
    size_of_uninit_data = struct.unpack_from("<I", data, opt + 12)[0]
    entry_point_rva = struct.unpack_from("<I", data, opt + 16)[0]
    base_of_code = struct.unpack_from("<I", data, opt + 20)[0]
    if is_pe32_plus:
        image_base = struct.unpack_from("<Q", data, opt + 24)[0]
        section_align = struct.unpack_from("<I", data, opt + 32)[0]
        file_align = struct.unpack_from("<I", data, opt + 36)[0]
    else:
        base_of_data = struct.unpack_from("<I", data, opt + 24)[0]
        image_base = struct.unpack_from("<I", data, opt + 28)[0]
        section_align = struct.unpack_from("<I", data, opt + 32)[0]
        file_align = struct.unpack_from("<I", data, opt + 36)[0]

    size_of_image = struct.unpack_from("<I", data, opt + 56)[0]
    size_of_headers = struct.unpack_from("<I", data, opt + 60)[0]

    sec_table = opt + size_opt_hdr
    sections = []
    for i in range(num_sections):
        off = sec_table + i * 40
        raw = data[off:off + 40]
        name = raw[:8].rstrip(b"\x00").decode("latin1", "replace")
        (vsize, vaddr, rawsize, rawptr, preloc, plnum,
         nreloc, nln, chars) = struct.unpack_from("<IIIIIIHHI", raw, 8)
        sections.append(dict(
            name=name, vsize=vsize, vaddr=vaddr, rawsize=rawsize,
            rawptr=rawptr, chars=chars,
        ))

    return dict(
        path=path, machine=machine, is_pe32_plus=is_pe32_plus,
        image_base=image_base, entry_point_rva=entry_point_rva,
        base_of_code=base_of_code, section_align=section_align,
        file_align=file_align, size_of_image=size_of_image,
        size_of_headers=size_of_headers, size_of_code=size_of_code,
        size_of_init_data=size_of_init_data, timedatestamp=timedatestamp,
        linker_ver=(major_lv, minor_lv), num_sections=num_sections,
        sections=sections, file_size=len(data),
    )


def chars_str(chars):
    parts = [v for k, v in IMAGE_SCN.items() if chars & k]
    return "|".join(parts)


def off_to_rva(pe, file_off):
    for s in pe["sections"]:
        if s["rawptr"] <= file_off < s["rawptr"] + s["rawsize"]:
            return s["vaddr"] + (file_off - s["rawptr"])
    return None


def rva_to_off(pe, rva):
    for s in pe["sections"]:
        # use max(vsize, rawsize) window for containment
        span = max(s["vsize"], s["rawsize"])
        if s["vaddr"] <= rva < s["vaddr"] + span:
            delta = rva - s["vaddr"]
            if delta < s["rawsize"]:
                return s["rawptr"] + delta
            return None  # in-memory only (bss tail)
    return None


def section_of_rva(pe, rva):
    for s in pe["sections"]:
        span = max(s["vsize"], s["rawsize"])
        if s["vaddr"] <= rva < s["vaddr"] + span:
            return s["name"]
    return None


def print_text(pe):
    print("File:            %s" % pe["path"])
    print("File size:       %d (0x%X)" % (pe["file_size"], pe["file_size"]))
    print("Machine:         0x%04X (%s)" % (
        pe["machine"],
        {0x14C: "i386", 0x8664: "x64"}.get(pe["machine"], "?")))
    print("PE32+:           %s" % pe["is_pe32_plus"])
    print("Linker version:  %d.%d" % pe["linker_ver"])
    print("TimeDateStamp:   0x%08X" % pe["timedatestamp"])
    print("ImageBase:       0x%08X" % pe["image_base"])
    print("EntryPoint RVA:  0x%08X  (VA 0x%08X)" % (
        pe["entry_point_rva"], pe["image_base"] + pe["entry_point_rva"]))
    print("BaseOfCode RVA:  0x%08X" % pe["base_of_code"])
    print("SectionAlign:    0x%X    FileAlign: 0x%X" % (
        pe["section_align"], pe["file_align"]))
    print("SizeOfImage:     0x%08X" % pe["size_of_image"])
    print("SizeOfHeaders:   0x%08X" % pe["size_of_headers"])
    print()
    hdr = ("%-9s %-11s %-11s %-11s %-11s %-11s  %s" %
           ("name", "RVA", "VirtSize", "RawOffset", "RawSize", "VA", "flags"))
    print(hdr)
    print("-" * len(hdr))
    for s in pe["sections"]:
        va = pe["image_base"] + s["vaddr"]
        print("%-9s 0x%08X  0x%08X  0x%08X  0x%08X  0x%08X  %s" % (
            s["name"], s["vaddr"], s["vsize"], s["rawptr"], s["rawsize"],
            va, chars_str(s["chars"])))
    print()
    print("Cheatsheet:")
    for s in pe["sections"]:
        if s["rawsize"] == 0:
            continue
        va = pe["image_base"] + s["vaddr"]
        print("  %-8s  file_off in [0x%08X, 0x%08X)  ->  add 0x%08X for RVA, "
              "0x%08X for VA" % (
                  s["name"], s["rawptr"], s["rawptr"] + s["rawsize"],
                  s["vaddr"] - s["rawptr"], va - s["rawptr"]))
    print("  VA -> file_off:  file_off = VA - ImageBase - (sec.RVA - sec.RawOffset)")


def print_md(pe):
    ib = pe["image_base"]
    print("## `%s`" % pe["path"].replace("\\", "/").split("/")[-1])
    print()
    print("| field | value |")
    print("|---|---|")
    print("| file size | %d (0x%X) |" % (pe["file_size"], pe["file_size"]))
    print("| machine | 0x%04X (%s) |" % (
        pe["machine"], {0x14C: "i386"}.get(pe["machine"], "?")))
    print("| linker version | %d.%d (MSVC) |" % pe["linker_ver"])
    print("| TimeDateStamp | 0x%08X |" % pe["timedatestamp"])
    print("| **ImageBase** | **0x%08X** |" % ib)
    print("| EntryPoint | RVA 0x%08X / VA 0x%08X |" % (
        pe["entry_point_rva"], ib + pe["entry_point_rva"]))
    print("| SectionAlignment | 0x%X |" % pe["section_align"])
    print("| FileAlignment | 0x%X |" % pe["file_align"])
    print("| SizeOfImage | 0x%08X |" % pe["size_of_image"])
    print()
    print("| section | RVA | VirtSize | RawOffset | RawSize | VA (base+RVA) | flags |")
    print("|---|---|---|---|---|---|---|")
    for s in pe["sections"]:
        va = ib + s["vaddr"]
        print("| `%s` | 0x%08X | 0x%08X | 0x%08X | 0x%08X | 0x%08X | %s |" % (
            s["name"], s["vaddr"], s["vsize"], s["rawptr"], s["rawsize"],
            va, chars_str(s["chars"])))
    print()
    print("### offset <-> VA cheatsheet")
    print()
    print("```")
    for s in pe["sections"]:
        if s["rawsize"] == 0:
            continue
        va = ib + s["vaddr"]
        print("%-8s  file_off in [0x%08X, 0x%08X)" % (
            s["name"], s["rawptr"], s["rawptr"] + s["rawsize"]))
        print("          RVA = file_off + 0x%08X" % (s["vaddr"] - s["rawptr"]))
        print("          VA  = file_off + 0x%08X" % (va - s["rawptr"]))
    print()
    print("VA -> file_off:  file_off = VA - 0x%08X - (sec.RVA - sec.RawOffset)" % ib)
    print("```")


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    as_md = "--md" in sys.argv
    path = args[0] if args else r"C:\FuryTest\build35256\Binaries\Fury.exe"
    pe = parse_pe(path)
    if as_md:
        print_md(pe)
    else:
        print_text(pe)
