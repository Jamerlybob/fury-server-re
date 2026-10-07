// Ghidra headless post-script: m4 CharacterManager audit (2026-09-13, cont.
// again x3). Two questions from STATE.md's "Next action":
//
//   (1) What does native GOStitchedPawn::execIsCharacterManagerEnabled read?
//       Recon (extract_strings.py-style raw scan, done ahead of this script)
//       found an ANSI string cluster at file offset ~0xb5f4ec: a standalone
//       UTF16 "CharacterManager" string immediately followed by
//       "DynamicLodBalancing", "CullDistance", "UseLightEnvironment",
//       "CacheMaxEntries", "CacheTimeLimit", "CacheMemoryLimit",
//       "AsyncLoading", "MaterialQuality", ... -- exactly
//       DefaultGame.ini's [CharacterManager] key order (minus "Enable"/
//       "PreCacheEnable", presumably pooled elsewhere as common substrings).
//       Also five ANSI log strings "CharacterManagerDiskCache::<Method>> ...".
//       This script finds what code references those string VAs.
//
//   (2) What consumes bNeedMeshReload (GOStitchedPawn+0x4D0, BoolProperty
//       mask 0x1) and m_meshComponentNames[9]? We don't have a verified
//       offset for m_meshComponentNames yet, but bNeedMeshReload's offset
//       (0x4D0) and meshComponents[9]'s offset (0x558) were already
//       established live via the same UProperty-offset class-metadata walk
//       used throughout this project (research/phase3/captures/
//       m4-meshparts-probe{,2}/meshparts.txt) -- not a guess, read from the
//       engine's own reflection data. This script scans .text for
//       memory-operand references to displacement 0x4D0 and 0x558 (a
//       register base + that literal offset in the SAME operand, so it's a
//       real "[reg+0x4D0]"-shaped access, not an unrelated immediate) and
//       intersects the two hit-sets: a function referencing both offsets is
//       a strong candidate for native code that walks a GOStitchedPawn.
//
// Usage:
//   analyzeHeadless C:/FuryTest/tools/ghidra-proj fury -process Fury.exe -noanalysis \
//       -scriptPath research/phase3/re/scripts \
//       -postScript GhidraCharManagerAudit.java C:/FuryTest/tools/decomp-cmgr
//
//@category Fury
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.util.task.ConsoleTaskMonitor;
import java.io.File;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

public class GhidraCharManagerAudit extends GhidraScript {

    // {file_offset, label}. ImageBase 0x10900000; VA = 0x10900000 + file_offset
    // for .rdata (RawOffset == RVA there, per fury-exe-sections.md).
    private static final Object[][] STRINGS = {
        {0xb5f4ecL, "CharacterManager (ini section name, UTF16)"},
        {0xb5f4ccL, "PreCacheEnable (UTF16)"},
        {0xb5f4feL, "DynamicLodBalancing (UTF16)"},
        {0xb5f526L, "CullDistance (UTF16)"},
        {0xb5f53cL, "UseLightEnvironment (UTF16)"},
        {0xb5f560L, "CacheMaxEntries (UTF16)"},
        {0xb5f57cL, "CacheTimeLimit (UTF16)"},
        {0xb5f596L, "CacheMemoryLimit (UTF16)"},
        {0xb5f5b6L, "AsyncLoading (UTF16)"},
        {0xb97958L + 34, "CharacterManagerDiskCache::CacheEntry::GetCacheEntryFilepath (ANSI)"},
        {0xb979d0L + 22, "CharacterManagerDiskCache::DeleteCacheEntry (ANSI)"},
        {0xb97a18L + 16, "CharacterManagerDiskCache::LockCacheEntry (ANSI)"},
        {0xb97a54L, "CharacterManagerDiskCache::UnlockCacheEntry null (ANSI)"},
        {0xb97a98L + 7, "CharacterManagerDiskCache::UnlockCacheEntry not-locked (ANSI)"},
        {0xccbed8L + 4, "RTTI .?AVCharacterManagerWorkerThread@@ (mangled type_info name)"},
    };

    private static final long[] FIELD_OFFSETS = {0x4D0L, 0x558L};
    private static final String[] FIELD_LABELS = {"bNeedMeshReload", "meshComponents"};

    private DecompInterface di;
    private ConsoleTaskMonitor mon;
    private FunctionManager fm;
    private Listing listing;
    private ReferenceManager refMgr;
    private Memory mem;
    private AddressSpace space;
    private String outDir;

    private final Set<Long> decompiled = new LinkedHashSet<>();
    private final List<String> index = new ArrayList<>();
    private final Map<Long, Set<String>> reasons = new LinkedHashMap<>();

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        outDir = args.length > 0 ? args[0] : "C:/FuryTest/tools/decomp-cmgr";
        new File(outDir).mkdirs();

        di = new DecompInterface();
        di.openProgram(currentProgram);
        mon = new ConsoleTaskMonitor();
        fm = currentProgram.getFunctionManager();
        listing = currentProgram.getListing();
        refMgr = currentProgram.getReferenceManager();
        mem = currentProgram.getMemory();
        space = currentProgram.getAddressFactory().getDefaultAddressSpace();

        StringBuilder xrefReport = new StringBuilder();
        xrefReport.append("# CharacterManager string xrefs -- Fury.exe build 35256\n\n");

        Set<Long> primary = new LinkedHashSet<>();

        for (Object[] s : STRINGS) {
            long fileOff = (Long) s[0];
            String label = (String) s[1];
            long va = 0x10900000L + fileOff;
            Address addr = space.getAddress(va);

            xrefReport.append("## ").append(label)
                      .append("  file_off 0x").append(Long.toHexString(fileOff))
                      .append("  VA 0x").append(Long.toHexString(va)).append("\n");
            xrefReport.append("bytes: ").append(peekString(addr)).append("\n");

            Set<Long> refFns = new LinkedHashSet<>();

            for (Reference r : refMgr.getReferencesTo(addr)) {
                Address from = r.getFromAddress();
                Function fn = fm.getFunctionContaining(from);
                xrefReport.append("  ref  from 0x").append(Long.toHexString(from.getOffset()))
                          .append("  ").append(r.getReferenceType())
                          .append("  in ").append(fn == null ? "<none>" : fnTag(fn))
                          .append("\n");
                if (fn != null) refFns.add(fn.getEntryPoint().getOffset());
            }

            for (Address from : scanImmediate(va)) {
                Function fn = fm.getFunctionContaining(from);
                boolean known = false;
                for (Reference r : refMgr.getReferencesTo(addr)) {
                    if (r.getFromAddress().equals(from)) { known = true; break; }
                }
                if (known) continue;
                xrefReport.append("  scan from 0x").append(Long.toHexString(from.getOffset()))
                          .append("  in ").append(fn == null ? "<none>" : fnTag(fn))
                          .append("  (not in Ghidra ref index)\n");
                if (fn != null) refFns.add(fn.getEntryPoint().getOffset());
            }

            if (refFns.isEmpty()) {
                xrefReport.append("  (no references found)\n");
            }
            xrefReport.append("\n");

            for (long e : refFns) {
                primary.add(e);
                reasons.computeIfAbsent(e, k -> new LinkedHashSet<>()).add("refs " + label);
            }
        }

        for (long e : new ArrayList<>(primary)) {
            Function fn = fm.getFunctionAt(space.getAddress(e));
            if (fn == null) continue;
            for (Function caller : fn.getCallingFunctions(mon)) {
                long ce = caller.getEntryPoint().getOffset();
                reasons.computeIfAbsent(ce, k -> new LinkedHashSet<>())
                       .add("caller of " + fnTag(fn));
            }
            for (Function callee : fn.getCalledFunctions(mon)) {
                long ce = callee.getEntryPoint().getOffset();
                reasons.computeIfAbsent(ce, k -> new LinkedHashSet<>())
                       .add("callee of " + fnTag(fn));
            }
        }

        // --- field-offset scan: which functions touch GOStitchedPawn+0x4D0 /
        // +0x558 as a [reg+disp] memory operand? ---
        Map<Long, Set<Long>> fnHitsByOffsetIdx = new LinkedHashMap<>();
        for (int i = 0; i < FIELD_OFFSETS.length; i++) fnHitsByOffsetIdx.put((long) i, new LinkedHashSet<>());

        StringBuilder offReport = new StringBuilder();
        offReport.append("# instruction scan: memory operands with displacement 0x4D0 / 0x558\n\n");

        InstructionIterator ii = listing.getInstructions(true);
        while (ii.hasNext()) {
            Instruction insn = ii.next();
            for (int opIdx = 0; opIdx < insn.getNumOperands(); opIdx++) {
                Object[] objs = insn.getOpObjects(opIdx);
                boolean hasReg = false;
                Long scalarVal = null;
                for (Object o : objs) {
                    if (o instanceof Register) hasReg = true;
                    if (o instanceof Scalar) {
                        Scalar sc = (Scalar) o;
                        scalarVal = sc.getUnsignedValue();
                    }
                }
                if (!hasReg || scalarVal == null) continue;
                for (int i = 0; i < FIELD_OFFSETS.length; i++) {
                    if (scalarVal == FIELD_OFFSETS[i]) {
                        Function fn = fm.getFunctionContaining(insn.getAddress());
                        offReport.append(FIELD_LABELS[i]).append(" (0x")
                                 .append(Long.toHexString(FIELD_OFFSETS[i])).append(")  at 0x")
                                 .append(Long.toHexString(insn.getAddress().getOffset()))
                                 .append("  ").append(insn.toString())
                                 .append("  in ").append(fn == null ? "<none>" : fnTag(fn))
                                 .append("\n");
                        if (fn != null) fnHitsByOffsetIdx.get((long) i).add(fn.getEntryPoint().getOffset());
                    }
                }
            }
        }

        Set<Long> both = new TreeSet<>(fnHitsByOffsetIdx.get(0L));
        both.retainAll(fnHitsByOffsetIdx.get(1L));
        offReport.append("\n## functions referencing BOTH 0x4D0 and 0x558:\n");
        for (long e : both) {
            Function fn = fm.getFunctionAt(space.getAddress(e));
            offReport.append("  0x").append(Long.toHexString(e)).append("  ")
                     .append(fn == null ? "?" : fnTag(fn)).append("\n");
            primary.add(e);
            reasons.computeIfAbsent(e, k -> new LinkedHashSet<>())
                   .add("touches both bNeedMeshReload(0x4D0) and meshComponents(0x558)");
        }
        offReport.append("\ntotal functions touching 0x4D0 alone: ")
                 .append(fnHitsByOffsetIdx.get(0L).size())
                 .append("\ntotal functions touching 0x558 alone: ")
                 .append(fnHitsByOffsetIdx.get(1L).size()).append("\n");

        try (PrintWriter pw = new PrintWriter(new File(outDir, "_offsets.md"))) {
            pw.print(offReport.toString());
        }

        List<Long> order = new ArrayList<>(primary);
        List<Long> rest = new ArrayList<>();
        for (long e : reasons.keySet()) if (!primary.contains(e)) rest.add(e);
        rest.sort(null);
        order.addAll(rest);

        for (long e : order) dump(e);

        try (PrintWriter pw = new PrintWriter(new File(outDir, "_xrefs.md"))) {
            pw.print(xrefReport.toString());
        }
        try (PrintWriter pw = new PrintWriter(new File(outDir, "_index.txt"))) {
            pw.println("entry        bytes   file                              why");
            for (String s : index) pw.println(s);
        }
        println("DONE " + index.size() + " functions -> " + outDir);
    }

    private String fnTag(Function fn) {
        return fn.getName() + "@0x" + Long.toHexString(fn.getEntryPoint().getOffset());
    }

    private String peekString(Address addr) {
        try {
            byte[] b = new byte[96];
            mem.getBytes(addr, b);
            StringBuilder ascii = new StringBuilder();
            for (int i = 0; i < 48; i++) {
                int c = b[i] & 0xFF;
                ascii.append(c >= 0x20 && c < 0x7F ? (char) c : '.');
            }
            StringBuilder u16 = new StringBuilder();
            for (int i = 0; i + 1 < 96; i += 2) {
                int c = (b[i] & 0xFF) | ((b[i + 1] & 0xFF) << 8);
                if (c == 0) break;
                u16.append(c >= 0x20 && c < 0x7F ? (char) c : '.');
            }
            return "ascii[" + ascii + "]  utf16le[" + u16 + "]";
        } catch (Exception ex) {
            return "<unreadable: " + ex.getMessage() + ">";
        }
    }

    private List<Address> scanImmediate(long va) {
        List<Address> hits = new ArrayList<>();
        byte[] needle = new byte[] {
            (byte) (va & 0xFF), (byte) ((va >> 8) & 0xFF),
            (byte) ((va >> 16) & 0xFF), (byte) ((va >> 24) & 0xFF)
        };
        for (MemoryBlock blk : mem.getBlocks()) {
            if (!blk.isExecute()) continue;
            try {
                Address a = blk.getStart();
                byte[] buf = new byte[(int) Math.min(0x100000, blk.getSize())];
                long pos = 0, size = blk.getSize();
                while (pos < size) {
                    int n = (int) Math.min(buf.length, size - pos);
                    mem.getBytes(a.add(pos), buf, 0, n);
                    for (int i = 0; i + 4 <= n; i++) {
                        if (buf[i] == needle[0] && buf[i + 1] == needle[1]
                            && buf[i + 2] == needle[2] && buf[i + 3] == needle[3]) {
                            hits.add(a.add(pos + i));
                        }
                    }
                    pos += (n - 3);
                    if (n < buf.length) break;
                }
            } catch (Exception ex) {
                // ignore block read errors
            }
        }
        return hits;
    }

    private void dump(long va) throws Exception {
        if (!decompiled.add(va)) return;
        Function fn = fm.getFunctionContaining(space.getAddress(va));
        if (fn == null) {
            println("NO FUNCTION at 0x" + Long.toHexString(va));
            return;
        }
        DecompileResults res = di.decompileFunction(fn, 180, mon);
        long entry = fn.getEntryPoint().getOffset();
        String name = fn.getName().replace(":", "_").replace("~", "d_");
        File path = new File(outDir, String.format("%s_%X.c", name, entry));
        String why = String.join("; ", reasons.getOrDefault(va,
                                    reasons.getOrDefault(entry, new LinkedHashSet<>())));
        try (PrintWriter pw = new PrintWriter(path)) {
            pw.printf("// %s  entry 0x%X  bytes %d%n", fn.getName(), entry,
                      fn.getBody().getNumAddresses());
            pw.printf("// why: %s%n", why);
            if (res.decompileCompleted()) {
                pw.print(res.getDecompiledFunction().getC());
            } else {
                pw.printf("// DECOMPILE FAILED: %s%n", res.getErrorMessage());
            }
        }
        index.add(String.format("0x%X  %-6d  %-34s  %s", entry,
                                fn.getBody().getNumAddresses(), path.getName(), why));
        println("wrote " + path.getName());
    }
}
