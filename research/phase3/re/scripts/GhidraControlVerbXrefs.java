// Ghidra headless post-script: map the control-channel text-verb dispatch.
//
// Phase 3 milestone 4 step 7d. We need to know which function(s) reference the
// USES / HAVE format strings in Fury.exe and what connection / pending-level
// state gates reaching them -- to decide whether USES belongs earlier in the
// handshake, on another channel, or whether this arena connection does no
// server-driven package negotiation at all.
//
// Ghidra 12.x headless has no bundled Jython, so this is Java.
//
// Strategy: for each control-verb format-string VA, (1) try Ghidra's own
// reference index, (2) fall back to a raw .text scan for the LE-immediate
// (matches the recon's xref_scan.py). For every referencing function: decompile
// it, its callers (1 level up) and its callees (1 level down). Also dump the
// bytes at each string VA so we can confirm identity + encoding.
//
// Usage (analysis already saved in the project -> reuse it):
//   analyzeHeadless C:/FuryTest/tools/ghidra-proj fury -process Fury.exe -noanalysis \
//       -scriptPath research/phase3/re/scripts \
//       -postScript GhidraControlVerbXrefs.java C:/FuryTest/tools/decomp-7d
//
//@category Fury
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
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
import java.util.TreeMap;

public class GhidraControlVerbXrefs extends GhidraScript {

    // {format-string VA, short label}. VAs from research/phase3/re/wire-format.md
    // section 4 ("The control-channel side of it"). ImageBase 0x10900000.
    private static final Object[][] STRINGS = {
        {0x113F5378L, "HELLO"},
        {0x11394030L, "CHALLENGE"},
        {0x11393FFCL, "UPGRADE"},
        {0x113F575CL, "NETSPEED"},
        {0x113F5774L, "LOGIN"},
        {0x113A7A00L, "USES"},
        {0x113F5444L, "HAVE_VERSIONID"},
        {0x11393E84L, "HAVE_GUID"},
        {0x113A7B48L, "UNLOAD"},
        {0x11393F9CL, "ABORT"},
        {0x113940E0L, "SKIP"},
        {0x113F53C8L, "CRC"},
        {0x11393F54L, "CRCFAILED"},
        {0x11393DECL, "WELCOME_2"},
        {0x11393E14L, "WELCOME_1"},
        {0x11394188L, "JOIN"},
        {0x11394194L, "JOINSPLIT"},
        {0x11394158L, "FAILURE"},
    };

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
    // function entry VA -> set of "why" tags (verb refs, or "caller of X")
    private final Map<Long, Set<String>> reasons = new LinkedHashMap<>();

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        outDir = args.length > 0 ? args[0] : "C:/FuryTest/tools/decomp-7d";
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
        xrefReport.append("# control-verb string xrefs -- Fury.exe build 35256\n\n");

        // direct referencing functions, in string order
        Set<Long> primary = new LinkedHashSet<>();

        for (Object[] s : STRINGS) {
            long va = (Long) s[0];
            String label = (String) s[1];
            Address addr = space.getAddress(va);

            xrefReport.append("## ").append(label)
                      .append("  VA 0x").append(Long.toHexString(va)).append("\n");
            xrefReport.append("bytes: ").append(peekString(addr)).append("\n");

            Set<Long> refFns = new LinkedHashSet<>();

            // (1) Ghidra reference index
            for (Reference r : refMgr.getReferencesTo(addr)) {
                Address from = r.getFromAddress();
                Function fn = fm.getFunctionContaining(from);
                xrefReport.append("  ref  from 0x").append(Long.toHexString(from.getOffset()))
                          .append("  ").append(r.getReferenceType())
                          .append("  in ").append(fn == null ? "<none>" : fnTag(fn))
                          .append("\n");
                if (fn != null) refFns.add(fn.getEntryPoint().getOffset());
            }

            // (2) raw .text immediate scan fallback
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

        // decompile primaries + callers (1 up) + callees (1 down)
        for (long e : primary) {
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

        // stable order: primaries first, then the rest by VA
        List<Long> order = new ArrayList<>(primary);
        List<Long> rest = new ArrayList<>();
        for (long e : reasons.keySet()) if (!primary.contains(e)) rest.add(e);
        rest.sort(null);
        order.addAll(rest);

        for (long e : order) {
            dump(e);
        }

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
        // show up to 48 bytes both as ascii and as utf-16le text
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
                Address end = blk.getEnd();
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
