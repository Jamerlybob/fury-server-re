// Ghidra headless post-script: given a list of data VAs, dump every reference
// to that address (Ghidra's own index; falls back to a raw immediate scan
// over EXECUTE memory blocks the same way GhidraControlVerbXrefs.java does),
// then decompile each referencing function once.
//
// m4 CharacterManager audit (2026-09-13 cont. again x3), step 2: FUN_10e1df20
// (the native CharacterManager config-ini loader) stores PreCacheEnable's
// GConfig->GetBool result at global 0x1162FF10 and never reads the ini's own
// "Enable" key at all. This script finds what else in the binary reads that
// global, since GOStitchedPawn::IsCharacterManagerEnabled() is the leading
// candidate reader.
//
// Usage:
//   analyzeHeadless <proj_dir> fury -process Fury.exe -noanalysis \
//       -scriptPath research/phase3/re/scripts \
//       -postScript GhidraGlobalXrefs.java "OUTDIR VA1,VA2,..."
//
//@category Fury
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.util.task.ConsoleTaskMonitor;
import java.io.File;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

public class GhidraGlobalXrefs extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] rawArgs = getScriptArgs().length == 1
            ? getScriptArgs()[0].trim().split("\\s+") : getScriptArgs();
        String outDir = rawArgs[0];
        new File(outDir).mkdirs();
        String[] vaStrs = rawArgs[1].split(",");
        // optional 3rd arg: function entry VAs to also pull 1-level callers for
        String[] callerSeeds = rawArgs.length > 2 ? rawArgs[2].split(",") : new String[0];

        DecompInterface di = new DecompInterface();
        di.openProgram(currentProgram);
        ConsoleTaskMonitor mon = new ConsoleTaskMonitor();
        FunctionManager fm = currentProgram.getFunctionManager();
        ReferenceManager refMgr = currentProgram.getReferenceManager();
        Memory mem = currentProgram.getMemory();
        AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();

        StringBuilder report = new StringBuilder();
        Set<Long> fns = new LinkedHashSet<>();

        for (String vs : vaStrs) {
            long va = Long.decode(vs.trim());
            Address addr = space.getAddress(va);
            report.append("## VA 0x").append(Long.toHexString(va)).append("\n");

            for (Reference r : refMgr.getReferencesTo(addr)) {
                Address from = r.getFromAddress();
                Function fn = fm.getFunctionContaining(from);
                report.append("  ref  from 0x").append(Long.toHexString(from.getOffset()))
                      .append("  ").append(r.getReferenceType())
                      .append("  in ").append(fn == null ? "<none>" : fnTag(fn)).append("\n");
                if (fn != null) fns.add(fn.getEntryPoint().getOffset());
            }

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
                                Address from = a.add(pos + i);
                                boolean known = false;
                                for (Reference r : refMgr.getReferencesTo(addr)) {
                                    if (r.getFromAddress().equals(from)) { known = true; break; }
                                }
                                if (known) continue;
                                Function fn = fm.getFunctionContaining(from);
                                report.append("  scan from 0x").append(Long.toHexString(from.getOffset()))
                                      .append("  in ").append(fn == null ? "<none>" : fnTag(fn))
                                      .append("  (not in Ghidra ref index)\n");
                                if (fn != null) fns.add(fn.getEntryPoint().getOffset());
                            }
                        }
                        pos += (n - 3);
                        if (n < buf.length) break;
                    }
                } catch (Exception ex) { /* ignore */ }
            }
            report.append("\n");
        }

        for (String cs : callerSeeds) {
            if (cs.trim().isEmpty()) continue;
            long va = Long.decode(cs.trim());
            Function seed = fm.getFunctionAt(space.getAddress(va));
            report.append("## callers of ").append(seed == null ? "?" : fnTag(seed))
                  .append("\n");
            if (seed != null) {
                for (Function caller : seed.getCallingFunctions(mon)) {
                    report.append("  caller: ").append(fnTag(caller)).append("\n");
                    fns.add(caller.getEntryPoint().getOffset());
                }
            }
            fns.add(va);
            report.append("\n");
        }

        try (PrintWriter pw = new PrintWriter(new File(outDir, "_global_xrefs.md"))) {
            pw.print(report.toString());
        }

        List<String> index = new ArrayList<>();
        for (long e : fns) {
            Function fn = fm.getFunctionAt(space.getAddress(e));
            if (fn == null) continue;
            DecompileResults res = di.decompileFunction(fn, 180, mon);
            String name = fn.getName().replace(":", "_").replace("~", "d_");
            File path = new File(outDir, String.format("%s_%X.c", name, e));
            try (PrintWriter pw = new PrintWriter(path)) {
                pw.printf("// %s  entry 0x%X  bytes %d%n", fn.getName(), e,
                          fn.getBody().getNumAddresses());
                if (res.decompileCompleted()) {
                    pw.print(res.getDecompiledFunction().getC());
                } else {
                    pw.printf("// DECOMPILE FAILED: %s%n", res.getErrorMessage());
                }
            }
            index.add(path.getName());
            println("wrote " + path.getName());
        }
        println("DONE " + index.size() + " functions -> " + outDir);
    }

    private String fnTag(Function fn) {
        return fn.getName() + "@0x" + Long.toHexString(fn.getEntryPoint().getOffset());
    }
}
