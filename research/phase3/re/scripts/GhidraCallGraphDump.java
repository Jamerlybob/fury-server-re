// Ghidra headless post-script: decompile a seed set of functions plus their
// callers (N levels up) and callees (1 level down), by VA.
//
// Phase 3 milestone 4 step 7f. The 7e pivot: with no USES sent, how does the
// connecting client seed UPackageMap::PackageList? If it self-seeds from loaded
// packages, does that list carry entries our ScriptPackageSet.DefaultOrder omits
// (native/intrinsic pkgs, the map pkg) that shift every ObjectBase and break the
// flat net-index archetype ref? This pass reads out UPackageMap::Compute and
// everything that feeds PackageList.
//
// Ghidra 12.x headless has no bundled Jython, so this is Java. Generic on
// purpose -- reusable for any future call-graph dump.
//
// Usage (reuse the saved analysis):
//   analyzeHeadless C:/FuryTest/tools/ghidra-proj fury -process Fury.exe -noanalysis \
//       -scriptPath research/phase3/re/scripts \
//       -postScript GhidraCallGraphDump.java "OUTDIR SEEDVA[,SEEDVA...] CALLER_DEPTH"
//
// e.g. ... GhidraCallGraphDump.java "C:/FuryTest/tools/decomp-7f 0x10D7EE80,0x10D7F560,0x10D7F660,0x10D4A170,0x10D49A10,0x10D80040 2"
//
//@category Fury
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.util.task.ConsoleTaskMonitor;
import java.io.File;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class GhidraCallGraphDump extends GhidraScript {

    private DecompInterface di;
    private ConsoleTaskMonitor mon;
    private FunctionManager fm;
    private AddressSpace space;
    private String outDir;

    private final Set<Long> done = new LinkedHashSet<>();
    private final List<String> index = new ArrayList<>();
    private final Map<Long, Set<String>> reasons = new LinkedHashMap<>();

    // do not expand edges through a hub (StaticConstructObject, allocators, ...)
    private static final int MAX_FANOUT = 40;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String[] parts = (args.length > 0 ? args[0] : "").trim().split("\\s+");
        outDir = parts.length > 0 && !parts[0].isEmpty() ? parts[0] : "C:/FuryTest/tools/decomp-7f";
        String seedCsv = parts.length > 1 ? parts[1] : "0x10D7EE80";
        int callerDepth = parts.length > 2 ? Integer.parseInt(parts[2]) : 2;
        new File(outDir).mkdirs();

        di = new DecompInterface();
        di.openProgram(currentProgram);
        mon = new ConsoleTaskMonitor();
        fm = currentProgram.getFunctionManager();
        space = currentProgram.getAddressFactory().getDefaultAddressSpace();

        List<Long> seeds = new ArrayList<>();
        for (String s : seedCsv.split(",")) {
            s = s.trim();
            if (s.isEmpty()) continue;
            long va = Long.parseLong(s.replaceFirst("^0[xX]", ""), 16);
            seeds.add(va);
            reasons.computeIfAbsent(va, k -> new LinkedHashSet<>()).add("SEED");
        }

        // frontier of functions whose callers we still want to walk
        Set<Long> frontier = new LinkedHashSet<>(seeds);
        Set<Long> allCallerLevel = new LinkedHashSet<>(seeds);
        for (int depth = 0; depth < callerDepth; depth++) {
            Set<Long> next = new LinkedHashSet<>();
            for (long e : frontier) {
                Function fn = fm.getFunctionContaining(space.getAddress(e));
                if (fn == null) continue;
                Set<Function> callers = fn.getCallingFunctions(mon);
                if (callers.size() > MAX_FANOUT) {
                    println("skip caller-expand of hub " + fnTag(fn) + " (" + callers.size() + " callers)");
                    continue;
                }
                for (Function caller : callers) {
                    long ce = caller.getEntryPoint().getOffset();
                    reasons.computeIfAbsent(ce, k -> new LinkedHashSet<>())
                           .add("caller(L" + (depth + 1) + ") of " + fnTag(fn));
                    if (allCallerLevel.add(ce)) next.add(ce);
                }
            }
            frontier = next;
        }

        // callees, 1 level down, from every seed + caller-level function
        Set<Long> callees = new LinkedHashSet<>();
        for (long e : allCallerLevel) {
            Function fn = fm.getFunctionContaining(space.getAddress(e));
            if (fn == null) continue;
            Set<Function> cs = fn.getCalledFunctions(mon);
            if (cs.size() > MAX_FANOUT) {
                println("skip callee-expand of hub " + fnTag(fn) + " (" + cs.size() + " callees)");
                continue;
            }
            for (Function callee : cs) {
                long ce = callee.getEntryPoint().getOffset();
                reasons.computeIfAbsent(ce, k -> new LinkedHashSet<>())
                       .add("callee of " + fnTag(fn));
                callees.add(ce);
            }
        }

        List<Long> order = new ArrayList<>();
        order.addAll(seeds);
        for (long e : allCallerLevel) if (!order.contains(e)) order.add(e);
        List<Long> calleeList = new ArrayList<>(callees);
        calleeList.sort(null);
        for (long e : calleeList) if (!order.contains(e)) order.add(e);

        for (long e : order) dump(e);

        try (PrintWriter pw = new PrintWriter(new File(outDir, "_index.txt"))) {
            pw.println("entry        bytes   file                              why");
            for (String s : index) pw.println(s);
        }
        println("DONE " + index.size() + " functions -> " + outDir);
    }

    private String fnTag(Function fn) {
        return fn.getName() + "@0x" + Long.toHexString(fn.getEntryPoint().getOffset());
    }

    private void dump(long va) throws Exception {
        if (!done.add(va)) return;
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
