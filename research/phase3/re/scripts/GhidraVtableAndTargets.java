// Ghidra headless post-script (milestone-4 wire-format pass, round 2).
//
// Two jobs:
//   1. Dump the MSVC vftables Ghidra recovered from RTTI for the net classes,
//      slot by slot (offset -> target VA -> function name/size). This is how we
//      reach virtuals that no string xref points at -- above all the real
//      UPackageMapLevel::SerializeObject override (the UPackageMap base is just
//      an appErrorf stub at 0x10D7E890).
//   2. Decompile a second list of entry VAs (+ callees) into the same out dir.
//
// Usage:
//   analyzeHeadless <proj_dir> fury -process Fury.exe -noanalysis \
//       -scriptPath research/phase3/re/scripts \
//       -postScript GhidraVtableAndTargets.java <OUTDIR>
//
//@category Fury
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.util.task.ConsoleTaskMonitor;
import java.io.File;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class GhidraVtableAndTargets extends GhidraScript {

    // Substrings of the vftable symbol names we want dumped.
    private static final String[] VT_WANT = {
        "UPackageMap", "UPackageMapLevel", "UPackageMapSeekFree",
        "UActorChannel", "UControlChannel", "UChannel",
        "UNetConnection", "UTcpNetDriver", "UNetDriver",
        "FInBunch", "FOutBunch", "FBitReader", "FBitWriter", "FArchive",
        "UPendingLevel", "UNetPendingLevel",
        "UProperty", "UByteProperty", "UIntProperty", "UBoolProperty",
        "UFloatProperty", "UObjectProperty", "UClassProperty", "UComponentProperty",
        "UNameProperty", "UStrProperty", "UStructProperty", "UArrayProperty",
        "UInterfaceProperty", "UDelegateProperty",
    };

    // {entry VA, recurse depth}
    private static final long[][] TARGETS = {
        {0x10D7F560L, 0}, // UPackageMap::ObjectToIndex   (vtable +0x134)
        {0x10D7F660L, 0}, // UPackageMap::IndexToObject   (vtable +0x138)
        {0x10D7EE80L, 1}, // UPackageMap +0x120 (Compute / AddNetPackages?)
        {0x10D7EFF0L, 0},
        {0x10D7F0C0L, 0},
        {0x10D7F490L, 0},
        {0x10D7E890L, 0}, // UPackageMap::SerializeName (vtable +0x11C)
        {0x10D86A00L, 0}, // UProperty::NetSerializeItem (base; also UName/UStr)
        {0x10D86DC0L, 0}, // UByteProperty::NetSerializeItem
        {0x10D873C0L, 0}, // UIntProperty::NetSerializeItem
        {0x10D88710L, 0}, // UBoolProperty::NetSerializeItem
        {0x10D88AB0L, 0}, // UFloatProperty::NetSerializeItem
        {0x10D89410L, 0}, // UObjectProperty::NetSerializeItem
        {0x10D8D5A0L, 0}, // UStructProperty::NetSerializeItem
        {0x10D8C1F0L, 0}, // UArrayProperty::NetSerializeItem
        {0x10D87C60L, 0}, // UDelegateProperty::NetSerializeItem
        {0x10D8AD10L, 0}, // UInterfaceProperty::NetSerializeItem
        {0x1091DF00L, 0}, // ActorChannels lookup
        {0x1096FAE0L, 0},
    };

    private DecompInterface di;
    private ConsoleTaskMonitor mon;
    private FunctionManager fm;
    private AddressSpace space;
    private final Set<Long> seen = new HashSet<>();
    private final List<String> index = new ArrayList<>();
    private String outDir;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        outDir = args.length > 0 ? args[0] : "C:/FuryTest/tools/decomp-out";
        new File(outDir).mkdirs();

        di = new DecompInterface();
        di.openProgram(currentProgram);
        mon = new ConsoleTaskMonitor();
        fm = currentProgram.getFunctionManager();
        space = currentProgram.getAddressFactory().getDefaultAddressSpace();

        dumpVtables();

        for (long[] t : TARGETS) {
            dump(t[0], (int) t[1]);
        }
        try (PrintWriter pw = new PrintWriter(new File(outDir, "_index2.txt"))) {
            pw.println("entry       bytes   file");
            for (String s : index) {
                pw.println(s);
            }
        }
        println("DONE " + index.size() + " functions -> " + outDir);
    }

    private void dumpVtables() throws Exception {
        PrintWriter pw = new PrintWriter(new File(outDir, "_vtables.txt"));
        SymbolIterator it = currentProgram.getSymbolTable().getAllSymbols(true);
        List<Symbol> hits = new ArrayList<>();
        while (it.hasNext()) {
            Symbol s = it.next();
            String n = s.getName();
            if (n == null || !n.contains("vftable")) {
                continue;
            }
            String full = s.getParentNamespace() == null ? n
                    : s.getParentNamespace().getName() + "::" + n;
            for (String w : VT_WANT) {
                if (full.contains(w)) {
                    hits.add(s);
                    break;
                }
            }
        }
        pw.println("# vftables recovered from RTTI (Fury.exe, ImageBase 0x10900000)");
        for (Symbol s : hits) {
            String full = s.getParentNamespace() == null ? s.getName()
                    : s.getParentNamespace().getName() + "::" + s.getName();
            Address base = s.getAddress();
            pw.printf("%n== %s  @ 0x%X%n", full, base.getOffset());
            for (int i = 0; i < 128; i++) {
                Address slot = base.add(i * 4L);
                long target;
                try {
                    target = currentProgram.getMemory().getInt(slot) & 0xFFFFFFFFL;
                } catch (Exception e) {
                    break;
                }
                if (target < 0x10900000L || target > 0x11400000L) {
                    break;
                }
                Function f = fm.getFunctionContaining(space.getAddress(target));
                String nm = f == null ? "?" : f.getName();
                long sz = f == null ? 0 : f.getBody().getNumAddresses();
                pw.printf("  +0x%03X  0x%X  %-40s %d%n", i * 4, target, nm, sz);
            }
        }
        pw.close();
        println("wrote _vtables.txt (" + hits.size() + " vftables)");
    }

    private void dump(long va, int depth) throws Exception {
        if (!seen.add(va)) {
            return;
        }
        Function fn = fm.getFunctionContaining(space.getAddress(va));
        if (fn == null) {
            println("NO FUNCTION at 0x" + Long.toHexString(va));
            return;
        }
        DecompileResults res = di.decompileFunction(fn, 240, mon);
        if (!res.decompileCompleted()) {
            println("FAIL " + fn.getName() + ": " + res.getErrorMessage());
            return;
        }
        long entry = fn.getEntryPoint().getOffset();
        String name = fn.getName().replace(":", "_").replace("~", "d_");
        File path = new File(outDir, String.format("%s_%X.c", name, entry));
        try (PrintWriter pw = new PrintWriter(path)) {
            pw.printf("// %s  entry 0x%X  bytes %d%n", fn.getName(), entry,
                      fn.getBody().getNumAddresses());
            pw.print(res.getDecompiledFunction().getC());
        }
        index.add(String.format("0x%X  %-6d  %s", entry,
                                fn.getBody().getNumAddresses(), path.getName()));
        println("wrote " + path.getName());
        if (depth > 0) {
            for (Function callee : fn.getCalledFunctions(mon)) {
                dump(callee.getEntryPoint().getOffset(), depth - 1);
            }
        }
    }
}
