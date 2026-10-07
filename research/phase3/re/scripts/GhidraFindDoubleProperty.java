// Ghidra headless post-script (m4 7o(11) thread A): find UDoubleProperty's
// vftable by RTTI symbol name, dump every recovered slot (same shape as
// GhidraVtableAndTargets.dumpVtables, filtered to just this one class), then
// decompile whatever sits at +0x134 (NetSerializeItem, per the UProperty
// layout in function-map.md) plus +0x130 (SerializeItem) for comparison
// against UFloatProperty's FUN_10D88AB0.
//
// Usage:
//   analyzeHeadless <proj_dir> fury -process Fury.exe -noanalysis \
//       -scriptPath research/phase3/re/scripts \
//       -postScript GhidraFindDoubleProperty.java <OUTDIR>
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
import java.util.List;

public class GhidraFindDoubleProperty extends GhidraScript {

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outDir = args.length > 0 ? args[0] : "C:/FuryTest/tools/decomp-out";
        new File(outDir).mkdirs();

        FunctionManager fm = currentProgram.getFunctionManager();
        AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();

        List<Symbol> hits = new ArrayList<>();
        SymbolIterator it = currentProgram.getSymbolTable().getAllSymbols(true);
        while (it.hasNext()) {
            Symbol s = it.next();
            String n = s.getName();
            if (n == null || !n.contains("vftable")) continue;
            String full = s.getParentNamespace() == null ? n
                    : s.getParentNamespace().getName() + "::" + n;
            if (full.contains("DoubleProperty")) hits.add(s);
        }

        File vt = new File(outDir, "_doubleproperty_vtable.txt");
        try (PrintWriter pw = new PrintWriter(vt)) {
            if (hits.isEmpty()) {
                pw.println("NO vftable symbol matched *DoubleProperty* -- RTTI did not recover this class.");
            }
            for (Symbol s : hits) {
                String full = s.getParentNamespace() == null ? s.getName()
                        : s.getParentNamespace().getName() + "::" + s.getName();
                Address base = s.getAddress();
                pw.printf("%n== %s  @ 0x%X%n", full, base.getOffset());
                for (int i = 0; i < 0x140; i += 4) {
                    Address slot = base.add(i);
                    long target;
                    try {
                        target = currentProgram.getMemory().getInt(slot) & 0xFFFFFFFFL;
                    } catch (Exception e) {
                        break;
                    }
                    if (target < 0x10900000L || target > 0x11400000L) break;
                    Function f = fm.getFunctionContaining(space.getAddress(target));
                    String nm = f == null ? "?" : f.getName();
                    long sz = f == null ? 0 : f.getBody().getNumAddresses();
                    pw.printf("  +0x%03X  0x%X  %-40s %d%n", i, target, nm, sz);
                }
            }
        }
        println("wrote " + vt.getName() + " (" + hits.size() + " matches)");

        if (hits.isEmpty()) return;

        // Decompile +0x130 (SerializeItem) and +0x134 (NetSerializeItem) for
        // every matched vtable -- covers the case RTTI split base/derived.
        DecompInterface di = new DecompInterface();
        di.openProgram(currentProgram);
        ConsoleTaskMonitor mon = new ConsoleTaskMonitor();
        for (Symbol s : hits) {
            Address base = s.getAddress();
            for (int off : new int[]{0x130, 0x134}) {
                long target;
                try {
                    target = currentProgram.getMemory().getInt(base.add(off)) & 0xFFFFFFFFL;
                } catch (Exception e) {
                    continue;
                }
                Function fn = fm.getFunctionContaining(space.getAddress(target));
                if (fn == null) {
                    println("NO FUNCTION at slot +0x" + Integer.toHexString(off) + " -> 0x" + Long.toHexString(target));
                    continue;
                }
                DecompileResults res = di.decompileFunction(fn, 240, mon);
                if (!res.decompileCompleted()) {
                    println("FAIL " + fn.getName() + ": " + res.getErrorMessage());
                    continue;
                }
                long entry = fn.getEntryPoint().getOffset();
                String name = fn.getName().replace(":", "_").replace("~", "d_");
                File path = new File(outDir, String.format("slot%03X_%s_%X.c", off, name, entry));
                try (PrintWriter pw = new PrintWriter(path)) {
                    pw.printf("// slot +0x%X of %s -> %s  entry 0x%X  bytes %d%n",
                              off, s.getName(), fn.getName(), entry, fn.getBody().getNumAddresses());
                    pw.print(res.getDecompiledFunction().getC());
                }
                println("wrote " + path.getName());
            }
        }
        println("DONE");
    }
}
