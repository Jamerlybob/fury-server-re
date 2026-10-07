// Like GhidraDecompileVA.java, but for a VA the auto-analyzer never reached
// (this project runs with -noanalysis, so any code the initial pass skipped
// has no defined Instruction/Function yet -- "NO FUNCTION at 0x..."). Forces
// disassembly + function creation at each given VA first, then decompiles it
// and one level of callees exactly like GhidraDecompileVA.java.
//
// Usage:
//   analyzeHeadless <proj_dir> fury -process Fury.exe -noanalysis \
//       -scriptPath research/phase3/re/scripts \
//       -postScript GhidraDecompileVAForce.java "OUTDIR 0xVA1,0xVA2,... [depth]"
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
import java.util.HashSet;
import java.util.Set;

public class GhidraDecompileVAForce extends GhidraScript {
    private DecompInterface di;
    private ConsoleTaskMonitor mon;
    private FunctionManager fm;
    private AddressSpace space;
    private final Set<Long> seen = new HashSet<>();
    private String outDir;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs().length == 1
            ? getScriptArgs()[0].trim().split("\\s+") : getScriptArgs();
        outDir = args[0];
        new File(outDir).mkdirs();
        int depth = args.length > 2 ? Integer.parseInt(args[2]) : 1;

        di = new DecompInterface();
        di.openProgram(currentProgram);
        mon = new ConsoleTaskMonitor();
        fm = currentProgram.getFunctionManager();
        space = currentProgram.getAddressFactory().getDefaultAddressSpace();

        for (String s : args[1].split(",")) {
            dump(Long.decode(s.trim()) & 0xFFFFFFFFL, depth);
        }
        println("DONE -> " + outDir);
    }

    private void dump(long va, int depth) throws Exception {
        if (!seen.add(va)) return;
        Address addr = space.getAddress(va);
        Function fn = fm.getFunctionContaining(addr);
        if (fn == null) {
            if (getInstructionAt(addr) == null) {
                disassemble(addr);
            }
            fn = createFunction(addr, null);
            if (fn == null) fn = fm.getFunctionContaining(addr);
        }
        if (fn == null) {
            println("STILL NO FUNCTION at 0x" + Long.toHexString(va));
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
            pw.printf("// %s  entry 0x%X  bytes %d%n", fn.getName(), entry, fn.getBody().getNumAddresses());
            pw.print(res.getDecompiledFunction().getC());
        }
        println("wrote " + path.getName());
        if (depth > 0) {
            for (Function callee : fn.getCalledFunctions(mon)) {
                dump(callee.getEntryPoint().getOffset(), depth - 1);
            }
        }
    }
}
