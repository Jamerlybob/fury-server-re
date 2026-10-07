// Ghidra headless post-script: find every instruction that uses a given 32-bit
// scalar as an operand, print its function + context, and (optionally) decompile
// the containing functions to an output dir.
//
// Phase 3 milestone 4 step 7k+: locate the FPackageFileSummary reader that writes
// ULinkerLoad+0x74 (= the USES `d0` the client compares). Seed with the UE3
// package tag 0x9E2A83C1 (PACKAGE_FILE_TAG).
//
//   analyzeHeadless C:/FuryTest/tools/ghidra-proj fury -process Fury.exe -noanalysis \
//       -scriptPath research/phase3/re/scripts \
//       -postScript GhidraFindConst.java "OUTDIR 0x9E2A83C1[,0x...]"
//
//@category Fury
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.OperandType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.scalar.Scalar;
import ghidra.util.task.ConsoleTaskMonitor;
import java.io.File;
import java.io.PrintWriter;
import java.util.LinkedHashSet;
import java.util.Set;

public class GhidraFindConst extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs().length == 1
            ? getScriptArgs()[0].trim().split("\s+") : getScriptArgs();
        String outDir = args[0];
        new File(outDir).mkdirs();
        Set<Long> wanted = new LinkedHashSet<>();
        for (String s : args[1].split(",")) wanted.add(Long.decode(s.trim()) & 0xFFFFFFFFL);

        DecompInterface di = new DecompInterface();
        di.openProgram(currentProgram);
        ConsoleTaskMonitor mon = new ConsoleTaskMonitor();
        Set<Function> hitFns = new LinkedHashSet<>();
        PrintWriter idx = new PrintWriter(new File(outDir, "_hits.txt"));

        InstructionIterator it = currentProgram.getListing().getInstructions(true);
        while (it.hasNext()) {
            Instruction ins = it.next();
            for (int op = 0; op < ins.getNumOperands(); op++) {
                Object[] objs = ins.getOpObjects(op);
                for (Object o : objs) {
                    if (o instanceof Scalar) {
                        long v = ((Scalar) o).getUnsignedValue() & 0xFFFFFFFFL;
                        if (wanted.contains(v)) {
                            Function f = getFunctionContaining(ins.getAddress());
                            String fn = f == null ? "(none)" : f.getName() + "@" + f.getEntryPoint();
                            idx.printf("%08X  %s  %s   in %s%n", v, ins.getAddress(), ins, fn);
                            if (f != null) hitFns.add(f);
                        }
                    }
                }
            }
        }
        idx.println();
        idx.println("=== containing functions ===");
        for (Function f : hitFns) {
            idx.println(f.getName() + "  " + f.getEntryPoint());
            try {
                DecompileResults r = di.decompileFunction(f, 60, mon);
                if (r != null && r.decompileCompleted()) {
                    String nm = f.getName().toLowerCase() + "_" + f.getEntryPoint() + ".c";
                    PrintWriter pw = new PrintWriter(new File(outDir, nm));
                    pw.print(r.getDecompiledFunction().getC());
                    pw.close();
                }
            } catch (Exception e) { idx.println("  decompile failed: " + e); }
        }
        idx.close();
        println("GhidraFindConst DONE -> " + outDir + "  (" + hitFns.size() + " functions)");
    }
}
