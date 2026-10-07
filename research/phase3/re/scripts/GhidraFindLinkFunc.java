// Ghidra headless post-script: locate the UStruct/UClass link-time function that
// builds UClass::NetFields (+0xDC/+0xE0) and UClass::ClassReps (+0xD0/+0xD4).
//
// Phase 3 milestone 4 step 7o(3). Cheap instruction-level pass first (no
// decompilation): find every function that has a memory-operand displacement
// matching one of the candidate TArray-header offsets {0xD0,0xD4,0xD8,0xDC,0xE0,0xE4}
// on ANY operand, record which offsets a function touches, then report only
// functions that touch offsets from BOTH the ClassReps pair (0xD0/0xD4) and the
// NetFields pair (0xDC/0xE0) -- the co-occurrence is much rarer than either alone
// (a plain grep for 0xdc/0xe0 alone hit false positives, e.g. ULinkerLoad::CreateExport).
// For every such function, also note whether it contains the CPF_Net (0x2000) or
// FUNC_Net (0x40) immediate anywhere, and decompile it + one level of callees.
//
// Usage:
//   analyzeHeadless <proj_dir> fury -process Fury.exe -noanalysis \
//       -scriptPath research/phase3/re/scripts \
//       -postScript GhidraFindLinkFunc.java <OUTDIR>
//
//@category Fury
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.scalar.Scalar;
import ghidra.util.task.ConsoleTaskMonitor;
import java.io.File;
import java.io.PrintWriter;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

public class GhidraFindLinkFunc extends GhidraScript {

    private static final long[] REPS_OFFS = {0xD0L, 0xD4L, 0xD8L};
    private static final long[] NETFIELDS_OFFS = {0xDCL, 0xE0L, 0xE4L};
    private static final long CPF_NET = 0x2000L;
    private static final long FUNC_NET = 0x40L;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outDir = args.length > 0 ? args[0] : "C:/FuryTest/tools/decomp-out";
        new File(outDir).mkdirs();

        FunctionManager fm = currentProgram.getFunctionManager();
        AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();

        // function entry -> set of touched offsets (from REPS_OFFS/NETFIELDS_OFFS)
        Map<Function, Set<Long>> touched = new HashMap<>();

        InstructionIterator it = currentProgram.getListing().getInstructions(true);
        while (it.hasNext()) {
            Instruction ins = it.next();
            Function f = getFunctionContaining(ins.getAddress());
            if (f == null) continue;
            for (int op = 0; op < ins.getNumOperands(); op++) {
                Object[] objs = ins.getOpObjects(op);
                boolean hasReg = false;
                Long disp = null;
                for (Object o : objs) {
                    if (o instanceof ghidra.program.model.lang.Register) {
                        String rn = ((ghidra.program.model.lang.Register) o).getName();
                        // exclude stack-frame-relative operands (ESP/EBP local vars are the
                        // dominant source of false positives -- any large-stack-frame function
                        // has MOV [ESP+0xd0]/[EBP-0xd0] style slots that coincidentally match).
                        if (!rn.equals("ESP") && !rn.equals("EBP")) hasReg = true;
                    }
                    if (o instanceof Scalar) disp = ((Scalar) o).getSignedValue();
                }
                if (!hasReg || disp == null) continue;
                for (long v : REPS_OFFS) if (disp == v) touched.computeIfAbsent(f, k -> new TreeSet<>()).add(v);
                for (long v : NETFIELDS_OFFS) if (disp == v) touched.computeIfAbsent(f, k -> new TreeSet<>()).add(v);
            }
        }

        // keep only functions touching at least one REPS offset AND one NETFIELDS offset
        Set<Function> candidates = new LinkedHashSet<>();
        for (Map.Entry<Function, Set<Long>> e : touched.entrySet()) {
            boolean hasReps = false, hasNet = false;
            for (long v : e.getValue()) {
                for (long r : REPS_OFFS) if (v == r) hasReps = true;
                for (long n : NETFIELDS_OFFS) if (v == n) hasNet = true;
            }
            if (hasReps && hasNet) candidates.add(e.getKey());
        }

        PrintWriter idx = new PrintWriter(new File(outDir, "_linkfunc_hits.txt"));
        idx.println("# functions touching BOTH ClassReps{0xD0,0xD4,0xD8} and NetFields{0xDC,0xE0,0xE4} offsets");
        idx.println("entry       size    offsets_touched               has_CPF_NET  has_FUNC_NET  name");

        DecompInterface di = new DecompInterface();
        di.openProgram(currentProgram);
        ConsoleTaskMonitor mon = new ConsoleTaskMonitor();
        Set<Long> dumped = new HashSet<>();

        for (Function f : candidates) {
            // scan this function's instructions again for the flag immediates
            boolean hasCpfNet = false, hasFuncNet = false;
            InstructionIterator fi = currentProgram.getListing().getInstructions(f.getBody(), true);
            while (fi.hasNext()) {
                Instruction ins = fi.next();
                for (int op = 0; op < ins.getNumOperands(); op++) {
                    for (Object o : ins.getOpObjects(op)) {
                        if (o instanceof Scalar) {
                            long v = ((Scalar) o).getUnsignedValue() & 0xFFFFFFFFL;
                            if (v == CPF_NET) hasCpfNet = true;
                            if (v == FUNC_NET) hasFuncNet = true;
                        }
                    }
                }
            }
            idx.printf("0x%X  %-6d  %-28s  %-11s  %-11s  %s%n",
                f.getEntryPoint().getOffset(), f.getBody().getNumAddresses(),
                touched.get(f).toString(), hasCpfNet, hasFuncNet, f.getName());

            // decompile candidate + direct callees
            dumpDecompile(f, di, mon, outDir, dumped, 1);
        }
        idx.close();
        println("DONE " + candidates.size() + " candidate functions -> " + outDir + "/_linkfunc_hits.txt");
    }

    private void dumpDecompile(Function f, DecompInterface di, ConsoleTaskMonitor mon,
                                String outDir, Set<Long> dumped, int depth) throws Exception {
        long entry = f.getEntryPoint().getOffset();
        if (!dumped.add(entry)) return;
        DecompileResults res = di.decompileFunction(f, 240, mon);
        if (!res.decompileCompleted()) {
            println("FAIL " + f.getName() + ": " + res.getErrorMessage());
            return;
        }
        String name = f.getName().replace(":", "_").replace("~", "d_");
        File path = new File(outDir, String.format("%s_%X.c", name, entry));
        try (PrintWriter pw = new PrintWriter(path)) {
            pw.printf("// %s  entry 0x%X  bytes %d%n", f.getName(), entry, f.getBody().getNumAddresses());
            pw.print(res.getDecompiledFunction().getC());
        }
        println("wrote " + path.getName());
        if (depth > 0) {
            for (Function callee : f.getCalledFunctions(mon)) {
                dumpDecompile(callee, di, mon, outDir, dumped, depth - 1);
            }
        }
    }
}
