// Ghidra headless post-script: find the exact code that GROWS UClass::NetFields
// (writes both its Data ptr at +0xDC and Count at +0xE0 on the SAME base
// register, within a short instruction window -- the TArray-append shape) and,
// separately, the same shape for ClassReps (+0xD0/+0xD4). Prints matches with
// enough context (function, register, addresses) to hand-inspect. Restricted to
// non-ESP/EBP base registers to skip stack-frame local-variable false positives
// (see GhidraFindLinkFunc.java's note -- the naive co-occurrence scan alone was
// too noisy).
//
// Usage:
//   analyzeHeadless <proj_dir> fury -process Fury.exe -noanalysis \
//       -scriptPath research/phase3/re/scripts \
//       -postScript GhidraFindNetFieldsWrite.java <OUTDIR>
//
//@category Fury
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.scalar.Scalar;
import java.io.File;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.List;

public class GhidraFindNetFieldsWrite extends GhidraScript {

    private static class Hit {
        Address addr; String reg; long disp; boolean srcIsImmediate;
        Hit(Address a, String r, long d, boolean imm) { addr = a; reg = r; disp = d; srcIsImmediate = imm; }
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outDir = args.length > 0 ? args[0] : "C:/FuryTest/tools/decomp-out";
        new File(outDir).mkdirs();
        PrintWriter pw = new PrintWriter(new File(outDir, "_netfields_write.txt"));

        FunctionIterator fit = currentProgram.getFunctionManager().getFunctionsNoStubs(true);
        int pairHits = 0;
        while (fit.hasNext()) {
            Function f = fit.next();
            List<Hit> stores = new ArrayList<>();
            InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
            while (it.hasNext()) {
                Instruction ins = it.next();
                String mn = ins.getMnemonicString();
                if (ins.getNumOperands() < 1) continue;
                // operand 0 = destination; require it be a memory write (MOV/LEA is not a
                // write to memory when it's the dest register; we want STORE shape: dest is
                // memory). Ghidra: a memory operand has both a Register and (usually) a Scalar.
                Object[] objs = ins.getOpObjects(0);
                String reg = null; Long disp = null;
                boolean isMem = ins.getOperandType(0) == ghidra.program.model.lang.OperandType.ADDRESS
                        || ins.getOperandType(0) == (ghidra.program.model.lang.OperandType.ADDRESS | ghidra.program.model.lang.OperandType.DYNAMIC)
                        || (ins.getOperandType(0) & ghidra.program.model.lang.OperandType.DYNAMIC) != 0;
                if (!isMem) continue;
                for (Object o : objs) {
                    if (o instanceof Register) {
                        String rn = ((Register) o).getName();
                        if (!rn.equals("ESP") && !rn.equals("EBP")) reg = rn;
                    }
                    if (o instanceof Scalar) disp = ((Scalar) o).getSignedValue();
                }
                if (reg == null || disp == null) continue;
                if (disp == 0xD0L || disp == 0xD4L || disp == 0xDCL || disp == 0xE0L) {
                    // is the SOURCE (operand 1) a plain immediate? (zero-init constructors
                    // write literal 0 to both Data and Count; a real grow/append writes a
                    // register -- a realloc'd pointer, or Count+1 -- so require at least one
                    // side of the pair to be non-immediate to filter constructors out)
                    boolean srcImm = true;
                    if (ins.getNumOperands() > 1) {
                        for (Object o : ins.getOpObjects(1)) {
                            if (!(o instanceof Scalar)) srcImm = false;
                        }
                    }
                    stores.add(new Hit(ins.getAddress(), reg, disp, srcImm));
                }
            }
            if (stores.size() < 2) continue;
            // look for a same-register {0xDC,0xE0} pair or {0xD0,0xD4} pair within 40 instrs
            for (int i = 0; i < stores.size(); i++) {
                for (int j = i + 1; j < stores.size(); j++) {
                    Hit a = stores.get(i), b = stores.get(j);
                    if (!a.reg.equals(b.reg)) continue;
                    boolean netPair = (a.disp == 0xDCL && b.disp == 0xE0L) || (a.disp == 0xE0L && b.disp == 0xDCL);
                    boolean repPair = (a.disp == 0xD0L && b.disp == 0xD4L) || (a.disp == 0xD4L && b.disp == 0xD0L);
                    if (!netPair && !repPair) continue;
                    if (a.srcIsImmediate && b.srcIsImmediate) continue; // both literal -> zero-init ctor, skip
                    long gap = Math.abs(a.addr.subtract(b.addr));
                    if (gap > 64) continue; // same basic block / tight sequence only
                    pairHits++;
                    pw.printf("%s  %s@%s reg=%s disp1=0x%X @%s(imm=%s) disp2=0x%X @%s(imm=%s) gap=%d%n",
                        netPair ? "NETFIELDS" : "CLASSREPS",
                        f.getName(), f.getEntryPoint(), a.reg,
                        a.disp, a.addr, a.srcIsImmediate, b.disp, b.addr, b.srcIsImmediate, gap);
                }
            }
        }
        pw.close();
        println("DONE " + pairHits + " same-register adjacent pairs -> " + outDir + "/_netfields_write.txt");
    }
}
