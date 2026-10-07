// Ghidra headless post-script (milestone 4 step 7o(3), refined pass 3): find the
// function that builds UClass::NetFields (+0xDC/+0xE0) and ClassReps
// (+0xD0/+0xD4) together on the SAME base register (the object's `this`), where
// that register is ALSO used elsewhere in the same function with the CPF_Net
// (0x2000) and FUNC_Net (0x40) immediates. Earlier passes (GhidraFindLinkFunc,
// GhidraFindNetFieldsWrite) over-matched: 0xD0-0xE4 are common generic-TArray
// template offsets (the growth template is reused for every TArray<T> in the
// binary, keyed off whatever stack/member offset that instantiation happens to
// use), so a same-register-pair match alone still hits dozens of unrelated
// TArrays. Requiring the SAME register to also touch the flag immediates
// disambiguates: those flags only make sense when the register is a UClass/
// UProperty/UFunction pointer, not an arbitrary array.
//
// Usage:
//   analyzeHeadless <proj_dir> fury -process Fury.exe -noanalysis \
//       -scriptPath research/phase3/re/scripts \
//       -postScript GhidraFindNetFieldsBuilder.java <OUTDIR>
//
//@category Fury
import ghidra.app.script.GhidraScript;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.scalar.Scalar;
import java.io.File;
import java.io.PrintWriter;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

public class GhidraFindNetFieldsBuilder extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outDir = args.length > 0 ? args[0] : "C:/FuryTest/tools/decomp-out";
        new File(outDir).mkdirs();
        PrintWriter pw = new PrintWriter(new File(outDir, "_netfields_builder.txt"));

        FunctionIterator fit = currentProgram.getFunctionManager().getFunctionsNoStubs(true);
        int hits = 0;
        while (fit.hasNext()) {
            Function f = fit.next();
            // per-register: set of offsets touched (non-immediate store or any read),
            // and whether the flag immediates appear anywhere in the function at all.
            Map<String, Set<Long>> regOffsets = new HashMap<>();
            boolean hasCpfNet = false, hasFuncNet = false;

            InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
            while (it.hasNext()) {
                Instruction ins = it.next();
                for (int op = 0; op < ins.getNumOperands(); op++) {
                    Object[] objs = ins.getOpObjects(op);
                    String reg = null; Long disp = null;
                    for (Object o : objs) {
                        if (o instanceof Register) {
                            String rn = ((Register) o).getName();
                            if (!rn.equals("ESP") && !rn.equals("EBP")) reg = rn;
                        }
                        if (o instanceof Scalar) {
                            long v = ((Scalar) o).getUnsignedValue() & 0xFFFFFFFFL;
                            if (v == 0x2000L) hasCpfNet = true;
                            if (v == 0x40L) hasFuncNet = true;
                            disp = ((Scalar) o).getSignedValue();
                        }
                    }
                    if (reg != null && disp != null
                        && (disp == 0xD0L || disp == 0xD4L || disp == 0xDCL || disp == 0xE0L)) {
                        regOffsets.computeIfAbsent(reg, k -> new HashSet<>()).add(disp);
                    }
                }
            }
            if (!hasCpfNet || !hasFuncNet) continue;
            for (Map.Entry<String, Set<Long>> e : regOffsets.entrySet()) {
                Set<Long> offs = e.getValue();
                boolean hasReps = offs.contains(0xD0L) || offs.contains(0xD4L);
                boolean hasNet = offs.contains(0xDCL) || offs.contains(0xE0L);
                if (hasReps && hasNet) {
                    hits++;
                    pw.printf("%s @ 0x%X  reg=%s  offsets=%s  size=%d%n",
                        f.getName(), f.getEntryPoint().getOffset(), e.getKey(), offs,
                        f.getBody().getNumAddresses());
                }
            }
        }
        pw.close();
        println("DONE " + hits + " hits -> " + outDir + "/_netfields_builder.txt");
    }
}
