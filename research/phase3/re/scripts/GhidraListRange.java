// Ghidra headless post-script: print the raw disassembly listing for a function
// (or VA range), for when the decompiler's C rendering needs to be checked
// against the actual instruction (operand width, exact immediate).
//
// Usage:
//   analyzeHeadless <proj_dir> fury -process Fury.exe -noanalysis \
//       -scriptPath research/phase3/re/scripts \
//       -postScript GhidraListRange.java "OUTDIR 0xVA"
//
//@category Fury
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import java.io.File;
import java.io.PrintWriter;

public class GhidraListRange extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs().length == 1
            ? getScriptArgs()[0].trim().split("\\s+") : getScriptArgs();
        String outDir = args[0];
        new File(outDir).mkdirs();
        long va = Long.decode(args[1].trim()) & 0xFFFFFFFFL;

        FunctionManager fm = currentProgram.getFunctionManager();
        AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();
        Function f = fm.getFunctionContaining(space.getAddress(va));
        if (f == null) { println("NO FUNCTION at 0x" + Long.toHexString(va)); return; }

        File path = new File(outDir, String.format("listing_%X.txt", f.getEntryPoint().getOffset()));
        try (PrintWriter pw = new PrintWriter(path)) {
            InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
            while (it.hasNext()) {
                Instruction ins = it.next();
                pw.printf("%s  %s%n", ins.getAddress(), ins.toString());
            }
        }
        println("wrote " + path.getName());
    }
}
