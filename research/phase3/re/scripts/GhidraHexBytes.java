// Ghidra headless post-script: dump raw instruction bytes (hex) alongside the
// disassembly mnemonic for a VA range, for confirming exact bytes at a
// candidate hook site (GhidraListRange.java's listing has no byte column).
//
// Usage:
//   analyzeHeadless <proj_dir> fury -process Fury.exe -noanalysis \
//       -scriptPath research/phase3/re/scripts \
//       -postScript GhidraHexBytes.java "OUTDIR 0xVA_START 0xVA_END"
//
//@category Fury
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import java.io.File;
import java.io.PrintWriter;

public class GhidraHexBytes extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs().length == 1
            ? getScriptArgs()[0].trim().split("\\s+") : getScriptArgs();
        String outDir = args[0];
        new File(outDir).mkdirs();
        long vaStart = Long.decode(args[1].trim()) & 0xFFFFFFFFL;
        long vaEnd = Long.decode(args[2].trim()) & 0xFFFFFFFFL;

        AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();
        Address start = space.getAddress(vaStart);
        Address end = space.getAddress(vaEnd);

        File path = new File(outDir, String.format("hexbytes_%X_%X.txt", vaStart, vaEnd));
        try (PrintWriter pw = new PrintWriter(path)) {
            InstructionIterator it = currentProgram.getListing().getInstructions(start, true);
            while (it.hasNext()) {
                Instruction ins = it.next();
                if (ins.getAddress().compareTo(end) > 0) break;
                byte[] bytes = ins.getBytes();
                StringBuilder hex = new StringBuilder();
                for (byte b : bytes) hex.append(String.format("%02X ", b));
                pw.printf("%s  %-24s %s%n", ins.getAddress(), hex.toString().trim(), ins.toString());
            }
        }
        println("wrote " + path.getName());
    }
}
