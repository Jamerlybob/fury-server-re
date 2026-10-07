// Ghidra headless post-script: dump the raw instruction listing for a set of
// functions (by VA), with inline comments for resolved references -- string
// literals, data labels, and call targets. Complements GhidraCallGraphDump.java
// (which only emits decompiler C) for the cases where the decompiler drops a
// register argument and the literal you need is a `push offset "..."` in the asm.
//
// Ghidra 12.x headless has no bundled Jython, so this is Java.
//
// Usage (reuse the saved analysis):
//   analyzeHeadless C:/FuryTest/tools/ghidra-proj fury -process Fury.exe -noanalysis \
//       -scriptPath research/phase3/re/scripts \
//       -postScript GhidraListing.java "OUTFILE VA[,VA...]"
//
//@category Fury
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.Reference;
import ghidra.util.task.ConsoleTaskMonitor;
import java.io.File;
import java.io.PrintWriter;

public class GhidraListing extends GhidraScript {

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String[] parts = (args.length > 0 ? args[0] : "").trim().split("\\s+");
        String outFile = parts.length > 0 ? parts[0] : "C:/FuryTest/tools/listing.txt";
        String[] vas = (parts.length > 1 ? parts[1] : "").split(",");

        AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();
        FunctionManager fm = currentProgram.getFunctionManager();
        Listing listing = currentProgram.getListing();

        try (PrintWriter pw = new PrintWriter(new File(outFile))) {
            for (String vaStr : vas) {
                vaStr = vaStr.trim();
                if (vaStr.isEmpty()) continue;
                long va = Long.decode(vaStr);
                Address addr = space.getAddress(va);
                Function fn = fm.getFunctionContaining(addr);
                if (fn == null) {
                    pw.printf("== 0x%X : NO FUNCTION ==%n%n", va);
                    continue;
                }
                pw.printf("== %s  entry 0x%X  bytes %d ==%n",
                        fn.getName(), fn.getEntryPoint().getOffset(),
                        fn.getBody().getNumAddresses());

                Instruction ins = listing.getInstructionAt(fn.getEntryPoint());
                while (ins != null && fn.getBody().contains(ins.getAddress())) {
                    StringBuilder line = new StringBuilder();
                    line.append(String.format("%08X  %-40s", ins.getAddress().getOffset(), ins.toString()));

                    // resolve references on this instruction
                    for (Reference ref : ins.getReferencesFrom()) {
                        Address to = ref.getToAddress();
                        if (to == null) continue;
                        String note = null;
                        Function tf = fm.getFunctionAt(to);
                        if (tf != null) {
                            note = "-> " + tf.getName();
                        } else {
                            Data d = listing.getDataAt(to);
                            if (d != null) {
                                Object v = d.getValue();
                                if (v instanceof String) {
                                    note = "\"" + v + "\"";
                                } else {
                                    String rep = d.getDefaultValueRepresentation();
                                    note = "[" + d.getLabel() + "] " + rep;
                                }
                            } else {
                                CodeUnit cu = listing.getCodeUnitAt(to);
                                if (cu != null && cu.getLabel() != null) {
                                    note = "-> " + cu.getLabel();
                                }
                            }
                        }
                        if (note != null) line.append("  ; ").append(note);
                    }
                    // end-of-line / pre comments Ghidra already has
                    String cmt = ins.getComment(CodeUnit.EOL_COMMENT);
                    if (cmt != null) line.append("   ;; ").append(cmt);

                    pw.println(line.toString());
                    ins = ins.getNext();
                }
                pw.println();
            }
        }
        println("DONE -> " + outFile);
    }
}
