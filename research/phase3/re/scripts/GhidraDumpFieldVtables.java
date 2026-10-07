// Ghidra headless post-script: dump the UField/UStruct/UFunction/UState/UClass/
// UScriptStruct vftables slot-by-slot (offset -> target VA -> name -> size),
// to find the virtual `Link` override for each (milestone 4 step 7o(3): locate
// UClass::Link, the function that builds UClass::NetFields/ClassReps).
//
// Usage:
//   analyzeHeadless <proj_dir> fury -process Fury.exe -noanalysis \
//       -scriptPath research/phase3/re/scripts \
//       -postScript GhidraDumpFieldVtables.java <OUTDIR>
//
//@category Fury
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import java.io.File;
import java.io.PrintWriter;

public class GhidraDumpFieldVtables extends GhidraScript {

    private static final String[] WANT = {
        "UField::vftable", "UStruct::vftable", "UFunction::vftable",
        "UState::vftable", "UClass::vftable", "UScriptStruct::vftable",
    };

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outDir = args.length > 0 ? args[0] : "C:/FuryTest/tools/decomp-out";
        new File(outDir).mkdirs();
        FunctionManager fm = currentProgram.getFunctionManager();
        AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();

        PrintWriter pw = new PrintWriter(new File(outDir, "_field_vtables.txt"));
        SymbolIterator it = currentProgram.getSymbolTable().getAllSymbols(true);
        while (it.hasNext()) {
            Symbol s = it.next();
            String n = s.getName();
            if (n == null) continue;
            String full = s.getParentNamespace() == null ? n
                    : s.getParentNamespace().getName() + "::" + n;
            boolean match = false;
            for (String w : WANT) if (full.equals(w)) { match = true; break; }
            if (!match) continue;

            Address base = s.getAddress();
            pw.printf("%n== %s  @ 0x%X%n", full, base.getOffset());
            for (int i = 0; i < 140; i++) {
                Address slot = base.add(i * 4L);
                long target;
                try {
                    target = currentProgram.getMemory().getInt(slot) & 0xFFFFFFFFL;
                } catch (Exception e) {
                    break;
                }
                if (target < 0x10900000L || target > 0x11400000L) {
                    pw.printf("  +0x%03X  (end, value 0x%X)%n", i * 4, target);
                    break;
                }
                Function f = fm.getFunctionContaining(space.getAddress(target));
                String nm = f == null ? "?" : f.getName();
                long sz = f == null ? 0 : f.getBody().getNumAddresses();
                pw.printf("  +0x%03X  0x%X  %-30s %d%n", i * 4, target, nm, sz);
            }
        }
        pw.close();
        println("DONE -> " + outDir + "/_field_vtables.txt");
    }
}
