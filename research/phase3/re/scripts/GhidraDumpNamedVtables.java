// Ghidra headless post-script: dump full vftable slot tables (offset -> VA ->
// function name/size) for any RTTI-recovered vftable symbol whose name
// contains one of the given substrings. Generalises GhidraVtableAndTargets.java's
// dumpVtables() into its own reusable script (that one's VT_WANT list is
// pinned to the 7f-7l net-class pass; this one takes the class list as an arg
// so a later pass doesn't have to keep editing a committed list).
//
// m4 7o(11) thread C: used to find AActor/APlayerController/AController's
// vftables (CallRemoteFunction, GetNetConnection, etc. are virtual on AActor
// per UE3, so a string xref will never find them -- same lesson as
// UPackageMapLevel::SerializeObject in 7f).
//
// Usage:
//   analyzeHeadless <proj_dir> fury -process Fury.exe -noanalysis \
//       -scriptPath research/phase3/re/scripts \
//       -postScript GhidraDumpNamedVtables.java "OUTDIR SUBSTR1,SUBSTR2,..."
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
import java.util.ArrayList;
import java.util.List;

public class GhidraDumpNamedVtables extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs().length == 1
            ? getScriptArgs()[0].trim().split("\\s+") : getScriptArgs();
        String outDir = args[0];
        new File(outDir).mkdirs();
        String[] want = args[1].split(",");

        FunctionManager fm = currentProgram.getFunctionManager();
        AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();

        SymbolIterator it = currentProgram.getSymbolTable().getAllSymbols(true);
        List<Symbol> hits = new ArrayList<>();
        while (it.hasNext()) {
            Symbol s = it.next();
            String n = s.getName();
            if (n == null || !n.contains("vftable") || n.contains("meta_ptr")) continue;
            String full = s.getParentNamespace() == null ? n
                    : s.getParentNamespace().getName() + "::" + n;
            for (String w : want) {
                if (full.contains(w.trim())) { hits.add(s); break; }
            }
        }

        PrintWriter pw = new PrintWriter(new File(outDir, "_named_vtables.txt"));
        pw.println("# vftables recovered from RTTI (Fury.exe, ImageBase 0x10900000)");
        for (Symbol s : hits) {
            String full = s.getParentNamespace() == null ? s.getName()
                    : s.getParentNamespace().getName() + "::" + s.getName();
            Address base = s.getAddress();
            pw.printf("%n== %s  @ 0x%X%n", full, base.getOffset());
            for (int i = 0; i < 160; i++) {
                Address slot = base.add(i * 4L);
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
                pw.printf("  +0x%03X  0x%X  %-40s %d%n", i * 4, target, nm, sz);
            }
        }
        pw.close();
        println("DONE " + hits.size() + " vftables -> " + outDir + "/_named_vtables.txt");
    }
}
