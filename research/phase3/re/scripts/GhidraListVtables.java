// Ghidra headless post-script: list every recovered vftable symbol whose name
// contains any of the given substrings (comma-separated arg), one per line,
// with its address. No decompilation -- just a name/address index so we can
// pick out UStruct/UClass/UFunction/UScriptStruct vftables for the milestone-4
// step 7o(3) UClass::Link search.
//
// Usage:
//   analyzeHeadless <proj_dir> fury -process Fury.exe -noanalysis \
//       -scriptPath research/phase3/re/scripts \
//       -postScript GhidraListVtables.java "OUTDIR SUBSTR1,SUBSTR2,..."
//
//@category Fury
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import java.io.File;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.List;

public class GhidraListVtables extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs().length == 1
            ? getScriptArgs()[0].trim().split("\\s+") : getScriptArgs();
        String outDir = args[0];
        new File(outDir).mkdirs();
        String[] want = args[1].split(",");

        PrintWriter pw = new PrintWriter(new File(outDir, "_vtable_list.txt"));
        SymbolIterator it = currentProgram.getSymbolTable().getAllSymbols(true);
        List<Symbol> hits = new ArrayList<>();
        while (it.hasNext()) {
            Symbol s = it.next();
            String n = s.getName();
            if (n == null || !n.contains("vftable")) continue;
            String full = s.getParentNamespace() == null ? n
                    : s.getParentNamespace().getName() + "::" + n;
            for (String w : want) {
                if (full.contains(w.trim())) { hits.add(s); break; }
            }
        }
        for (Symbol s : hits) {
            String full = s.getParentNamespace() == null ? s.getName()
                    : s.getParentNamespace().getName() + "::" + s.getName();
            pw.printf("%s @ 0x%X%n", full, s.getAddress().getOffset());
        }
        pw.close();
        println("DONE " + hits.size() + " vftable symbols -> " + outDir + "/_vtable_list.txt");
    }
}
