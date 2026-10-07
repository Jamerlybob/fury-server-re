// Ghidra headless post-script: read a single vtable slot (DWORD) at BASE+OFFSET
// and report the target function's name/entry VA. Generic complement to
// GhidraDumpFieldVtables.java (which is hardcoded to the UField/UStruct family)
// for one-off slot lookups against any vftable symbol's address.
//
// Usage:
//   analyzeHeadless <proj_dir> fury -process Fury.exe -noanalysis \
//       -scriptPath research/phase3/re/scripts \
//       -postScript GhidraVtableSlot.java "OUTDIR 0xVTABLE_BASE 0xOFFSET"
//
//@category Fury
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.mem.Memory;
import java.io.File;
import java.io.PrintWriter;

public class GhidraVtableSlot extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs().length == 1
            ? getScriptArgs()[0].trim().split("\\s+") : getScriptArgs();
        String outDir = args[0];
        new File(outDir).mkdirs();
        long base = Long.decode(args[1].trim()) & 0xFFFFFFFFL;
        long off = Long.decode(args[2].trim()) & 0xFFFFFFFFL;

        AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();
        Address slotAddr = space.getAddress(base + off);
        Memory mem = currentProgram.getMemory();
        long target = mem.getInt(slotAddr) & 0xFFFFFFFFL;
        Address targetAddr = space.getAddress(target);

        FunctionManager fm = currentProgram.getFunctionManager();
        Function fn = fm.getFunctionContaining(targetAddr);

        File path = new File(outDir, String.format("vtableslot_%X_%X.txt", base, off));
        try (PrintWriter pw = new PrintWriter(path)) {
            pw.printf("slot @ 0x%X -> target 0x%X -> %s%n", slotAddr.getOffset(), target,
                fn == null ? "NO FUNCTION" : (fn.getName() + " entry 0x" + Long.toHexString(fn.getEntryPoint().getOffset())));
        }
        println("wrote " + path.getName());
    }
}
