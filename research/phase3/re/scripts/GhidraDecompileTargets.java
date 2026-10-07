// Ghidra headless post-script: decompile the milestone-4 candidate functions.
//
// Ghidra 12.x headless has no bundled Jython, so this is Java (always available).
// Recon (research/phase3/re/replication-candidates.md) located these entry VAs in
// Fury.exe (ImageBase 0x10900000). Decompiles each + one level of callees for the
// top targets, writes <name>_<VA>.c and _index.txt to the output dir.
//
// Usage (analysis already done + saved in the project -> reuse it):
//   analyzeHeadless <proj_dir> fury -process Fury.exe -noanalysis \
//       -scriptPath research/phase3/re/scripts \
//       -postScript GhidraDecompileTargets.java <OUTDIR>
//
//@category Fury
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.util.task.ConsoleTaskMonitor;
import java.io.File;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class GhidraDecompileTargets extends GhidraScript {

    // {entry VA, recurse depth}  depth 1 = also dump direct callees
    private static final long[][] TARGETS = {
        {0x10B3E0F0L, 1}, // UActorChannel::ReplicateActor  - property block writer (#1 #2 #3)
        {0x10970610L, 1}, // UNetConnection::ReceivedPacket - packet demux + ACK history (#5)
        {0x10971AC0L, 1}, // 2nd reader near ReceivedPacket
        {0x10B3B470L, 1}, // UChannel::ReceivedBunch
        {0x10B3FB80L, 1}, // UActorChannel::ReceivedBunch  - acceptance check
        {0x10B3C540L, 0}, // UChannel::SendBunch
        {0x10970F60L, 0}, // UNetConnection::SendRawBunch
        {0x10B3D260L, 0}, // UControlChannel reader
        {0x10B3D660L, 0}, // UControlChannel tick / flush
        {0x10D7E890L, 0}, // UPackageMap::SerializeObject base assert stub
        {0x10D2C4E0L, 1}, // resolve path near PackageResolveFailed (#4)
    };

    private DecompInterface di;
    private ConsoleTaskMonitor mon;
    private FunctionManager fm;
    private AddressSpace space;
    private final Set<Long> seen = new HashSet<>();
    private final List<String> index = new ArrayList<>();
    private String outDir;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        outDir = args.length > 0 ? args[0] : "C:/FuryTest/tools/decomp-out";
        new File(outDir).mkdirs();

        di = new DecompInterface();
        di.openProgram(currentProgram);
        mon = new ConsoleTaskMonitor();
        fm = currentProgram.getFunctionManager();
        space = currentProgram.getAddressFactory().getDefaultAddressSpace();

        for (long[] t : TARGETS) {
            dump(t[0], (int) t[1]);
        }

        try (PrintWriter pw = new PrintWriter(new File(outDir, "_index.txt"))) {
            pw.println("entry       bytes   file");
            for (String s : index) {
                pw.println(s);
            }
        }
        println("DONE " + index.size() + " functions -> " + outDir);
    }

    private void dump(long va, int depth) throws Exception {
        if (!seen.add(va)) {
            return;
        }
        Function fn = fm.getFunctionContaining(space.getAddress(va));
        if (fn == null) {
            println("NO FUNCTION at 0x" + Long.toHexString(va));
            return;
        }
        DecompileResults res = di.decompileFunction(fn, 180, mon);
        if (!res.decompileCompleted()) {
            println("FAIL " + fn.getName() + ": " + res.getErrorMessage());
            return;
        }
        long entry = fn.getEntryPoint().getOffset();
        String name = fn.getName().replace(":", "_").replace("~", "d_");
        File path = new File(outDir, String.format("%s_%X.c", name, entry));
        try (PrintWriter pw = new PrintWriter(path)) {
            pw.printf("// %s  entry 0x%X  bytes %d%n", fn.getName(), entry,
                      fn.getBody().getNumAddresses());
            pw.print(res.getDecompiledFunction().getC());
        }
        index.add(String.format("0x%X  %-6d  %s", entry,
                                fn.getBody().getNumAddresses(), path.getName()));
        println("wrote " + path.getName());
        if (depth > 0) {
            for (Function callee : fn.getCalledFunctions(mon)) {
                dump(callee.getEntryPoint().getOffset(), depth - 1);
            }
        }
    }
}
