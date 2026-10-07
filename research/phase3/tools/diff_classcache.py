"""
m4 7o(7): diff the server's --classcache handle tables against the retail
client's own FClassNetCache, dumped live by processevent-probe.js and saved as
research/phase3/re/client-classcache-35256.txt.

    dotnet exec <dll> --classcache GameReplicationInfo PlayerReplicationInfo \
        GOCombatPlayerController GOCombatAvatar > server.txt
    python diff_classcache.py server.txt

Each file is split into one chain per class (a chain starts at its "-- Actor"
level) and compared handle by handle. Exit 0 only if every handle matches.
"""
import re, sys, pathlib

REPO = pathlib.Path(__file__).resolve().parents[3]
CLIENT = REPO / "research/phase3/re/client-classcache-35256.txt"

def chains(lines, header, row):
    out, cur = [], None
    for ln in lines:
        m = header.match(ln)
        if m:
            if m.group(1) == "Actor":
                cur = {}
                out.append(cur)
            continue
        m = row.match(ln)
        if m and cur is not None:
            cur[int(m.group(1))] = m.group(2)
    return out

client = chains(CLIENT.read_text(encoding="utf-8").splitlines(),
                re.compile(r"^\s+-- (\S+)\s+FieldsBase="),
                re.compile(r"^\s+(\d+)\s+(\S+)\s+\(FieldNetIndex=\1\)"))
server = chains(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace").splitlines(),
                re.compile(r"^\s+-- (\S+) --"),
                re.compile(r"^\s+(\d+)\s+(?:fn )?([^\s\[]+)(?:\[\d+\])?\s+\S+"))  # Name[dim] = static array

bad = 0
if len(client) != len(server):
    print(f"chain count differs: client={len(client)} server={len(server)}")
    bad += 1
for i, (c, s) in enumerate(zip(client, server)):
    diffs = [h for h in sorted(set(c) | set(s)) if c.get(h) != s.get(h)]
    top = c.get(max(c)) if c else "?"
    print(f"chain {i}: {len(c)} client handles, {len(s)} server handles, "
          f"{len(diffs)} mismatch(es)  (last client field: {top})")
    for h in diffs[:10]:
        print(f"    [{h}] client={c.get(h)!r}  server={s.get(h)!r}")
    bad += len(diffs)
print("MATCH" if bad == 0 else f"MISMATCH ({bad})")
sys.exit(0 if bad == 0 else 1)
