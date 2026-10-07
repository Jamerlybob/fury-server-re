"""
Phase 3 -- passive wire sink.

Binds 127.0.0.1:<port> on BOTH TCP and UDP, accepts / receives, logs every byte
it sees (hex + ascii + wall-clock delta), and NEVER replies. Used in step 1 to
observe exactly what an unmodified Fury.exe (build 35256) puts on the wire when
told to connect to an arena server that isn't there.

UE3's "TcpNetDriver" is a misnomer -- the Unreal networking protocol runs over
UDP -- but we watch TCP too so the transport is observed, not assumed.

Usage:  python sink.py --port 7777 --seconds 60 --out out/cap_c1
Writes: <out>.log             human readable
        <out>.bin.NNN         raw payloads, one per datagram / tcp chunk, in order
Pair with tools/run.ps1 to launch the client, and tools/decode_capture.py to
bit-decode the payloads.
"""
import argparse
import socket
import sys
import threading
import time


def hexdump(data: bytes, indent: str = "    ") -> str:
    lines = []
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        hx = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{indent}{off:04x}  {hx:<47}  {asc}")
    return "\n".join(lines)


class Cap:
    def __init__(self, out_prefix):
        self.out_prefix = out_prefix
        self.log = open(out_prefix + ".log", "w", encoding="utf-8", buffering=1)
        self.t0 = time.time()
        self.n = 0
        self.lock = threading.Lock()

    def emit(self, kind, peer, data):
        with self.lock:
            self.n += 1
            idx = self.n
            dt = time.time() - self.t0
        binpath = f"{self.out_prefix}.bin.{idx:03d}"
        with open(binpath, "wb") as f:
            f.write(data)
        block = (
            f"\n[+{dt:8.3f}s] #{idx:03d} {kind} from {peer[0]}:{peer[1]}  "
            f"len={len(data)}  -> {binpath}\n{hexdump(data)}\n"
        )
        self.log.write(block)
        sys.stdout.write(block)
        sys.stdout.flush()

    def note(self, msg):
        line = f"[+{time.time() - self.t0:8.3f}s] -- {msg}\n"
        self.log.write(line)
        sys.stdout.write(line)
        sys.stdout.flush()


def udp_loop(cap, port, stop):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.settimeout(1.0)
    cap.note(f"UDP bound on 127.0.0.1:{port}")
    while not stop.is_set():
        try:
            data, peer = s.recvfrom(65535)
        except socket.timeout:
            continue
        except OSError as e:
            cap.note(f"UDP error: {e}")
            break
        cap.emit("UDP", peer, data)
    s.close()


def tcp_loop(cap, port, stop):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(4)
    s.settimeout(1.0)
    cap.note(f"TCP listening on 127.0.0.1:{port}")
    while not stop.is_set():
        try:
            conn, peer = s.accept()
        except socket.timeout:
            continue
        except OSError as e:
            cap.note(f"TCP accept error: {e}")
            break
        cap.note(f"TCP connection from {peer[0]}:{peer[1]}")
        conn.settimeout(1.0)
        deadline = time.time() + 20
        while not stop.is_set() and time.time() < deadline:
            try:
                data = conn.recv(65535)
            except socket.timeout:
                continue
            except OSError as e:
                cap.note(f"TCP recv error: {e}")
                break
            if not data:
                cap.note(f"TCP peer {peer[0]}:{peer[1]} closed")
                break
            cap.emit("TCP", peer, data)
        conn.close()
    s.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=7777)
    ap.add_argument("--seconds", type=float, default=60.0)
    ap.add_argument("--out", default="out/cap")
    args = ap.parse_args()

    cap = Cap(args.out)
    stop = threading.Event()
    cap.note(f"sink up; capturing for {args.seconds:.0f}s")
    threads = [
        threading.Thread(target=udp_loop, args=(cap, args.port, stop), daemon=True),
        threading.Thread(target=tcp_loop, args=(cap, args.port, stop), daemon=True),
    ]
    for t in threads:
        t.start()
    try:
        time.sleep(args.seconds)
    except KeyboardInterrupt:
        pass
    stop.set()
    for t in threads:
        t.join(timeout=3)
    cap.note(f"done; {cap.n} payload(s) captured")
    cap.log.close()


if __name__ == "__main__":
    main()
