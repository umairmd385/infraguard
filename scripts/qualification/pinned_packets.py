#!/usr/bin/env python3
"""Run a test binary in a network namespace and check every packet it causes.

usage: pinned_packets.py EVIDENCE_DIR TEST_BINARY

Must run as root of a fresh network namespace with loopback up, so that lo is
the only way anything can go. Passes only if the collection succeeds and every
captured frame is IPv4 TCP between 127.0.0.1 and the fixture's port.
Exit: 0 passed, 1 failed, 2 could not run.
"""
import os, re, socket, struct, subprocess, sys, time

def main():
    out, binary = sys.argv[1], sys.argv[2]
    links = [n for _, n in socket.if_nameindex()]
    if links != ["lo"]:
        print(f"BLOCKED: not an isolated namespace: {links}")
        return 2
    cap = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    cap.bind(("lo", 0))
    cap.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    cap.settimeout(0.1)
    env = {"PATH": "/usr/bin:/bin", "HOME": "/tmp", "TMPDIR": "/tmp", "INFRAGUARD_QUALIFY": "1"}
    proc = subprocess.Popen([binary, "-test.v", "-test.run=^TestPinnedCollection$"],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
    frames, deadline, quiet = [], time.monotonic() + 120, 0
    while quiet < 10 and time.monotonic() < deadline:
        try:
            frame, addr = cap.recvfrom(1 << 16)
            if addr[2] != socket.PACKET_OUTGOING:  # loopback shows each frame twice
                frames.append((time.time(), frame))
        except TimeoutError:
            quiet = quiet + 1 if proc.poll() is not None else 0
    if proc.poll() is None:
        proc.kill()
    log = proc.communicate()[0].decode(errors="replace")
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "pinned-collection.log"), "w") as f:
        f.write(log)
    with open(os.path.join(out, "pinned-collection.pcap"), "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 1 << 16, 1))
        for at, frame in frames:
            f.write(struct.pack("<IIII", int(at), int(at % 1 * 1e6), len(frame), len(frame)) + frame)
    port = re.search(r"FIXTURE_PORT=(\d+)", log)
    if proc.returncode != 0 or "--- PASS: TestPinnedCollection " not in log or not port:
        print(log)
        print("FAILED: the pinned collection did not pass")
        return 1
    fixture, bad, fixture_bytes = int(port.group(1)), [], 0
    for _, frame in frames:
        ip = frame[14:]
        if frame[12:14] != b"\x08\x00" or ip[9] != 6 or ip[12:16] != ip[16:20] or ip[12:16] != bytes([127, 0, 0, 1]):
            bad.append(frame[:40].hex())
            continue
        ihl = (ip[0] & 15) * 4
        tcp = ip[ihl:struct.unpack("!H", ip[2:4])[0]]
        ports = struct.unpack("!HH", tcp[:4])
        payload = len(tcp) - (tcp[12] >> 4) * 4
        if fixture in ports:
            fixture_bytes += payload
        else:
            bad.append(f"traffic outside the fixture: {ports}")
    if fixture_bytes == 0:
        bad.append("no fixture traffic was captured, so the capture proves nothing")
    for b in bad[:20]:
        print("UNEXPECTED:", b)
    print(f"{len(frames)} frames, {fixture_bytes} payload bytes to the fixture")
    return 1 if bad else 0

sys.exit(main())
