"""Account for every message with both an active and a stalled receiver."""
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path

COUNT = 20000
payload = b"".join(b"%d\n" % i for i in range(COUNT))
command = ["bash", "-ec", 'enable -f "$MODULE" log_open log_info; log_open load journal; log_info -']


def exercise(stalled):
    delivered = []
    done = threading.Event()
    with tempfile.TemporaryDirectory() as work, socket.socket(
        socket.AF_UNIX, socket.SOCK_DGRAM
    ) as receiver:
        receiver.bind(work + "/journal.sock")
        receiver.settimeout(0.1)

        def drain():
            while True:
                try:
                    record = receiver.recv(8192)
                except socket.timeout:
                    if done.is_set():
                        return
                    continue
                delivered.append(int(record.split(b"\nMESSAGE=")[1]))

        reader = threading.Thread(target=drain, daemon=True)
        if not stalled:
            reader.start()
        start = time.monotonic()
        try:
            result = subprocess.run(command, cwd=work, input=payload, capture_output=True,
                                    check=True, timeout=30)
        finally:
            elapsed = time.monotonic() - start
            done.set()
            if stalled:
                reader.start()
            reader.join(5)
        assert not reader.is_alive()
        fallback = list(map(int, result.stderr.splitlines()))
        assert delivered and sorted(delivered + fallback) == list(range(COUNT))
        if stalled and int(Path("/proc/sys/net/unix/max_dgram_qlen").read_text()) + 1 < COUNT:
            assert fallback
        print(f"stalled={stalled} socket={len(delivered)} stderr={len(fallback)} "
              f"sender={COUNT / elapsed:.0f} records/s")


exercise(False)
exercise(True)
