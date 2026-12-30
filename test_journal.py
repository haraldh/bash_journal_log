"""Exercise the native journal protocol without writing to the host journal."""
import socket
import subprocess
import tempfile

with tempfile.TemporaryDirectory() as work, socket.socket(
    socket.AF_UNIX, socket.SOCK_DGRAM
) as journal:
    journal.bind(work + "/journal.sock")
    journal.settimeout(2)
    script = """set -e
enable -f "$MODULE" log_open log_err
log_open demo journal
report() {
    log_err "$1"
}
report '100% ready'
"""
    with open(work + "/example.sh", "w") as f:
        f.write(script)
    result = subprocess.run(["bash", "example.sh"], cwd=work, check=True, capture_output=True)
    assert not result.stderr, result.stderr
    packet = journal.recv(8192)
    assert set(packet.splitlines()) == {
        b"PRIORITY=3", b"SYSLOG_FACILITY=3", b"SYSLOG_IDENTIFIER=demo",
        b"CODE_FILE=example.sh", b"CODE_FUNCTION=report", b"CODE_LINE=5",
        b"MESSAGE=100% ready",
    }, packet

    journal.close()
    result = subprocess.run(["bash", "example.sh"], cwd=work, check=True, capture_output=True)
    assert result.stderr == b"100% ready\n", result.stderr
