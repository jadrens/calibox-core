"""Exercise the SOCKS listener at a low process-local file descriptor limit on Linux."""
import json
import os
from pathlib import Path
import resource
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack


def limit_fds():
    resource.setrlimit(resource.RLIMIT_NOFILE, (48, 48))


def handshake(sock):
    sock.sendall(bytes([5, 1, 0]))
    assert sock.recv(2, socket.MSG_WAITALL) == bytes([5, 0])


def run(binary):
    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryFile() as log:
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            addr = sock.getsockname()
        config = Path(tmp) / 'test.yaml'
        config.write_text(json.dumps({
            'inbounds': [{'name': 'local', 'type': 'socks5', 'listen': '%s:%d' % addr}],
            'route': ['MATCH,DIRECT'], 'dns': {'enable': False},
        }))
        proc = subprocess.Popen([binary, '-c', config], preexec_fn=limit_fds,
                                env={**os.environ, 'TOKIO_WORKER_THREADS': '2', 'RUST_LOG': 'warn'},
                                stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + 5
            while True:
                if proc.poll() is not None:
                    log.seek(0)
                    raise RuntimeError(log.read().decode()[-400:])
                try:
                    first = socket.create_connection(addr, 2)
                    break
                except ConnectionRefusedError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.02)
            with first:
                handshake(first)
                with ExitStack() as clients:
                    for _ in range(55):
                        clients.enter_context(socket.create_connection(addr, 2))
                    deadline = time.monotonic() + 3
                    while not os.fstat(log.fileno()).st_size and time.monotonic() < deadline:
                        time.sleep(0.02)
                    assert proc.poll() is None
                    assert len(list(Path(f'/proc/{proc.pid}/fd').iterdir())) == 48
                with socket.create_connection(addr, 3) as recovered:
                    handshake(recovered)
                log.seek(0)
                assert b'socket resources exhausted' in log.read()
                print('SOCKS5 recovered after reaching 48 descriptors')
        finally:
            proc.terminate()
            proc.wait(timeout=5)


if __name__ == '__main__':
    run(sys.argv[1] if len(sys.argv) > 1 else 'target/debug/calibox-core')
