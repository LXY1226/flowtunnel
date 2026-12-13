"""Exercise the real forward --debug CLI against the native loopback fixture."""

import argparse
import base64
import errno
from contextlib import contextmanager
import json
from pathlib import Path
from queue import Empty, Queue
import socket
import subprocess
import tempfile
import threading
import time


HOST = "127.0.0.1"
TIMEOUT = 8


@contextmanager
def running(command):
    lines = Queue()
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, text=True, encoding="utf-8") as process:
        def read_output():
            try:
                for line in process.stdout:
                    lines.put(line)
            finally:
                lines.put(None)

        reader = threading.Thread(target=read_output, daemon=True)
        reader.start()
        try:
            yield lines
        finally:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
            reader.join(timeout=3)


def read_json(lines, prefix="", timeout=TIMEOUT):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        try:
            line = lines.get(timeout=max(0, until - time.monotonic()))
        except Empty:
            break
        if line is None:
            raise RuntimeError("child exited before expected output")
        if line.startswith(prefix):
            return json.loads(line[len(prefix):])
    raise TimeoutError("timed out waiting for child output")


def exercise(lines, local, target):
    ids = {}
    elapsed = -1

    def expect(up, down, active):
        nonlocal elapsed
        until = time.monotonic() + TIMEOUT
        while True:
            try:
                sample = read_json(lines, "FT_STATS ", until - time.monotonic())
            except TimeoutError as error:
                raise AssertionError(f"no sample with up={up}, down={down}, active={list(active)}") from error
            if sample["elapsed_ms"] <= elapsed:
                raise AssertionError("sample clock did not advance")
            elapsed = sample["elapsed_ms"]
            if (sample["up"], sample["down"]) != (up, down) or len(sample["connections"]) != len(active):
                continue
            if {c["transport"] for c in sample["connections"]} != set(active):
                raise AssertionError("unexpected active transports")
            for item in sample["connections"]:
                protocol = item["transport"]
                source, sent, received = active[protocol]
                if (item["source"], item["target"]) != (f"{HOST}:{source}", f"{HOST}:{target}"):
                    raise AssertionError(f"incorrect {protocol} endpoints")
                if (item["up"], item["down"]) != (sent, received):
                    raise AssertionError(f"incorrect {protocol} byte counters")
                if ids.setdefault(protocol, item["id"]) != item["id"]:
                    raise AssertionError(f"unstable {protocol} connection ID")
            if len(set(ids.values())) != len(ids):
                raise AssertionError("distinct flows shared a connection ID")
            return

    expect(0, 0, {})
    address = (HOST, local)
    with socket.create_connection(address, TIMEOUT) as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
        udp.settimeout(TIMEOUT)
        udp.connect(address)
        stream = b"tcp" * 20000
        tcp.sendall(stream)
        total = 0
        for packet in (b"first", b"second" * 300):
            udp.send(packet)
            if udp.recv(65535) != packet:
                raise AssertionError("UDP echo mismatch")
            total += len(packet)
            datagram = (udp.getsockname()[1], total, total)
            # The TCP fixture buffers its entire reply until the client half-closes.
            expect(len(stream) + total, total, {
                "tcp": (tcp.getsockname()[1], len(stream), 0),
                "udp-over-tcp": datagram,
            })
        tcp.shutdown(socket.SHUT_WR)
        with tcp.makefile("rb") as response:
            if response.read(len(stream) + 1) != stream:
                raise AssertionError("TCP echo mismatch")
        both = len(stream) + total
        # Two consecutive samples must retain closed TCP totals without charging idle time.
        for _ in range(2):
            expect(both, both, {"udp-over-tcp": datagram})


def available_port():
    for attempt in range(16):
        with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
            tcp.bind((HOST, 0))
            local = tcp.getsockname()[1]
            try:
                udp.bind((HOST, local))
                return local
            except OSError as error:
                if attempt == 15 or error.errno not in (
                    errno.EADDRINUSE, errno.EACCES, getattr(errno, "WSAEACCES", errno.EACCES)
                ):
                    raise


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--server", type=Path, required=True)
    args = parser.parse_args()
    with running([args.server.resolve(), "serve"]) as server, tempfile.TemporaryDirectory() as directory:
        info = read_json(server)
        key = base64.b64encode(bytes.fromhex(info["key_hex"])).decode("ascii")
        config = Path(directory) / "client.toml"
        config.write_text(f'mode = "client"\nendpoint = "{HOST}:{info["port"]}"\nkey = "{key}"\n', encoding="ascii")
        local = available_port()
        target = info["target"]
        with running([args.exe.resolve(), "forward", config, str(local), str(target), "--debug"]) as client:
            exercise(client, local, target)
    print("Forward debug counters and connection lifecycle passed")


if __name__ == "__main__":
    main()
