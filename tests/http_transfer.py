"""Stream a reproducible HTTP body without changing system TCP settings."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import math
import os
import re
from pathlib import Path
import secrets
import sys
import time
from urllib.parse import urlsplit


MIB = 1024 * 1024
BLOCK = bytes(range(256)) * 512


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def endpoint(address: tuple) -> dict:
    return {"address": address[0], "port": address[1]}


def write_json(path: Path | None, value: dict) -> None:
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def emit(value: dict) -> None:
    print(json.dumps(value), flush=True)


class TransferServer(HTTPServer):
    def __init__(self, bind: str, port: int, size_bytes: int, results: Path | None):
        self.size_bytes = size_bytes
        self.results_path = results
        self.nonce = secrets.token_hex(16)
        self.transfers: list[dict] = []
        super().__init__((bind, port), TransferHandler)

    def record(self, result: dict) -> None:
        self.transfers.append(result)
        write_json(self.results_path, {"nonce": self.nonce, "transfers": self.transfers})
        emit(result)


class TransferHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        self.close_connection = True
        if self.path != "/download":
            self.send_error(404)
            return
        probe_id = self.headers.get("X-FlowTunnel-Probe-ID")
        if probe_id is not None and re.fullmatch(r"[0-9a-fA-F]{32}", probe_id) is None:
            self.send_error(400, "Invalid probe ID")
            return

        started = time.perf_counter()
        result = {
            "role": "server",
            "nonce": self.server.nonce,
            "probe_id": probe_id,
            "http_host": self.headers.get("Host"),
            "started_at_utc": utc_now(),
            "local_endpoint": endpoint(self.connection.getsockname()),
            "remote_endpoint": endpoint(self.connection.getpeername()),
            "size_bytes": self.server.size_bytes,
            "block_bytes": len(BLOCK),
            "served_bytes": 0,
            "success": False,
            "error": None,
        }
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(self.server.size_bytes))
            self.send_header("X-FlowTunnel-Server-Nonce", self.server.nonce)
            if probe_id is not None:
                self.send_header("X-FlowTunnel-Probe-ID", probe_id)
            self.send_header("Connection", "close")
            self.end_headers()
            remaining = self.server.size_bytes
            while remaining:
                chunk = BLOCK[: min(remaining, len(BLOCK))]
                self.wfile.write(chunk)
                result["served_bytes"] += len(chunk)
                remaining -= len(chunk)
            result["success"] = True
        except (OSError, KeyboardInterrupt) as error:
            result["error"] = f"{type(error).__name__}: {error}"
            if isinstance(error, KeyboardInterrupt):
                raise
        finally:
            result["duration_seconds"] = round(time.perf_counter() - started, 6)
            self.server.record(result)

    def log_message(self, format: str, *args) -> None:
        pass


def serve(args: argparse.Namespace) -> int:
    with TransferServer(args.bind, args.port, args.size_mib * MIB, args.results) as server:
        ready = {
            "role": "server_ready",
            "bind": server.server_address[0],
            "port": server.server_address[1],
            "pid": os.getpid(),
            "nonce": server.nonce,
            "size_bytes": server.size_bytes,
            "started_at_utc": utc_now(),
        }
        write_json(args.results, {"nonce": server.nonce, "transfers": []})
        write_json(args.ready_file, ready)
        emit(ready)
        try:
            server.serve_forever(poll_interval=0.1)
        except KeyboardInterrupt:
            emit({"role": "server_stopped", "nonce": server.nonce, "reason": "interrupt"})
    return 0


def download(args: argparse.Namespace) -> int:
    parsed = urlsplit(args.url)
    if parsed.scheme != "http" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("--url must be an HTTP URL with a host and no credentials")
    if parsed.fragment:
        raise ValueError("--url must not contain a fragment")
    connection = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=60)
    probe_id = args.probe_id or secrets.token_hex(16)
    if re.fullmatch(r"[0-9a-fA-F]{32}", probe_id) is None:
        raise ValueError("--probe-id must contain exactly 32 hexadecimal characters")
    response = None
    digest = hashlib.sha256()
    expected_digest = hashlib.sha256()
    remaining = args.expected_mib * MIB
    while remaining:
        chunk = BLOCK[: min(remaining, len(BLOCK))]
        expected_digest.update(chunk)
        remaining -= len(chunk)
    result = {
        "role": "client",
        "url": args.url,
        "started_at_utc": utc_now(),
        "expected_bytes": args.expected_mib * MIB,
        "expected_sha256": expected_digest.hexdigest(),
        "block_bytes": len(BLOCK),
        "read_delay_ms": args.read_delay_ms,
        "probe_id": probe_id,
        "server_nonce": None,
        "http_host": args.http_host or parsed.netloc,
        "local_endpoint": None,
        "remote_endpoint": None,
        "status": None,
        "content_length": None,
        "received_bytes": 0,
        "success": False,
        "error": None,
    }
    started = time.perf_counter()
    try:
        target = parsed.path or "/"
        if parsed.query:
            target += "?" + parsed.query
        connection.request("GET", target, headers={"Connection": "close", "Host": result["http_host"],
                                                   "X-FlowTunnel-Probe-ID": probe_id})
        result["local_endpoint"] = endpoint(connection.sock.getsockname())
        result["remote_endpoint"] = endpoint(connection.sock.getpeername())
        response = connection.getresponse()
        result["status"] = response.status
        result["server_nonce"] = response.headers.get("X-FlowTunnel-Server-Nonce")
        result["response_probe_id"] = response.headers.get("X-FlowTunnel-Probe-ID")
        if response.status != 200:
            raise ValueError(f"HTTP status {response.status}")
        if result["response_probe_id"] != probe_id:
            raise ValueError("server did not echo this connection's probe ID")
        if re.fullmatch(r"[0-9a-fA-F]{32}", result["server_nonce"] or "") is None:
            raise ValueError("server nonce is missing or invalid")
        lengths = response.headers.get_all("Content-Length", [])
        if len(lengths) != 1:
            raise ValueError("response must have exactly one Content-Length header")
        result["content_length"] = int(lengths[0])
        if result["content_length"] != result["expected_bytes"]:
            raise ValueError(
                f"Content-Length {result['content_length']} differs from expected {result['expected_bytes']}"
            )
        while chunk := response.read(len(BLOCK)):
            digest.update(chunk)
            result["received_bytes"] += len(chunk)
            if args.read_delay_ms:
                time.sleep(args.read_delay_ms / 1000)
        if result["received_bytes"] != result["expected_bytes"]:
            raise ValueError(
                f"received {result['received_bytes']} bytes, expected {result['expected_bytes']}"
            )
        if digest.hexdigest() != result["expected_sha256"]:
            raise ValueError("download SHA-256 differs from the reproducible server body")
        result["success"] = True
    except (OSError, ValueError, http.client.HTTPException, KeyboardInterrupt) as error:
        result["error"] = f"{type(error).__name__}: {error}"
    finally:
        duration = time.perf_counter() - started
        if response is not None:
            response.close()
        connection.close()
        result["sha256"] = digest.hexdigest()
        result["duration_seconds"] = round(duration, 6)
        result["throughput_mib_per_second"] = round(result["received_bytes"] / MIB / duration, 6)
        write_json(args.results, result)
        emit(result)
    return 0 if result["success"] else 1


def positive_integer(value: str) -> int:
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def port_number(value: str) -> int:
    number = int(value)
    if not 0 <= number <= 65535:
        raise argparse.ArgumentTypeError("must be between 0 and 65535")
    return number


def read_delay(value: str) -> float:
    number = float(value)
    if not math.isfinite(number) or number < 0:
        raise argparse.ArgumentTypeError("must be a finite nonnegative number")
    return number


def absolute_path(value: str) -> Path:
    path = Path(value)
    if not path.is_absolute():
        raise argparse.ArgumentTypeError("must be an absolute path")
    return path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    server = commands.add_parser("server", help="serve the reproducible download body")
    server.add_argument("--bind", default="127.0.0.1")
    server.add_argument("--port", type=port_number, default=18086)
    server.add_argument("--size-mib", type=positive_integer, default=200)
    server.add_argument("--ready-file", type=absolute_path)
    server.add_argument("--results", type=absolute_path)
    server.set_defaults(run=serve)
    client = commands.add_parser("client", help="download directly, ignoring proxy environment variables")
    client.add_argument("--url", default="http://127.0.0.1:18086/download")
    client.add_argument("--expected-mib", type=positive_integer, default=200)
    client.add_argument("--read-delay-ms", type=read_delay, default=0.0)
    client.add_argument("--http-host", help="HTTP Host header for the tested path")
    client.add_argument("--probe-id", help="32 hexadecimal characters identifying this connection")
    client.add_argument("--results", type=absolute_path)
    client.set_defaults(run=download)
    args = parser.parse_args()
    try:
        return args.run(args)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{type(error).__name__}: {error}\n")


if __name__ == "__main__":
    sys.exit(main())
