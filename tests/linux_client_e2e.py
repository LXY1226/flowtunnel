"""Exercise a Linux client against a separately managed Windows server fixture."""

from __future__ import annotations

import argparse
import concurrent.futures
import errno
import http.client
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import threading
import time
import tomllib

import local_e2e


TIMEOUT = 10
UDP_SIZES = (0, 32, 512, 1100, 4096, 32000, 60000)
TUN_NAME = "ft-client"


def command(arguments: list[str], *, input: str | None = None) -> str:
    completed = subprocess.run(arguments, input=input, text=True, capture_output=True, timeout=10)
    if completed.returncode:
        raise RuntimeError(f"{arguments[0]} exited {completed.returncode}: {completed.stderr.strip()}")
    return completed.stdout


def resources(ip: str, iptables: str, virtual_ip: str) -> dict:
    rules = command([iptables, "-w", "2", "-t", "filter", "-S"])
    return {
        "chains": sorted(line.split()[1] for line in rules.splitlines() if line.startswith("-N ")),
        "tun_present": any(link["ifname"] == TUN_NAME for link in json.loads(command([ip, "-j", "link", "show"]))),
        "virtual_routes": json.loads(command([ip, "-j", "route", "show", "exact", f"{virtual_ip}/32"])),
    }


def stop_client(process: subprocess.Popen) -> dict:
    method = "already_exited"
    if process.poll() is None:
        process.send_signal(signal.SIGTERM)
        method = "sigterm"
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            method = "sigkill"
            process.wait(timeout=5)
    return {"pid": process.pid, "method": method, "exit_code": process.returncode,
            "exited": process.poll() is not None,
            "passed": method == "sigterm" and process.returncode == 0}


class FakeTCPTap:
    """Observe one new marked FakeTCP flow without changing packet delivery."""

    def __init__(self, interface: str, local: str, remote: str, port: int):
        self.local, self.remote, self.port = local, remote, port
        # Linux delivers outbound SYNs only to ETH_P_ALL packet taps.
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0003))
        try:
            self.sock.bind((interface, 0))
            self.sock.settimeout(0.1)
        except Exception:
            self.sock.close()
            raise
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.flow: tuple[str, str, int, int] | None = None
        self.records: list[dict] = []
        self.error: str | None = None
        self.thread = threading.Thread(target=self._receive, daemon=True)
        self.thread.start()

    def _receive(self):
        try:
            while not self.stop.is_set():
                try:
                    raw = self.sock.recv(65535)
                except socket.timeout:
                    continue
                if len(raw) < 40 or raw[0] >> 4 != 4 or raw[9] != 6:
                    continue
                ip_size = (raw[0] & 15) * 4
                total = int.from_bytes(raw[2:4], "big")
                if ip_size < 20 or total > len(raw) or total < ip_size + 20 or int.from_bytes(raw[6:8], "big") & 0x3fff:
                    continue
                tcp_size = (raw[ip_size + 12] >> 4) * 4
                if tcp_size < 20 or total < ip_size + tcp_size:
                    continue
                source, destination = struct.unpack_from("!HH", raw, ip_size)
                src, dst = socket.inet_ntoa(raw[12:16]), socket.inet_ntoa(raw[16:20])
                flags = raw[ip_size + 13]
                flow = (src, dst, source, destination)
                reverse = (dst, src, destination, source)
                body = raw[ip_size + tcp_size:total]
                with self.lock:
                    if self.flow is None and (src, dst, destination) == (self.local, self.remote, self.port) and flags & 2:
                        if b"\xfe\x08FT01\x00\x01" in raw[ip_size + 20:ip_size + tcp_size]:
                            self.flow = flow
                    if self.flow is None or self.flow not in (flow, reverse):
                        continue
                    if len(body) >= 24 and not body.startswith((b"GET /", b"HTTP/")):
                        if len(self.records) >= 1024:
                            raise RuntimeError("passive FakeTCP capture exceeded its bounded record buffer")
                        self.records.append({"incoming": reverse == self.flow, "counter": int.from_bytes(body[:8], "big"),
                                             "payload_size": len(body), "tcp_header_size": tcp_size,
                                             "ip_header_size": ip_size, "ip_size": total})
        except Exception as exc:
            if not self.stop.is_set():
                with self.lock:
                    self.error = f"{type(exc).__name__}: {exc}"

    def snapshot(self) -> tuple[tuple[str, str, int, int] | None, list[dict]]:
        with self.lock:
            if self.error:
                raise RuntimeError(self.error)
            return self.flow, list(self.records)

    def close(self):
        self.stop.set()
        self.thread.join(timeout=2)
        self.sock.close()
        if self.thread.is_alive():
            raise RuntimeError("passive FakeTCP capture thread did not exit")


def udp_loss_case(ip: str, endpoint: tuple[str, int], virtual_ip: str, port: int, used_ports: set[int], report: dict):
    nft = shutil.which("nft")
    if nft is None:
        report.update(skipped=True, reason="nft is unavailable; real encrypted-record loss was not exercised")
        return
    remote = socket.gethostbyname(endpoint[0])
    route = json.loads(command([ip, "-j", "route", "get", remote]))[0]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as route_socket:
        route_socket.connect((remote, endpoint[1]))
        local = route_socket.getsockname()[0]
    tap = FakeTCPTap(route["dev"], local, remote, endpoint[1])
    table = "fte2e_" + secrets.token_hex(6)
    owned_table = False
    report["nft_cleanup"] = {"table": table, "created": False, "removed": False}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as conn:
            # Closed application sockets retain their tunnel sessions for two minutes.
            for _ in range(256):
                source_port = secrets.randbelow(32768) + 32768
                if source_port in used_ports:
                    continue
                try:
                    conn.bind(("0.0.0.0", source_port))
                    break
                except OSError as exc:
                    if exc.errno != errno.EADDRINUSE:
                        raise
            else:
                raise RuntimeError("could not reserve a fresh UDP source port for the fault session")
            conn.settimeout(TIMEOUT)
            target = (virtual_ip, port)
            report.update(source_port=conn.getsockname()[1], destination=list(target), datagram_bytes=192)

            def echo(payload: bytes):
                assert conn.sendto(payload, target) == len(payload), "UDP fault send was incomplete"
                actual, address = conn.recvfrom(65535)
                assert address == target and actual == payload, "UDP fault response payload or address mismatch"

            echo(bytes(range(192)))
            # Both peers issue their initial MTU probes on the first 500 ms tick.
            time.sleep(0.8)
            echo(b"w" * 192)
            deadline = time.monotonic() + 2
            while True:
                flow, captured = tap.snapshot()
                incoming = [row for row in captured if row["incoming"]]
                warmups = [row for row in incoming if row["payload_size"] == 192 + 37]
                if flow is not None and len(warmups) >= 2:
                    break
                if time.monotonic() >= deadline:
                    raise TimeoutError("passive capture did not find the new FakeTCP flow and both 229-byte warmup records")
                time.sleep(0.01)
            warmup = warmups[-1]
            assert warmup["tcp_header_size"] == 20 and warmup["ip_header_size"] == 20, "fault requires the observed 20-byte IPv4/TCP headers"
            assert warmup["counter"] == max(row["counter"] for row in incoming), "an encrypted control record followed the warmup"
            dropped_counter = warmup["counter"] + 1
            high, low = dropped_counter >> 32, dropped_counter & 0xffffffff
            src, dst, source, destination = flow
            report.update(fake_tuple=list(flow), warmup_counter=warmup["counter"], dropped_counter=dropped_counter)
            tables = json.loads(command([nft, "-j", "list", "tables"]))["nftables"]
            assert not any(item.get("table", {}).get("name") == table for item in tables), "random nft table already exists"
            rules = (
                f"table ip {table} {{\n chain input {{\n type filter hook input priority -10; policy accept;\n"
                f" ip saddr {dst} ip daddr {src} tcp sport {destination} tcp dport {source} "
                f"tcp doff 5 ip length 269 @th,160,32 {high} @th,192,32 {low} counter drop\n }}\n}}\n"
            )
            owned_table = True
            command([nft, "-f", "-"], input=rules)
            report["nft_cleanup"]["created"] = True
            lost = b"l" * 192
            loss_started = time.monotonic()
            assert conn.sendto(lost, target) == len(lost), "dropped UDP send was incomplete"
            conn.settimeout(0.6)
            try:
                actual, address = conn.recvfrom(65535)
            except socket.timeout:
                pass
            else:
                raise AssertionError(f"the deliberately dropped UDP datagram was delivered: {len(actual)} bytes from {address}")
            conn.settimeout(TIMEOUT)
            echo(b"s" * 192)
            conn.settimeout(1.25)
            try:
                actual, address = conn.recvfrom(65535)
            except socket.timeout:
                pass
            else:
                raise AssertionError(f"an unexpected or retransmitted UDP datagram arrived: {len(actual)} bytes from {address}")
            entries = json.loads(command([nft, "-j", "list", "chain", "ip", table, "input"]))["nftables"]
            counters = [expression["counter"] for item in entries for expression in item.get("rule", {}).get("expr", []) if "counter" in expression]
            assert len(counters) == 1 and counters[0]["packets"] == 1, f"expected exactly one encrypted record drop; nft counters={counters}"
            _, captured = tap.snapshot()
            incoming = [row for row in captured if row["incoming"]]
            losses = [row for row in incoming if row["counter"] == dropped_counter]
            assert len(losses) == 1, f"the dropped encrypted record was transmitted {len(losses)} times"
            assert any(row["counter"] > dropped_counter and row["payload_size"] == 229 for row in incoming), "passive capture did not observe the later encrypted response"
            report.update(sent_datagrams=4, matched_datagrams=3, deliberately_lost_datagrams=1,
                          dropped_record_transmissions=len(losses), drop_packets=counters[0]["packets"],
                          drop_bytes=counters[0]["bytes"], no_retransmission_observation_seconds=round(time.monotonic() - loss_started, 3),
                          captured_records=captured)
    finally:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        try:
            flow, captured = tap.snapshot()
            report.setdefault("fake_tuple", list(flow) if flow is not None else None)
            report["captured_records"] = captured
        except Exception as exc:
            report["capture_error"] = f"{type(exc).__name__}: {exc}"
        try:
            if owned_table:
                tables = json.loads(command([nft, "-j", "list", "tables"]))["nftables"]
                if any(item.get("table", {}).get("name") == table for item in tables):
                    report["nft_cleanup"]["created"] = True
                    command([nft, "delete", "table", "ip", table])
                    tables = json.loads(command([nft, "-j", "list", "tables"]))["nftables"]
                report["nft_cleanup"]["removed"] = not any(item.get("table", {}).get("name") == table for item in tables)
                assert report["nft_cleanup"]["removed"], "owned nft table remained after cleanup"
        finally:
            tap.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path, help="Linux FlowTunnel executable")
    parser.add_argument("--config", required=True, type=Path, help="Existing private client TOML; never modified or deleted")
    parser.add_argument("--results", required=True, type=Path)
    parser.add_argument("--expected-nonce", help="Nonce printed by the separately managed Windows fixture")
    parser.add_argument("--http-port", type=int, default=18082)
    parser.add_argument("--skip-udp-fault", action="store_true", help="Skip scoped nft encrypted-record loss injection")
    args = parser.parse_args()
    exe, config, results = args.exe.resolve(), args.config.resolve(), args.results.resolve()
    results.mkdir(parents=True, exist_ok=True)
    result_path = results / "result.json"
    log_path = results / "client.log"
    started = time.monotonic()
    result: dict = {"success": False, "linux_backend_exercised": False, "udp_fault_exercised": False,
                    "cases": [], "cleanup": [], "unverified": [
                        "Encrypted FakeTCP record reordering is not exercised by this test.",
                        "The fixture exposes one TCP and one UDP destination; multiple destinations are not exercised.",
                    ]}
    process = None
    log = None
    before = None
    owned_chains: list[str] = []

    def interrupt_test(signum, _frame):
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        raise RuntimeError(f"test interrupted by signal {signum}")

    signal.signal(signal.SIGINT, interrupt_test)
    signal.signal(signal.SIGTERM, interrupt_test)

    def case(name: str, action, **details):
        entry = {"name": name, "passed": False, **details}
        result["cases"].append(entry)
        case_started = time.monotonic()
        try:
            action(entry)
            if entry.get("skipped"):
                result["unverified"].append(entry["reason"])
                print(f"SKIP {name}: {entry['reason']}", flush=True)
            else:
                entry["passed"] = True
                print(f"PASS {name}", flush=True)
        except Exception as exc:
            entry["error"] = f"{type(exc).__name__}: {exc}"
            if isinstance(exc, local_e2e.UDPExchangeError):
                entry["udp"] = exc.report
            print(f"FAIL {name}: {entry['error']}", flush=True)
            raise
        finally:
            entry["seconds"] = round(time.monotonic() - case_started, 3)

    try:
        if os.name != "posix" or not hasattr(socket, "AF_PACKET") or os.geteuid() != 0:
            raise PermissionError("Run as root on Linux to exercise TUN, NFQUEUE, and scoped packet capture.")
        if not exe.is_file():
            raise FileNotFoundError(f"Linux executable not found: {exe}")
        ip, iptables = shutil.which("ip"), shutil.which("iptables")
        if ip is None or iptables is None:
            raise FileNotFoundError("ip and iptables are required")
        settings = tomllib.loads(config.read_text(encoding="utf-8"))
        virtual_ip = str(ipaddress.IPv4Address(settings.get("virtual_ip", "10.200.0.1")))
        host, port = settings["endpoint"].rsplit(":", 1)
        endpoint = (host, int(port))
        if settings.get("mode") != "client":
            raise ValueError("the provided configuration must select client mode")
        del settings
        local_e2e.VIRTUAL_IP = virtual_ip
        local_e2e.TIMEOUT = TIMEOUT
        result.update(virtual_ip=virtual_ip, endpoint=[host, endpoint[1]], client_log=str(log_path), udp_sizes=list(UDP_SIZES))
        checked = subprocess.run([str(exe), "check", str(config)], text=True, capture_output=True, timeout=10)
        if checked.returncode:
            raise RuntimeError(f"private client configuration check exited {checked.returncode}")
        before = resources(ip, iptables, virtual_ip)
        result["resources_before"] = before
        if before["tun_present"] or before["virtual_routes"]:
            raise RuntimeError("ft-client or the configured virtual route already exists; the test will not manage preexisting resources")
        log = log_path.open("wb")
        process = subprocess.Popen([str(exe), "run", str(config)], cwd=exe.parent, stdout=log, stderr=subprocess.STDOUT)
        local_e2e.wait_ready(process, log_path)
        running = resources(ip, iptables, virtual_ip)
        new_chains = sorted(set(running["chains"]) - set(before["chains"]))
        owned_chains = [chain for chain in new_chains if chain.startswith("FT") and (chain.endswith(f"_{process.pid}") or f"_{process.pid}_" in chain)]
        result.update(resources_running=running, new_chains=new_chains, owned_chains=owned_chains)
        assert running["tun_present"] and any(route.get("dev") == TUN_NAME for route in running["virtual_routes"]), "ready client did not create its TUN and virtual route"
        assert owned_chains, "ready client did not create a discoverable per-process firewall chain"
        print(f"Client ready pid={process.pid} virtual_ip={virtual_ip}", flush=True)
        fixture: dict = {}

        def health(entry):
            conn = http.client.HTTPConnection(virtual_ip, args.http_port, timeout=TIMEOUT)
            try:
                conn.request("GET", "/health", headers={"Connection": "close"})
                response = conn.getresponse()
                body = response.read(65537)
                assert response.status == 200 and len(body) <= 65536, "fixture health returned an invalid status or oversized response"
                fixture.update(json.loads(body))
                assert fixture.get("server") is True and fixture.get("service") == "FlowTunnel remote fixture", "unexpected host fixture"
                assert isinstance(fixture.get("nonce"), str) and fixture["nonce"], "fixture did not publish its nonce"
                if args.expected_nonce is not None:
                    assert fixture["nonce"] == args.expected_nonce, "Windows fixture nonce mismatch"
                for field in ("tcp_port", "udp_port"):
                    assert type(fixture.get(field)) is int and 1 <= fixture[field] <= 65535, f"invalid fixture {field}"
                entry.update(nonce=fixture["nonce"], nonce_checked=args.expected_nonce is not None, fixture=fixture)
            finally:
                conn.close()

        case("windows_fixture_health", health)
        result["linux_backend_exercised"] = True
        tcp_port, udp_port = fixture["tcp_port"], fixture["udp_port"]

        def large_streams(entry):
            def exchange(index):
                payload = secrets.token_bytes(1024 * 1024)
                stream_started = time.monotonic()
                local_e2e.tcp_exchange(tcp_port, payload)
                return {"index": index, "sent_bytes": len(payload), "matched_bytes": len(payload),
                        "seconds": round(time.monotonic() - stream_started, 3)}
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                jobs = [pool.submit(exchange, index) for index in range(1, 5)]
                entry["streams"] = []
                for job in jobs:
                    entry["streams"].append(job.result(timeout=TIMEOUT * 2 + 5))

        case("tcp_concurrent_large_streams", large_streams, connections=4, bytes_per_connection=1024 * 1024, destinations=1)
        def half_close(entry):
            local_e2e.tcp_exchange(tcp_port, secrets.token_bytes(131071))
            entry.update(sent_bytes=131071, matched_bytes=131071, received_eof=True)

        case("tcp_half_close_response", half_close, expected_bytes=131071, send_shutdown="SHUT_WR")
        case("udp_datagram_sizes", lambda entry: entry.update(udp=local_e2e.udp_exchange(udp_port, UDP_SIZES)))

        def independent_udp(entry):
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                jobs = [pool.submit(local_e2e.udp_exchange, udp_port, (32, 4096, 32000, 60000), 2) for _ in range(4)]
                entry["sessions"] = []
                for job in jobs:
                    entry["sessions"].append(job.result(timeout=TIMEOUT * 8 + 5))
            assert len({session["source_port"] for session in entry["sessions"]}) == 4, "UDP sessions did not use distinct source ports"

        case("udp_independent_sessions", independent_udp, sessions_count=4, destinations=1)
        if args.skip_udp_fault:
            case("udp_scoped_encrypted_record_loss", lambda entry: entry.update(skipped=True, reason="Scoped UDP loss injection was disabled by --skip-udp-fault."))
        else:
            used_ports = {entry["udp"]["source_port"] for entry in result["cases"] if "udp" in entry}
            used_ports.update(session["source_port"] for session in result["cases"][-1]["sessions"])
            case("udp_scoped_encrypted_record_loss", lambda entry: udp_loss_case(ip, endpoint, virtual_ip, udp_port, used_ports, entry))
            result["udp_fault_exercised"] = result["cases"][-1]["passed"]
        assert process.poll() is None, "Linux client exited during data-path tests"
        result["success"] = True
        result["linux_backend_exercised"] = True
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        print(result["error"], flush=True)
    finally:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        if process is not None:
            try:
                stopped = stop_client(process)
                result["cleanup"].append({"name": "client_process", **stopped})
                result["cases"].append({"name": "sigterm_graceful_shutdown", **stopped})
                result["success"] = result["success"] and stopped["passed"]
                if not stopped["passed"]:
                    print(f"FAIL client_process cleanup: method={stopped['method']} exit_code={stopped['exit_code']}", flush=True)
            except Exception as exc:
                result["success"] = False
                result["cleanup"].append({"name": "client_process", "pid": process.pid, "passed": False, "error": str(exc)})
                print(f"FAIL client_process cleanup: {exc}", flush=True)
            if before is not None:
                try:
                    after = resources(ip, iptables, virtual_ip)
                    if not owned_chains:
                        owned_chains = [chain for chain in after["chains"] if chain not in before["chains"] and chain.startswith("FT") and (chain.endswith(f"_{process.pid}") or f"_{process.pid}_" in chain)]
                    remaining = sorted(set(owned_chains) & set(after["chains"]))
                    clean = not after["tun_present"] and not after["virtual_routes"] and not remaining
                    result["resources_after"] = after
                    cleanup = {"name": "client_resources", "passed": clean, "owned_chains": owned_chains,
                               "remaining_chains": remaining, "tun_removed": not after["tun_present"],
                               "virtual_route_removed": not after["virtual_routes"]}
                    result["cleanup"].append(cleanup)
                    result["cases"].append(cleanup)
                    result["success"] = result["success"] and clean
                    if not clean:
                        print(f"FAIL client_resources cleanup: {json.dumps(cleanup)}", flush=True)
                except Exception as exc:
                    result["success"] = False
                    result["cleanup"].append({"name": "client_resources", "passed": False, "error": str(exc)})
                    print(f"FAIL client_resources cleanup: {exc}", flush=True)
        if log is not None:
            log.close()
        result["passed_cases"] = sum(entry["passed"] for entry in result["cases"])
        result["skipped_cases"] = sum(bool(entry.get("skipped")) for entry in result["cases"])
        result["total_cases"] = len(result["cases"])
        result["seconds"] = round(time.monotonic() - started, 3)
        result_path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"Result: {result_path}", flush=True)
    return 0 if result["success"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
