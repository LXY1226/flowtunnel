"""Verify a LAN namespace routed through one Linux FlowTunnel client."""

from __future__ import annotations

import argparse
import concurrent.futures
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import tomllib

import local_e2e
from linux_client_e2e import TIMEOUT, TUN_NAME, UDP_SIZES, command, resources, stop_client


LAN_NETWORK = ipaddress.IPv4Network("198.18.0.0/30")
ROUTER_IP = "198.18.0.1"
LAN_IP = "198.18.0.2"


def tcp_probe(virtual_ip: str, port: int, payload: bytes) -> dict:
    started = time.monotonic()
    with socket.create_connection((virtual_ip, port), TIMEOUT, source_address=(LAN_IP, 0)) as conn:
        conn.settimeout(TIMEOUT)
        source = conn.getsockname()
        assert source[0] == LAN_IP, f"TCP socket used unexpected source: {source}"
        errors: list[Exception] = []

        def send():
            try:
                conn.sendall(payload)
                conn.shutdown(socket.SHUT_WR)
            except Exception as exc:
                errors.append(exc)

        writer = threading.Thread(target=send, daemon=True)
        writer.start()
        try:
            actual = local_e2e.receive_to_eof(conn, len(payload))
        finally:
            writer.join(timeout=TIMEOUT)
        assert not writer.is_alive(), "TCP sender did not finish"
        if errors:
            raise errors[0]
        assert actual == payload, f"TCP payload mismatch: sent={len(payload)} received={len(actual)}"
        return {"source": list(source), "destination": [virtual_ip, port], "sent_bytes": len(payload),
                "matched_bytes": len(actual), "received_eof": True,
                "seconds": round(time.monotonic() - started, 3)}


def udp_probe(virtual_ip: str, port: int, sizes: tuple[int, ...], rounds: int = 1) -> dict:
    started = time.monotonic()
    report = {"passed": False, "destination": [virtual_ip, port], "source": None,
              "expected_datagrams": len(sizes) * rounds, "sent_datagrams": 0,
              "matched_datagrams": 0, "sent_bytes": 0, "matched_bytes": 0, "packets": []}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as conn:
            conn.bind((LAN_IP, 0))
            conn.settimeout(TIMEOUT)
            source = conn.getsockname()
            report["source"] = list(source)
            assert source[0] == LAN_IP, f"UDP socket used unexpected source: {source}"
            target = (virtual_ip, port)
            for round_index in range(rounds):
                for size in sizes:
                    row = {"round": round_index + 1, "size": size, "matched": False}
                    report["packets"].append(row)
                    payload = secrets.token_bytes(size)
                    sent = conn.sendto(payload, target)
                    row["sent_bytes"] = sent
                    report["sent_datagrams"] += 1
                    report["sent_bytes"] += sent
                    assert sent == size, "UDP socket returned an incomplete send"
                    actual, address = conn.recvfrom(65535)
                    row.update(received_bytes=len(actual), reply_address=list(address))
                    assert address == target and actual == payload, f"UDP payload/address mismatch at {size} bytes"
                    row["matched"] = True
                    report["matched_datagrams"] += 1
                    report["matched_bytes"] += len(actual)
        report["passed"] = True
    except Exception as exc:
        report["error"] = f"{type(exc).__name__}: {exc}"
        report["timeout"] = isinstance(exc, TimeoutError)
        report["source_port"] = report["source"][1] if report["source"] else None
        report["received_datagrams"] = report["matched_datagrams"]
        raise local_e2e.UDPExchangeError(report) from exc
    finally:
        report["seconds"] = round(time.monotonic() - started, 3)
    return report


def probe_main(arguments: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Run socket probes inside the owned LAN namespace")
    parser.add_argument("--virtual-ip", required=True)
    parser.add_argument("--results", required=True, type=Path)
    parser.add_argument("--http-port", type=int, default=18082)
    parser.add_argument("--expected-nonce")
    args = parser.parse_args(arguments)
    started = time.monotonic()
    result: dict = {"success": False, "source_ip": LAN_IP, "virtual_ip": args.virtual_ip, "cases": []}

    def case(name, action, **details):
        entry = {"name": name, "passed": False, **details}
        result["cases"].append(entry)
        case_started = time.monotonic()
        try:
            action(entry)
            entry["passed"] = True
            print(f"PASS LAN {name}", flush=True)
        except Exception as exc:
            entry["error"] = f"{type(exc).__name__}: {exc}"
            if isinstance(exc, local_e2e.UDPExchangeError):
                entry["udp"] = exc.report
            print(f"FAIL LAN {name}: {entry['error']}", flush=True)
            raise
        finally:
            entry["seconds"] = round(time.monotonic() - case_started, 3)

    try:
        fixture: dict = {}

        def health(entry):
            conn = http.client.HTTPConnection(args.virtual_ip, args.http_port, timeout=TIMEOUT, source_address=(LAN_IP, 0))
            try:
                conn.request("GET", "/health", headers={"Connection": "close"})
                source = conn.sock.getsockname()
                assert source[0] == LAN_IP, f"HTTP socket used unexpected source: {source}"
                response = conn.getresponse()
                body = response.read(65537)
                assert response.status == 200 and len(body) <= 65536, "invalid fixture health status or response length"
                fixture.update(json.loads(body))
                assert fixture.get("server") is True and fixture.get("service") == "FlowTunnel remote fixture", "unexpected Windows fixture"
                assert isinstance(fixture.get("nonce"), str) and fixture["nonce"], "fixture health omitted its nonce"
                if args.expected_nonce is not None:
                    assert fixture["nonce"] == args.expected_nonce, "Windows fixture nonce mismatch"
                for field in ("tcp_port", "udp_port"):
                    assert type(fixture.get(field)) is int and 1 <= fixture[field] <= 65535, f"invalid fixture {field}"
                entry.update(source=list(source), fixture=fixture, nonce_checked=args.expected_nonce is not None)
            finally:
                conn.close()

        case("windows_fixture_health", health)
        tcp_port, udp_port = fixture["tcp_port"], fixture["udp_port"]

        def tcp_streams(entry):
            entry["streams"] = []
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                jobs = [pool.submit(tcp_probe, args.virtual_ip, tcp_port, secrets.token_bytes(1024 * 1024)) for _ in range(4)]
                for job in jobs:
                    entry["streams"].append(job.result(timeout=TIMEOUT * 2 + 5))

        case("tcp_concurrent_binary_streams", tcp_streams, connections=4, bytes_per_connection=1024 * 1024)
        case("tcp_half_close_response", lambda entry: entry.update(stream=tcp_probe(args.virtual_ip, tcp_port, secrets.token_bytes(131071))),
             expected_bytes=131071, send_shutdown="SHUT_WR")
        case("udp_datagram_sizes", lambda entry: entry.update(udp=udp_probe(args.virtual_ip, udp_port, UDP_SIZES)))

        def udp_sessions(entry):
            entry["sessions"] = []
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                jobs = [pool.submit(udp_probe, args.virtual_ip, udp_port, (32, 4096, 32000, 60000), 2) for _ in range(4)]
                for job in jobs:
                    entry["sessions"].append(job.result(timeout=TIMEOUT * 8 + 5))
            assert len({session["source"][1] for session in entry["sessions"]}) == 4, "UDP sessions did not use distinct LAN source ports"

        case("udp_independent_sessions", udp_sessions, sessions_count=4)
        result["success"] = True
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        result["seconds"] = round(time.monotonic() - started, 3)
        args.results.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if result["success"] else 1


def namespace_names(ip: str) -> set[str]:
    return {line.split()[0] for line in command([ip, "netns", "list"]).splitlines() if line.strip()}


def link_names(ip: str) -> set[str]:
    return {link["ifname"] for link in json.loads(command([ip, "-j", "link", "show"]))}


def check_lan_subnet(ip: str):
    for interface in json.loads(command([ip, "-j", "-4", "address", "show"])):
        for address in interface.get("addr_info", []):
            if ipaddress.IPv4Address(address["local"]) in LAN_NETWORK:
                raise RuntimeError(f"test LAN subnet conflicts with address on {interface['ifname']}")
    for route in json.loads(command([ip, "-j", "-4", "route", "show", "table", "all"])):
        destination = route.get("dst", "default")
        if destination == "default":
            continue
        if ipaddress.IPv4Network(destination, strict=False).overlaps(LAN_NETWORK):
            raise RuntimeError(f"test LAN subnet conflicts with an existing route: {destination}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    parser.add_argument("--config", required=True, type=Path, help="Private client TOML; copied temporarily without modifying the input")
    parser.add_argument("--results", required=True, type=Path)
    parser.add_argument("--expected-nonce")
    parser.add_argument("--http-port", type=int, default=18082)
    args = parser.parse_args()
    exe, config, results = args.exe.resolve(), args.config.resolve(), args.results.resolve()
    results.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    result: dict = {"success": False, "lan_gateway_exercised": False, "cases": [], "cleanup": [],
                    "lan_network": str(LAN_NETWORK), "router_ip": ROUTER_IP, "lan_ip": LAN_IP,
                    "unverified": ["LAN encrypted-record loss/reordering and multiple target destinations are not exercised."]}
    suffix = f"{os.getpid():x}" + secrets.token_hex(2)
    namespace, host_veth, lan_veth = "ftgw_" + suffix, "fgh" + suffix, "fgl" + suffix
    result.update(namespace=namespace, host_veth=host_veth, lan_veth=lan_veth)
    namespace_owned = veth_owned = False
    before = None
    client = probe = None
    client_log = probe_log = None
    temporary = None
    owned_chains: list[str] = []

    def interrupted(signum, _frame):
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        raise RuntimeError(f"gateway test interrupted by signal {signum}")

    signal.signal(signal.SIGINT, interrupted)
    signal.signal(signal.SIGTERM, interrupted)
    try:
        if os.name != "posix" or not hasattr(socket, "AF_PACKET") or os.geteuid() != 0:
            raise PermissionError("Run this gateway test as root on Linux.")
        ip, iptables = shutil.which("ip"), shutil.which("iptables")
        if ip is None or iptables is None:
            raise FileNotFoundError("ip and iptables are required")
        if Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() != "1":
            raise RuntimeError("IPv4 forwarding must already be enabled; this test does not change ip_forward")
        result["ip_forward_before"] = 1
        if not exe.is_file():
            raise FileNotFoundError(f"Linux executable not found: {exe}")
        text = config.read_text(encoding="utf-8")
        settings = tomllib.loads(text)
        if settings.get("mode") != "client" or "lan_interfaces" in settings:
            raise ValueError("input config must select client mode and leave lan_interfaces unset")
        virtual_ip = str(ipaddress.IPv4Address(settings.get("virtual_ip", "10.200.0.1")))
        del settings
        check_lan_subnet(ip)
        names = link_names(ip)
        if namespace in namespace_names(ip) or host_veth in names or lan_veth in names:
            raise RuntimeError("generated namespace or veth names already exist; no preexisting resource will be managed")
        before = resources(ip, iptables, virtual_ip)
        result.update(virtual_ip=virtual_ip, resources_before=before)
        if before["tun_present"] or before["virtual_routes"]:
            raise RuntimeError("ft-client or the configured virtual route already exists")
        temporary = tempfile.TemporaryDirectory(prefix="private-gateway-", dir=results)
        private_config = Path(temporary.name) / "client.toml"
        private_config.write_text(text.rstrip() + f"\nlan_interfaces = {json.dumps([host_veth])}\n", encoding="utf-8")
        private_config.chmod(0o600)
        del text
        checked = subprocess.run([str(exe), "check", str(private_config)], capture_output=True, timeout=10)
        if checked.returncode:
            raise RuntimeError(f"private LAN client configuration check exited {checked.returncode}")

        namespace_owned = True
        command([ip, "netns", "add", namespace])
        veth_owned = True
        command([ip, "link", "add", host_veth, "type", "veth", "peer", "name", lan_veth])
        command([ip, "link", "set", lan_veth, "netns", namespace])
        command([ip, "address", "add", f"{ROUTER_IP}/30", "dev", host_veth])
        command([ip, "link", "set", host_veth, "up"])
        command([ip, "netns", "exec", namespace, ip, "link", "set", "lo", "up"])
        command([ip, "netns", "exec", namespace, ip, "address", "add", f"{LAN_IP}/30", "dev", lan_veth])
        command([ip, "netns", "exec", namespace, ip, "link", "set", lan_veth, "up"])
        command([ip, "netns", "exec", namespace, ip, "route", "add", "default", "via", ROUTER_IP, "dev", lan_veth])
        result["namespace_route"] = json.loads(command([ip, "netns", "exec", namespace, ip, "-j", "route", "get", virtual_ip]))
        assert result["namespace_route"][0].get("prefsrc") == LAN_IP, "LAN route did not select the test source address"
        client_log_path = results / "client.log"
        client_log = client_log_path.open("wb")
        client = subprocess.Popen([str(exe), "run", str(private_config)], cwd=exe.parent, stdout=client_log, stderr=subprocess.STDOUT)
        local_e2e.wait_ready(client, client_log_path)
        running = resources(ip, iptables, virtual_ip)
        owned_chains = sorted(chain for chain in set(running["chains"]) - set(before["chains"])
                              if chain.startswith("FT") and (chain.endswith(f"_{client.pid}") or f"_{client.pid}_" in chain))
        result.update(client_pid=client.pid, resources_running=running, owned_chains=owned_chains)
        assert running["tun_present"] and any(route.get("dev") == TUN_NAME for route in running["virtual_routes"]), "client did not create the virtual TUN route"
        assert f"FTF_{client.pid}" in owned_chains, "LAN client did not create its owned FORWARD capture chain"
        print(f"LAN gateway ready client={client.pid} namespace={namespace} source={LAN_IP}", flush=True)
        probe_path = results / f"probe-{suffix}.json"
        if probe_path.exists():
            raise FileExistsError("generated probe result path already exists")
        result["probe_result_path"] = str(probe_path)
        probe_log = (results / "probe.log").open("wb")
        probe_command = [ip, "netns", "exec", namespace, sys.executable, str(Path(__file__).resolve()), "_probe",
                         "--virtual-ip", virtual_ip, "--results", str(probe_path), "--http-port", str(args.http_port)]
        if args.expected_nonce is not None:
            probe_command.extend(["--expected-nonce", args.expected_nonce])
        probe = subprocess.Popen(probe_command, stdout=probe_log, stderr=subprocess.STDOUT)
        probe.wait(timeout=150)
        if probe_path.is_file():
            result["probe"] = json.loads(probe_path.read_text(encoding="utf-8"))
            result["cases"].extend(result["probe"]["cases"])
        if probe.returncode != 0 or not result.get("probe", {}).get("success"):
            raise RuntimeError(f"LAN socket probes failed, exit={probe.returncode}; see {results / 'probe.log'}")
        assert client.poll() is None, "host client exited during LAN probes"
        log_text = client_log_path.read_text(encoding="utf-8", errors="replace")
        tcp_lines = [line for line in log_text.splitlines() if "TCP" in line and f"{LAN_IP}:" in line]
        udp_ip_pattern = re.compile(r"\bsource_ip=" + re.escape(LAN_IP) + r"(?:\s|$)")
        udp_lines = [line for line in log_text.splitlines() if "UDP" in line and udp_ip_pattern.search(line)]
        cases = result["probe"]["cases"]
        tcp_ports = {cases[0]["source"][1], cases[2]["stream"]["source"][1]}
        tcp_ports.update(stream["source"][1] for stream in cases[1]["streams"])
        udp_ports = {cases[3]["udp"]["source"][1]}
        udp_ports.update(session["source"][1] for session in cases[4]["sessions"])
        source_pattern = re.compile(re.escape(LAN_IP) + r":(\d+)\b")
        udp_port_pattern = re.compile(r"\bsource=(\d+)\b")
        tcp_observed = {int(match.group(1)) for line in tcp_lines for match in source_pattern.finditer(line)}
        udp_observed = {int(match.group(1)) for line in udp_lines for match in udp_port_pattern.finditer(line)}
        assert tcp_observed & tcp_ports and udp_observed & udp_ports, "host client log did not identify both TCP and UDP test sockets from the real LAN source"
        result["cases"].append({"name": "host_client_lan_source_observed", "passed": True,
                                "source_ip": LAN_IP, "tcp_log_lines": tcp_lines, "udp_log_lines": udp_lines,
                                "matched_tcp_source_ports": sorted(tcp_observed & tcp_ports),
                                "matched_udp_source_ports": sorted(udp_observed & udp_ports)})
        result["success"] = True
        result["lan_gateway_exercised"] = True
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        print(f"FAIL gateway: {result['error']}", flush=True)
    finally:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        if probe is not None:
            try:
                if probe.poll() is None:
                    probe.terminate()
                    try:
                        probe.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        probe.kill()
                        probe.wait(timeout=5)
                result["cleanup"].append({"name": "lan_probe_process", "pid": probe.pid, "exited": probe.poll() is not None,
                                          "exit_code": probe.returncode})
            except Exception as exc:
                result["success"] = False
                result["cleanup"].append({"name": "lan_probe_process", "passed": False, "error": str(exc)})
        if client is not None:
            try:
                stopped = stop_client(client)
                result["cleanup"].append({"name": "host_client", **stopped})
                result["cases"].append({"name": "sigterm_graceful_shutdown", **stopped})
                result["success"] = result["success"] and stopped["passed"]
            except Exception as exc:
                result["success"] = False
                result["cleanup"].append({"name": "host_client", "passed": False, "error": str(exc)})
            try:
                after = resources(ip, iptables, virtual_ip)
                remaining = [chain for chain in after["chains"] if chain not in before["chains"] and chain.startswith("FT") and
                             (chain.endswith(f"_{client.pid}") or f"_{client.pid}_" in chain)]
                clean = not after["tun_present"] and not after["virtual_routes"] and not remaining
                result["resources_after_client"] = after
                cleanup = {"name": "client_resources", "passed": clean, "remaining_chains": remaining,
                           "tun_removed": not after["tun_present"], "virtual_route_removed": not after["virtual_routes"]}
                result["cleanup"].append(cleanup)
                result["cases"].append(cleanup)
                result["success"] = result["success"] and clean
            except Exception as exc:
                result["success"] = False
                result["cleanup"].append({"name": "client_resources", "passed": False, "error": str(exc)})
        if veth_owned:
            try:
                if host_veth in link_names(ip):
                    command([ip, "link", "delete", host_veth])
            except Exception as exc:
                result["success"] = False
                result["cleanup"].append({"name": "host_veth", "passed": False, "error": str(exc)})
        if namespace_owned:
            try:
                if namespace in namespace_names(ip):
                    command([ip, "netns", "delete", namespace])
            except Exception as exc:
                result["success"] = False
                result["cleanup"].append({"name": "lan_namespace", "passed": False, "error": str(exc)})
        if namespace_owned or veth_owned:
            try:
                remaining_links = {host_veth, lan_veth} & link_names(ip)
                subnet_routes = json.loads(command([ip, "-j", "-4", "route", "show", "exact", str(LAN_NETWORK)]))
                clean = namespace not in namespace_names(ip) and not remaining_links and not subnet_routes
                cleanup = {"name": "lan_network_resources", "passed": clean, "remaining_links": sorted(remaining_links),
                           "namespace_removed": namespace not in namespace_names(ip), "remaining_subnet_routes": subnet_routes}
                result["cleanup"].append(cleanup)
                result["cases"].append(cleanup)
                result["success"] = result["success"] and clean
            except Exception as exc:
                result["success"] = False
                result["cleanup"].append({"name": "lan_network_resources", "passed": False, "error": str(exc)})
        for log in (client_log, probe_log):
            if log is not None:
                log.close()
        if temporary is not None:
            try:
                temporary.cleanup()
                result["cleanup"].append({"name": "temporary_private_config", "passed": True})
            except Exception as exc:
                result["success"] = False
                result["cleanup"].append({"name": "temporary_private_config", "passed": False, "error": str(exc)})
        result["passed_cases"] = sum(entry["passed"] for entry in result["cases"])
        result["total_cases"] = len(result["cases"])
        result["seconds"] = round(time.monotonic() - started, 3)
        (results / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        for cleanup in result["cleanup"]:
            if cleanup.get("passed") is False:
                print(f"FAIL cleanup: {json.dumps(cleanup)}", flush=True)
        print(f"Result: {results / 'result.json'}", flush=True)
    return 0 if result["success"] else 1


if __name__ == "__main__":
    raise SystemExit(probe_main(sys.argv[2:]) if sys.argv[1:2] == ["_probe"] else main())
