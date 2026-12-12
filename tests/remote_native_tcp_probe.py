"""Download and capture a 200 MiB native TCP baseline from a remote Windows client."""

from __future__ import annotations

import argparse
import ctypes
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import time
from urllib.parse import urlsplit, urlunsplit
import uuid
import zipfile


EXPECTED_BYTES = 200 * 1024 * 1024
EXPECTED_SHA256 = "bf375859eeb4cfaf4e51cc8554d5d14a03f9eb4f6419e7b966becf2d60cbbec9"
REQUIRED_CAPTURE_FIELDS = {
    "tcp.ack_raw", "tcp.window_size_value", "tcp.window_size",
    "tcp.options.wscale.shift", "tcp.options.mss_val",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def write_json(path: Path, value: dict) -> None:
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def read_json(path: Path) -> dict:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected a JSON object in {path.name}")
    return value


def absolute_path(value: str) -> Path:
    path = Path(value)
    if not path.is_absolute():
        raise argparse.ArgumentTypeError("must be an absolute path")
    return path


def resolve_target(url: str, allow_local: bool) -> dict:
    parsed = urlsplit(url)
    if (parsed.scheme != "http" or not parsed.hostname or parsed.username or parsed.password
            or parsed.fragment or parsed.query or parsed.path != "/download"):
        raise ValueError("--url must be http://IPv4-or-domain:port/download without credentials, query or fragment")
    if parsed.port is None or not 1 <= parsed.port <= 65535:
        raise ValueError("--url must include an explicit port in 1..65535")
    if ":" in parsed.hostname:
        raise ValueError("this probe captures IPv4 only")
    addresses = list(dict.fromkeys(item[4][0] for item in socket.getaddrinfo(
        parsed.hostname, parsed.port, socket.AF_INET, socket.SOCK_STREAM
    )))
    if "10.200.0.1" in addresses:
        raise ValueError("10.200.0.1 is the transparent tunnel's inner endpoint, not a native public baseline")
    if not addresses:
        raise ValueError("URL host has no IPv4 address")
    public = [address for address in addresses if ipaddress.IPv4Address(address).is_global]
    if not public and not allow_local:
        raise ValueError("URL resolves to a non-public address; --allow-local-test labels it as a local functional test")
    selected = public[0] if public else addresses[0]
    address = ipaddress.IPv4Address(selected)
    if address.is_unspecified or address.is_multicast:
        raise ValueError("URL must resolve to a unicast destination")
    return {
        "requested_url": url,
        "resolved_ipv4_addresses": addresses,
        "peer_ipv4": selected,
        "server_port": parsed.port,
        "effective_url": urlunsplit(("http", f"{selected}:{parsed.port}", "/download", "", "")),
        "measurement_kind": "public_native_tcp" if address.is_global else "local_functional_test",
    }


def inventory_interfaces(output: str) -> list[dict]:
    interfaces = []
    for line in output.splitlines():
        match = re.match(r"^(\d+)\.\s+(\S+)(?:\s+\((.*)\))?$", line)
        if match:
            interfaces.append({"id": match[1], "device": match[2], "description": match[3]})
    if not interfaces:
        raise RuntimeError("dumpcap reported no capture interfaces")
    return interfaces


def interface_for_route(local_address: str, adapters: list[dict], interfaces: list[dict]) -> dict:
    if ipaddress.IPv4Address(local_address).is_loopback:
        device = r"\Device\NPF_Loopback"
        adapter = {"local_ipv4": local_address, "name": "Windows loopback"}
    else:
        candidates = [adapter for adapter in adapters if adapter["local_ipv4"] == local_address]
        if len(candidates) != 1:
            raise RuntimeError("cannot identify exactly one Windows adapter for the selected IPv4 route")
        adapter = candidates[0]
        guid = adapter["interface_guid"].strip("{}")
        device = rf"\Device\NPF_{{{guid}}}"
    matches = [interface for interface in interfaces if interface["device"].casefold() == device.casefold()]
    if len(matches) != 1:
        raise RuntimeError("the route's Windows adapter is not available to dumpcap; choose --interface explicitly")
    return {"local_ipv4": local_address, "adapter": adapter, "capture_interface": matches[0]}


def find_route(peer: str, port: int, interfaces: list[dict], selected_interface: str | None) -> dict:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as route_socket:
        # UDP connect selects the existing route without sending a datagram.
        route_socket.connect((peer, port))
        local_address = route_socket.getsockname()[0]
    if selected_interface is not None:
        matches = [interface for interface in interfaces if selected_interface in (interface["id"], interface["device"])]
        if len(matches) != 1:
            raise ValueError("--interface must match a dumpcap interface ID or device from dumpcap -D")
        return {"local_ipv4": local_address, "selection": "explicit", "capture_interface": matches[0]}
    adapters = []
    if not ipaddress.IPv4Address(local_address).is_loopback:
        command = (
            "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; "
            "$adapters=Get-NetAdapter -IncludeHidden; "
            f"@(Get-NetIPAddress -AddressFamily IPv4 -IPAddress '{local_address}' | ForEach-Object {{ "
            "$ip=$_; $adapter=@($adapters | Where-Object {$_.ifIndex -eq $ip.InterfaceIndex}); "
            "if ($adapter.Count -ne 1) {throw 'Cannot identify route adapter'}; "
            "[pscustomobject]@{local_ipv4=$ip.IPAddress; interface_index=$ip.InterfaceIndex; "
            "interface_guid=$adapter[0].InterfaceGuid.ToString(); name=$adapter[0].Name; "
            "description=$adapter[0].InterfaceDescription} }) | ConvertTo-Json -Compress"
        )
        result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20)
        if result.returncode:
            raise RuntimeError(f"Windows route-adapter lookup failed: {result.stderr.strip()}")
        adapters = json.loads(result.stdout)
        if isinstance(adapters, dict):
            adapters = [adapters]
    route = interface_for_route(local_address, adapters, interfaces)
    route["selection"] = "existing_ipv4_route"
    return route


def capture_command(args: argparse.Namespace, route: dict, target: dict, path: Path, duration: int) -> list[str]:
    return [str(args.dumpcap), "-q", "-i", route["capture_interface"]["device"],
            "-f", f"ip and host {target['peer_ipv4']} and tcp port {target['server_port']}",
            "-s", "128", "-B", "64", "-a", f"duration:{duration}", "-w", str(path)]


def has_console() -> bool:
    if os.name != "nt":
        return False
    process_ids = (ctypes.c_ulong * 1)()
    return bool(ctypes.windll.kernel32.GetConsoleProcessList(process_ids, 1))


def finish_capture(process: subprocess.Popen, started: float, duration: int) -> dict:
    mode = "duration_limit"
    signal_error = None
    if process.poll() is None and has_console():
        try:
            process.send_signal(signal.CTRL_BREAK_EVENT)
            mode = "ctrl_break"
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                mode = "duration_limit_after_ctrl_break"
        except OSError as error:
            signal_error = f"{type(error).__name__}: {error}"
    if process.poll() is None:
        print("Waiting for dumpcap's duration limit to flush the capture (no usable CTRL_BREAK).", flush=True)
    deadline = started + duration + 15
    while process.poll() is None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
            return {"normal_exit": False, "returncode": process.returncode,
                    "stop_mode": "forced_termination", "signal_error": signal_error}
        try:
            process.wait(timeout=min(30, remaining))
        except subprocess.TimeoutExpired:
            print("Capture is still running; waiting for its normal exit.", flush=True)
    return {"normal_exit": process.returncode == 0, "returncode": process.returncode,
            "stop_mode": mode, "signal_error": signal_error}


def check_dependencies(args: argparse.Namespace, scripts: Path, target: dict) -> dict:
    if os.name != "nt":
        raise RuntimeError("run this probe on the remote Windows client")
    for path in (args.dumpcap, args.tshark, scripts / "http_transfer.py", scripts / "analyze_tcp_capture.py"):
        if not path.is_file():
            raise ValueError(f"required dependency is missing: {path}")
    versions = {}
    for name, executable in (("dumpcap", args.dumpcap), ("tshark", args.tshark)):
        result = subprocess.run([str(executable), "-v"], capture_output=True, text=True,
                                encoding="utf-8", errors="replace", timeout=15, check=True)
        versions[name] = result.stdout.splitlines()[0]
    result = subprocess.run([str(args.dumpcap), "-D"], capture_output=True, text=True,
                            encoding="utf-8", errors="replace", timeout=15, check=True)
    interfaces = inventory_interfaces(result.stdout)
    route = find_route(target["peer_ipv4"], target["server_port"], interfaces, args.interface)
    if ("loopback" in route["capture_interface"]["device"].casefold()
            and target["measurement_kind"] == "public_native_tcp"):
        raise ValueError("a public native baseline must use an actual egress adapter, not the loopback capture device")
    preflight_path = args.results / "capture-preflight.pcapng"
    with (args.results / "capture-preflight.log").open("wb") as log:
        preflight = subprocess.run(capture_command(args, route, target, preflight_path, 1),
                                   stdout=log, stderr=subprocess.STDOUT,
                                   creationflags=subprocess.CREATE_NEW_PROCESS_GROUP, timeout=15)
    if preflight.returncode or not preflight_path.is_file() or preflight_path.stat().st_size == 0:
        raise RuntimeError("capture permission/interface preflight failed; see capture-preflight.log; no download was started")
    return {"tool_versions": versions, "route": route, "capture_permission_preflight": "passed"}


def verify_measurement(client: dict, analysis: dict, target: dict, route: dict, probe_id: str) -> list[str]:
    errors = []
    if (not client.get("success") or client.get("received_bytes") != EXPECTED_BYTES
            or client.get("expected_bytes") != EXPECTED_BYTES or client.get("content_length") != EXPECTED_BYTES
            or client.get("sha256") != EXPECTED_SHA256):
        errors.append("download did not return the expected 200 MiB body and SHA-256")
    if (client.get("probe_id") != probe_id or not isinstance(client.get("server_nonce"), str)
            or re.fullmatch(r"[0-9a-f]{32}", client["server_nonce"]) is None):
        errors.append("HTTP probe ID/server nonce association is missing or differs")
    local = client.get("local_endpoint") or {}
    remote = client.get("remote_endpoint") or {}
    if remote != {"address": target["peer_ipv4"], "port": target["server_port"]}:
        errors.append("HTTP peer differs from the IPv4 capture filter")
    if local.get("address") != route["local_ipv4"]:
        errors.append("HTTP local endpoint differs from the selected existing route")
    selected = analysis["selected_stream"]
    if analysis["capture_vantage"] != "remote_client":
        errors.append("analysis did not identify the remote-client capture vantage")
    if (selected["client"] != f"{local.get('address')}:{local.get('port')}"
            or selected["server"] != f"{remote.get('address')}:{remote.get('port')}"):
        errors.append("analyzer selected a different TCP connection than the HTTP client")
    if not selected["complete_syn_handshake_observed"]:
        errors.append("complete client SYN/server SYN-ACK/final ACK was not captured")
    for direction in ("client_to_server", "server_to_client"):
        if not selected[direction]["syn_packets"] or not selected[direction]["fin_packets"]:
            errors.append(f"{direction} SYN/FIN is missing")
    if selected["server_to_client"]["sum_tcp_payload_bytes_including_retransmissions"] < EXPECTED_BYTES:
        errors.append("captured server TCP payload sum is smaller than the 200 MiB body")
    completion = selected["capture_completion"]
    if not completion["both_endpoint_fin_acknowledged"]:
        errors.append("both endpoint FIN acknowledgements were not captured")
    if completion["connection_reset_observed"]:
        errors.append("the captured connection contains a TCP reset")
    if not REQUIRED_CAPTURE_FIELDS <= set(analysis.get("extracted_fields", [])):
        errors.append("required ACK/window/scale/MSS capture fields are missing")
    windows = selected["client_pure_ack_windows_after_first_server_payload"]["tshark_calculated_bytes"]
    progress = selected["client_to_server"]["ack_progress"]
    if not windows["count"] or not progress["pure_ack_sequence_space_increments_bytes"]["count"]:
        errors.append("capture has no client response-window or advancing ACK measurements")
    return errors


def observed_parameters(analysis: dict) -> dict:
    stream = analysis["selected_stream"]
    client, server = stream["client_to_server"], stream["server_to_client"]
    return {
        "capture_vantage": analysis["capture_vantage"],
        "capture_completion": stream["capture_completion"],
        "client_response_advertised_window_bytes": stream["client_pure_ack_windows_after_first_server_payload"]["tshark_calculated_bytes"],
        "client_window_scale_shift": client["negotiated_window_shift_for_this_senders_advertisements"],
        "server_window_scale_shift": server["negotiated_window_shift_for_this_senders_advertisements"],
        "client_syn_mss_offer_bytes": client["syn_or_synack"]["mss_offer_bytes"],
        "server_synack_mss_offer_bytes": server["syn_or_synack"]["mss_offer_bytes"],
        "client_advancing_pure_ack_increment_bytes": client["ack_progress"]["pure_ack_sequence_space_increments_bytes"],
        "client_advancing_pure_ack_interval_ms": client["ack_progress"]["advancing_pure_ack_intervals_ms"],
        "handshake_rtt_ms": stream.get("handshake_rtt_ms"),
        "client_tshark_ack_rtt_ms": client.get("tshark_ack_rtt_ms"),
        "server_tshark_ack_rtt_ms": server.get("tshark_ack_rtt_ms"),
        "client_tshark_bytes_in_flight": client["tshark_bytes_in_flight"],
        "server_tshark_bytes_in_flight": server["tshark_bytes_in_flight"],
    }


def run_case(args: argparse.Namespace, scripts: Path, target: dict, route: dict, number: int) -> dict:
    directory = args.results / f"run-{number:02d}"
    directory.mkdir()
    probe_id = uuid.uuid4().hex
    case = {"run": number, "probe_id": probe_id, "started_at_utc": utc_now(),
            "download_success": False, "measurement_success": False, "errors": []}
    capture_path = directory / "capture.pcapng"
    client_path, analysis_path = directory / "client.json", directory / "analysis.json"
    capture = None
    capture_started = None
    capture_log = (directory / "capture.log").open("wb")
    try:
        capture_started = time.monotonic()
        capture = subprocess.Popen(capture_command(args, route, target, capture_path, args.capture_seconds),
                                   stdout=capture_log, stderr=subprocess.STDOUT,
                                   creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
        deadline = time.monotonic() + 10
        while not capture_path.is_file() or not capture_path.stat().st_size:
            if capture.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError("capture did not start; no HTTP download was attempted; see capture.log")
            time.sleep(.05)
        with (directory / "client.log").open("wb") as client_log:
            try:
                transfer = subprocess.run([
                    sys.executable, str(scripts / "http_transfer.py"), "client", "--url", target["effective_url"],
                    "--http-host", args.http_host, "--probe-id", probe_id, "--expected-mib", "200",
                    "--read-delay-ms", str(args.read_delay_ms), "--results", str(client_path),
                ], stdout=client_log, stderr=subprocess.STDOUT, timeout=args.capture_seconds)
                case["client_returncode"] = transfer.returncode
                if transfer.returncode:
                    case["errors"].append("HTTP client failed; see client.log")
            except subprocess.TimeoutExpired:
                case["errors"].append("HTTP client exceeded the capture-seconds timeout")
        download_finished = time.monotonic()
        if client_path.is_file():
            client = read_json(client_path)
            case["download_success"] = bool(client.get("success") and client.get("received_bytes") == EXPECTED_BYTES
                                             and client.get("sha256") == EXPECTED_SHA256)
            case.update(client=client, server_nonce=client.get("server_nonce"))
        else:
            case["errors"].append("HTTP client did not produce client.json; see client.log")
        time.sleep(1)
        if capture.poll() is not None:
            case["errors"].append("capture ended before the required one-second post-download tail")
        case["capture_exit"] = finish_capture(capture, capture_started, args.capture_seconds)
        case["capture_duration_seconds"] = round(time.monotonic() - capture_started, 6)
        case["post_download_seconds"] = round(time.monotonic() - download_finished, 6)
        capture = None
        if not case["capture_exit"]["normal_exit"]:
            case["errors"].append("dumpcap did not exit normally; capture is not a complete measurement")
        if capture_path.is_file():
            with (directory / "analysis.log").open("wb") as analysis_log:
                analysis_process = subprocess.run([
                    sys.executable, str(scripts / "analyze_tcp_capture.py"), "--capture", str(capture_path),
                    "--server-port", str(target["server_port"]), "--tshark", str(args.tshark),
                    "--results", str(analysis_path), "--vantage", "remote_client",
                ], stdout=analysis_log, stderr=subprocess.STDOUT, timeout=120)
            if analysis_process.returncode:
                case["errors"].append("capture analysis failed; see analysis.log")
            else:
                analysis = read_json(analysis_path)
                if "client" in case:
                    case["errors"].extend(verify_measurement(case["client"], analysis, target, route, probe_id))
                case["observed_parameters"] = observed_parameters(analysis)
        case["measurement_success"] = case["download_success"] and not case["errors"]
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        case["errors"].append(f"{type(error).__name__}: {error}")
    finally:
        if capture is not None:
            case["capture_exit"] = finish_capture(capture, capture_started, args.capture_seconds)
        capture_log.close()
        write_json(directory / "measurement.json", case)
    return case


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True, help="http://public-IPv4-or-domain:port/download")
    parser.add_argument("--interface", help="dumpcap interface ID/device; default: actual existing IPv4 egress route")
    parser.add_argument("--runs", type=int, choices=range(1, 4), default=1)
    parser.add_argument("--read-delay-ms", type=int, choices=(0, 5), default=0)
    parser.add_argument("--capture-seconds", type=int, choices=range(10, 601), default=300,
                        metavar="10..600", help="capture duration limit and HTTP subprocess timeout (default: 300)")
    parser.add_argument("--results", type=absolute_path, required=True, help="new absolute output directory; a sibling .zip is also created")
    parser.add_argument("--http-host", default="speedtest.fkcucc.com", help="HTTP Host header only; it does not select the connection destination")
    parser.add_argument("--allow-local-test", action="store_true", help="allow a LAN/loopback URL and label results as local functional testing")
    parser.add_argument("--dumpcap", type=Path, default=Path(r"C:\Program Files\Wireshark\dumpcap.exe"))
    parser.add_argument("--tshark", type=Path, default=Path(r"C:\Program Files\Wireshark\tshark.exe"))
    args = parser.parse_args()
    archive = args.results.with_name(args.results.name + ".zip")
    if args.results.exists() or archive.exists():
        parser.error("use a new results directory and sibling ZIP path so previous measurements are preserved")
    if not args.http_host or not args.http_host.isascii() or any(character in args.http_host for character in "\r\n"):
        parser.error("--http-host must be a nonempty ASCII HTTP header value without CR/LF")
    try:
        target = resolve_target(args.url, args.allow_local_test)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    args.results.mkdir(parents=True)
    report = {"schema_version": 1, "vantage": "remote_client", "started_at_utc": utc_now(),
              "success": False, "measurement_kind": target["measurement_kind"], "target": target,
              "http_host": args.http_host, "read_delay_ms": args.read_delay_ms,
              "capture_seconds": args.capture_seconds, "expected_bytes": EXPECTED_BYTES,
              "expected_sha256": EXPECTED_SHA256, "runs": [],
              "limitations": [
                  "Public path measurement requires executing this script on the remote Windows client; local functional testing does not establish a public baseline.",
                  "Packet payloads are truncated to 128-byte snapshots; TCP payload sums include retransmissions and do not independently prove unique byte coverage.",
                  "TCP windows, ACK intervals, RTT and bytes in flight are observations at the client capture vantage and can be affected by capture loss and NIC offload.",
                  "Observed native TCP parameters are reported for review and do not change any FlowTunnel or system TCP settings.",
              ]}
    try:
        scripts = Path(__file__).resolve().parent
        report["preflight"] = check_dependencies(args, scripts, target)
        for number in range(1, args.runs + 1):
            print(f"Running native TCP download {number}/{args.runs}: {target['effective_url']}", flush=True)
            result = run_case(args, scripts, target, report["preflight"]["route"], number)
            report["runs"].append(result)
            print(json.dumps({"run": number, "probe_id": result["probe_id"],
                              "download_success": result["download_success"],
                              "measurement_success": result["measurement_success"], "errors": result["errors"]}), flush=True)
        report["success"] = len(report["runs"]) == args.runs and all(case["measurement_success"] for case in report["runs"])
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        report["error"] = f"{type(error).__name__}: {error}"
    finally:
        report["finished_at_utc"] = utc_now()
        report["archive"] = str(archive)
        write_json(args.results / "summary.json", report)
        with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED) as output:
            for path in sorted(args.results.rglob("*")):
                if path.is_file():
                    output.write(path, path.relative_to(args.results))
    print(json.dumps({"success": report["success"], "measurement_kind": report["measurement_kind"],
                      "summary": str(args.results / "summary.json"), "archive": str(archive),
                      "error": report.get("error")}, indent=2))
    return 0 if report["success"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
