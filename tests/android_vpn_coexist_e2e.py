"""Verify a rooted FlowTunnel client alongside the official WireGuard Android VPN."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

import android_client_e2e as client_e2e


INTERFACE = "wg-ftvpn"
SERVER_ADDRESS = "10.203.0.1"
CLIENT_ADDRESS = "10.203.0.2"
NETWORK = ipaddress.IPv4Network("10.203.0.0/24")
PORT = 18881
FLOW_ENDPOINT = "172.30.64.1"
FLOW_PORT = 18880
PACKAGE = "com.wireguard.android"
RECEIVER = PACKAGE + "/.model.TunnelManager$IntentReceiver"
SCHEMA = "flowtunnel-android-vpn-coexist"


def save(path: Path, value: dict):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def command(arguments: list[str], *, input: str | None = None, timeout: int = 15) -> str:
    result = subprocess.run(arguments, input=input.encode("utf-8") if input is not None else None,
                            capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"{Path(arguments[0]).name} exited {result.returncode}")
    return result.stdout.decode("utf-8").strip()


def wsl_path(path: Path) -> str:
    path = path.resolve()
    if os.name != "nt":
        return str(path)
    drive = path.drive.rstrip(":").lower()
    if len(drive) != 1:
        raise ValueError("WSL test files must be on a local drive")
    return "/mnt/" + drive + path.as_posix()[2:]


def wsl(args, mode: str) -> dict:
    output = command(["wsl.exe", "-d", args.wsl, "-u", "root", "--exec", "python3", wsl_path(Path(__file__)),
                      mode, wsl_path(args.results)], timeout=20)
    return json.loads(output)


def private_file(path: Path, text: str):
    with path.open("x", encoding="utf-8") as stream:
        os.chmod(path, 0o600)
        stream.write(text)


def owned_state(results: Path) -> dict:
    state = json.loads((results / "server-state.json").read_text())
    if state.get("schema") != SCHEMA or state.get("interface") != INTERFACE or not re.fullmatch(r"[0-9a-f]{24}", state.get("token", "")):
        raise RuntimeError("WireGuard server ownership metadata is invalid")
    return state


def server_owned(state: dict) -> bool:
    links = json.loads(command(["ip", "-j", "link", "show"]))
    if not any(link["ifname"] == INTERFACE for link in links):
        return False
    return command(["wg", "show", INTERFACE, "public-key"]) == state["server_public_key"]


def server_stats(results: Path) -> dict:
    state = owned_state(results)
    if not server_owned(state):
        raise RuntimeError("the prepared WireGuard interface is absent or has different ownership")
    handshakes = command(["wg", "show", INTERFACE, "latest-handshakes"]).splitlines()
    transfers = command(["wg", "show", INTERFACE, "transfer"]).splitlines()
    peers = {}
    for line in transfers:
        key, received, sent = line.split()
        peers[key] = {"received_bytes": int(received), "sent_bytes": int(sent)}
    for line in handshakes:
        key, timestamp = line.split()
        peers[key]["latest_handshake"] = int(timestamp)
    if set(peers) != {state["client_public_key"]}:
        raise RuntimeError("the owned WireGuard server has unexpected peers")
    peer = peers[state["client_public_key"]]
    sockets = []
    for name in ("udp", "udp6"):
        for line in Path("/proc/net/" + name).read_text().splitlines()[1:]:
            fields = line.split()
            port = int(fields[1].split(":")[1], 16)
            if port in (18083, PORT):
                sockets.append({"family": name, "port": port, "inode": fields[9], "drops": int(fields[-1])})
    queue_state = command(["ss", "-u", "-a", "-n", "-m", "sport = :18083 or sport = :18881"])
    return {"interface": INTERFACE, "fixture_pid": state["fixture_pid"], "fixture_nonce": state["fixture_nonce"],
            "seconds_since_prepare": round(time.time() - state["prepared_at"], 3), "owned_udp_sockets": sockets,
            "owned_udp_socket_memory": queue_state, **peer}


def prepare_server(results: Path) -> int:
    if os.geteuid() != 0:
        raise PermissionError("prepare must run as root in WSL")
    results.mkdir(parents=True, exist_ok=True)
    if (results / "server-state.json").exists():
        raise RuntimeError("server-state.json already exists; use a fresh results directory")
    links = json.loads(command(["ip", "-j", "link", "show"]))
    if any(link["ifname"] == INTERFACE for link in links):
        raise RuntimeError("wg-ftvpn already exists; refusing to replace it")
    for interface in json.loads(command(["ip", "-j", "-4", "address", "show"])):
        for address in interface.get("addr_info", []):
            if ipaddress.IPv4Address(address["local"]) in NETWORK:
                raise RuntimeError("the test subnet overlaps an existing address")
    for route in json.loads(command(["ip", "-j", "-4", "route", "show", "table", "all"])):
        destination = route.get("dst", "default")
        if destination != "default" and ipaddress.IPv4Network(destination).overlaps(NETWORK):
            raise RuntimeError("the test subnet overlaps an existing route")
    default = json.loads(command(["ip", "-j", "-4", "route", "get", "1.1.1.1"]))[0]
    endpoint = default.get("prefsrc", default.get("src"))
    if not endpoint:
        raise RuntimeError("WSL physical IPv4 address cannot be determined")
    server_private = command(["wg", "genkey"])
    client_private = command(["wg", "genkey"])
    server_public = command(["wg", "pubkey"], input=server_private + "\n")
    client_public = command(["wg", "pubkey"], input=client_private + "\n")
    token = secrets.token_hex(12)
    tunnel_name = "ftco" + token[:10]
    private_file(results / "server.conf", f"[Interface]\nPrivateKey = {server_private}\nListenPort = {PORT}\n\n[Peer]\nPublicKey = {client_public}\nAllowedIPs = {CLIENT_ADDRESS}/32\n")
    private_file(results / "client.conf", f"[Interface]\nPrivateKey = {client_private}\nAddress = {CLIENT_ADDRESS}/32\nMTU = 1000\n\n[Peer]\nPublicKey = {server_public}\nEndpoint = {endpoint}:{PORT}\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 5\n")
    state = {"schema": SCHEMA, "token": token, "interface": INTERFACE, "server_public_key": server_public,
             "client_public_key": client_public, "endpoint": f"{endpoint}:{PORT}", "tunnel_name": tunnel_name,
             "fixture_pid": os.getpid(), "fixture_nonce": secrets.token_hex(16), "prepared_at": time.time(), "closed": False}
    save(results / "server-state.json", state)
    created = False
    servers, workers = [], []
    stopped = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stopped.set())
    signal.signal(signal.SIGINT, lambda *_: stopped.set())
    try:
        command(["ip", "link", "add", INTERFACE, "type", "wireguard"])
        created = True
        command(["wg", "setconf", INTERFACE, str(results / "server.conf")])
        command(["ip", "address", "add", SERVER_ADDRESS + "/24", "dev", INTERFACE])
        command(["ip", "link", "set", "dev", INTERFACE, "mtu", "1000", "up"])
        import server_fixture
        server_fixture.BOOT_NONCE = state["fixture_nonce"]
        for server_class, port, handler in (
            (server_fixture.ThreadingHTTPServer, 18082, server_fixture.HealthHandler),
            (server_fixture.TCPEchoServer, 18084, server_fixture.TCPEchoHandler),
            (server_fixture.UDPEchoServer, 18083, server_fixture.UDPEchoHandler),
        ):
            server = server_class((SERVER_ADDRESS, port), handler)
            if port == 18083:
                state["fixture_udp_rcvbuf"] = server.socket.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
                save(results / "server-state.json", state)
            servers.append(server)
            worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
            worker.start()
            workers.append(worker)
        save(results / "prepared.json", {"success": True, "endpoint": state["endpoint"], "fixture_nonce": state["fixture_nonce"],
                                         "fixture_pid": os.getpid(), "interface": INTERFACE, "tunnel_name": tunnel_name})
        print(json.dumps({"success": True, "phase": "prepared", "endpoint": state["endpoint"], "fixture_pid": os.getpid()}), flush=True)
        stopped.wait()
        return 0
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
        for worker in workers:
            worker.join(timeout=2)
        if created:
            remove_carrier(results)
            # Before setconf succeeds the interface is still ours, with no configured key.
            key = command(["wg", "show", INTERFACE, "public-key"])
            if key not in (state["server_public_key"], "(none)"):
                raise RuntimeError("refusing to delete a WireGuard interface with changed ownership")
            command(["ip", "link", "delete", INTERFACE])
        for name in ("server.conf", "client.conf"):
            (results / name).unlink(missing_ok=True)
        state["closed"] = True
        save(results / "server-state.json", state)
        save(results / "server-cleanup.json", {"success": True, "interface_removed": True, "private_configs_removed": True})


def carrier_rule(table: str, arguments: list[str]):
    return command(["iptables", "-w", "2", "-t", table, *arguments])


def setup_carrier(results: Path) -> dict:
    state = owned_state(results)
    if not server_owned(state):
        raise RuntimeError("the WireGuard carrier is not owned by this test")
    if Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() != "1":
        raise RuntimeError("the test carrier requires existing ip_forward=1")
    metadata_path = results / "carrier-state.json"
    if metadata_path.exists():
        raise RuntimeError("carrier metadata already exists; refusing to install duplicate rules")
    command(["ip", "link", "set", "dev", INTERFACE, "mtu", "1000"])
    route = json.loads(command(["ip", "-j", "-4", "route", "get", FLOW_ENDPOINT]))[0]
    source = route.get("prefsrc", route.get("src"))
    if not source:
        raise RuntimeError("carrier SNAT source cannot be determined")
    name = "FTW_" + state["token"][:12]
    filter_rules = [
        ["-i", INTERFACE, "-s", CLIENT_ADDRESS + "/32", "-d", FLOW_ENDPOINT + "/32", "-p", "tcp", "--dport", str(FLOW_PORT), "-j", "ACCEPT"],
        ["-o", INTERFACE, "-s", FLOW_ENDPOINT + "/32", "-d", CLIENT_ADDRESS + "/32", "-p", "tcp", "--sport", str(FLOW_PORT),
         "-m", "conntrack", "--ctstate", "ESTABLISHED", "-j", "ACCEPT"],
    ]
    nat_rules = [["-s", CLIENT_ADDRESS + "/32", "-d", FLOW_ENDPOINT + "/32", "-o", route["dev"], "-p", "tcp", "--dport", str(FLOW_PORT),
                  "-j", "SNAT", "--to-source", source]]
    metadata = {"schema": SCHEMA, "name": name, "tables": {}}
    save(metadata_path, metadata)
    try:
        for table, hook, rules in (("filter", "FORWARD", filter_rules), ("nat", "POSTROUTING", nat_rules)):
            existing = carrier_rule(table, ["-S"])
            if re.search(r"^-N " + re.escape(name) + r"$", existing, re.MULTILINE):
                raise RuntimeError("the owned carrier chain name is already occupied")
            carrier_rule(table, ["-N", name])
            metadata["tables"][table] = {"hook": hook, "jump": False}
            save(metadata_path, metadata)
            for rule in rules:
                carrier_rule(table, ["-A", name, *rule])
            metadata["tables"][table]["expected"] = carrier_rule(table, ["-S", name]).splitlines()
            carrier_rule(table, ["-I", hook, "1", "-j", name])
            metadata["tables"][table]["jump"] = True
            save(metadata_path, metadata)
        return {"success": True, "interface": INTERFACE, "chain": name, "snat_source": source, "destination": FLOW_ENDPOINT + ":" + str(FLOW_PORT)}
    except Exception:
        remove_carrier(results)
        raise


def remove_carrier(results: Path):
    path = results / "carrier-state.json"
    if not path.exists():
        return
    state = owned_state(results)
    metadata = json.loads(path.read_text())
    if metadata.get("schema") != SCHEMA or metadata.get("name") != "FTW_" + state["token"][:12]:
        raise RuntimeError("carrier chain ownership metadata is invalid")
    name = metadata["name"]
    for table, info in list(metadata["tables"].items()):
        actual = carrier_rule(table, ["-S", name]).splitlines()
        if info.get("expected") and actual != info["expected"]:
            raise RuntimeError("carrier chain contents changed; refusing to delete it")
        if info["jump"]:
            carrier_rule(table, ["-D", info["hook"], "-j", name])
        carrier_rule(table, ["-F", name])
        carrier_rule(table, ["-X", name])
        del metadata["tables"][table]
        save(path, metadata)
    metadata["removed"] = True
    save(path, metadata)


def stop_server(results: Path) -> dict:
    state = owned_state(results)
    remove_carrier(results)
    if state["closed"]:
        return {"success": True, "already_closed": True}
    pid = state["fixture_pid"]
    process = Path(f"/proc/{pid}/cmdline")
    arguments = process.read_bytes().split(b"\0") if process.exists() else []
    if b"_wsl_prepare" not in arguments or str(results).encode() not in arguments:
        raise RuntimeError("fixture PID no longer identifies the owned server process")
    os.kill(pid, signal.SIGTERM)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        state = owned_state(results)
        if state["closed"]:
            return {"success": True, "interface_removed": True}
        time.sleep(0.2)
    raise TimeoutError("owned WireGuard fixture did not complete cleanup")


def preferences() -> bytes:
    output = bytearray()
    for key, value in (("enable_kernel_module", False), ("allow_remote_control_intents", True)):
        key_bytes = key.encode()
        entry = b"\x0a" + bytes([len(key_bytes)]) + key_bytes + b"\x12\x02\x08" + bytes([value])
        output.extend(b"\x0a" + bytes([len(entry)]) + entry)
    return bytes(output)


def android_snapshot(device: client_e2e.Device, uid: int) -> dict:
    result = client_e2e.snapshot(device)
    result["vpn_addresses"] = device.root("ip -4 -o address show")
    result["vpn_service"] = device.root("dumpsys activity services " + PACKAGE)
    result["connectivity"] = device.root("dumpsys connectivity")
    result["vpn_route_for_app"] = device.root(f"ip -4 route get {SERVER_ADDRESS} uid {uid}")
    result["flow_route_for_app"] = device.root(f"ip -4 route get 10.202.0.1 uid {uid}")
    return result


def vpn_interface(snapshot: dict) -> str:
    for line in snapshot["vpn_addresses"].splitlines():
        if re.search(r"\binet\s+" + re.escape(CLIENT_ADDRESS) + r"/32\b", line):
            return line.split()[1].split("@")[0]
    raise RuntimeError("WireGuard VPN address is not present on an Android interface")


def broadcast(device: client_e2e.Device, name: str, up: bool):
    direction = "UP" if up else "DOWN"
    device.root(shlex.join(["am", "broadcast", "-a", PACKAGE + ".action.SET_TUNNEL_" + direction,
                           "-n", RECEIVER, "--es", "tunnel", name]))


def execute_probe(args, device: client_e2e.Device, stage: str, nonce: str, label: str,
                  timeout: int = 15, stress: bool = False) -> tuple[int, dict]:
    invocation = [stage + "/flowtunnel_probe", "--target", SERVER_ADDRESS, "--expected-nonce", nonce,
                  "--uid", str(args.probe_uid), "--timeout-seconds", str(timeout)]
    if stress:
        invocation.append("--stress-large-udp")
    script = shlex.join(invocation) + " &\nprobe=$!\nprintf '%s\\n' \"$probe\" >" + shlex.quote(stage + "/probe.pid") + "\nwait \"$probe\"\n"
    if label == "vpn-before-flow":
        client_e2e.debug_snapshot(device, args.results, "debug-wireguard-before-probe", None)
    try:
        completed = subprocess.run(device.root_arguments("/system/bin/sh"), input=script, capture_output=True,
                                   text=True, encoding="utf-8", timeout=timeout * 6 + 15)
    finally:
        if label == "vpn-before-flow":
            client_e2e.debug_snapshot(device, args.results, "debug-wireguard-after-probe", None)
    (args.results / (label + ".stdout.json")).write_text(completed.stdout, encoding="utf-8")
    (args.results / (label + ".stderr.log")).write_text(completed.stderr, encoding="utf-8")
    result = json.loads(completed.stdout)
    save(args.results / (label + ".json"), result)
    return completed.returncode, result


def run_vpn_probe(args, device: client_e2e.Device, stage: str, nonce: str, label: str, timeout: int = 15) -> dict:
    code, result = execute_probe(args, device, stage, nonce, label, timeout)
    if code:
        raise RuntimeError(label + " failed; see the native probe JSON")
    client_e2e.verify_probe(result, args.probe_uid)
    return result


def observe_stress(args, device: client_e2e.Device, stage: str, nonce: str) -> dict:
    client_e2e.debug_snapshot(device, args.results, "debug-large-udp-stress-before", None)
    try:
        code, result = execute_probe(args, device, stage, nonce, "large-udp-stress", stress=True)
    finally:
        client_e2e.debug_snapshot(device, args.results, "debug-large-udp-stress-after", None)
    stress_case = next((item for item in result.get("cases", []) if item["name"] == "udp_concurrent_large_datagrams"), None)
    if stress_case is None or result.get("uid") != args.probe_uid:
        raise RuntimeError("the standalone stress probe did not execute its requested case and UID")
    if not stress_case["passed"] and "mismatch" in stress_case.get("error", "").lower():
        raise RuntimeError("the stress probe observed a UDP content mismatch")
    return {"carrier": "official WireGuard VPN", "native_probe_exit_code": code, "native_probe": result,
            "stress_case": stress_case, "required_for_functional_success": False}


def start_capture(device: client_e2e.Device, stage: str, name: str = "flow-loopback", interface: str = "lo") -> subprocess.Popen:
    capture_filter = "host 10.202.0.1 and (tcp or udp)" if interface == "lo" else f"tcp port {FLOW_PORT} and host {FLOW_ENDPOINT}"
    invocation = ["/system/bin/tcpdump", "-i", interface, "-s", "0", "-U", "-w", stage + "/" + name + ".pcap", capture_filter]
    script = (shlex.join(invocation) + " >" + shlex.quote(stage + "/" + name + ".log") + " 2>&1 &\n" +
              "capture=$!\nprintf '%s\\n' \"$capture\" >" + shlex.quote(stage + "/" + name + ".pid") + "\nwait \"$capture\"\n")
    process = subprocess.Popen(device.root_arguments("/system/bin/sh"), stdin=subprocess.PIPE,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True, encoding="utf-8")
    process.stdin.write(script)
    process.stdin.close()
    return process


def wait_capture(device: client_e2e.Device, stage: str, process: subprocess.Popen, name: str = "flow-loopback"):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        pid = device.read_optional(stage + "/" + name + ".pid")
        if re.fullmatch(r"[1-9][0-9]*", pid) and device.owns_process(int(pid), device.root("readlink -f /system/bin/tcpdump")):
            return
        if process.poll() is not None:
            raise RuntimeError("owned loopback tcpdump failed to start")
        time.sleep(0.1)
    raise TimeoutError("owned loopback tcpdump did not publish its PID")


def finish_capture(device: client_e2e.Device, stage: str, process: subprocess.Popen, results: Path,
                   name: str = "flow-loopback", interface: str = "lo") -> dict:
    remote_pcap = stage + "/" + name + ".pcap"
    text = device.read_optional(stage + "/" + name + ".pid")
    if not re.fullmatch(r"[1-9][0-9]*", text):
        raise RuntimeError("capture PID file is invalid")
    pid = int(text)
    executable = device.root("readlink -f /system/bin/tcpdump")
    def owns_capture():
        return device.owns_process(pid, executable) and remote_pcap in device.root(f"cat /proc/{pid}/cmdline")
    if owns_capture():
        device.root(f"kill -INT {pid}")
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        if owns_capture():
            device.root(f"kill -TERM {pid}")
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            if owns_capture():
                device.root(f"kill -KILL {pid}")
            process.terminate()
            process.wait(timeout=5)
    if owns_capture():
        raise RuntimeError("the owned tcpdump process remains running")
    completed = subprocess.run([*device.base, "exec-out", shlex.join(["su", "0", "cat", remote_pcap])],
                               capture_output=True, timeout=15)
    if completed.returncode:
        raise RuntimeError("owned loopback pcap could not be retrieved")
    data = completed.stdout
    (results / (name + ".pcap")).write_bytes(data)
    device.pull_optional(stage + "/" + name + ".log", results / (name + ".log"))
    endian = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">", b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}.get(data[:4])
    if endian is None or len(data) < 24:
        raise RuntimeError("loopback tcpdump output is not a complete pcap file")
    offset, packets = 24, 0
    while offset < len(data):
        if len(data) - offset < 16:
            raise RuntimeError("pcap ends inside a packet record header")
        length = struct.unpack_from(endian + "I", data, offset + 8)[0]
        offset += 16 + length
        if offset > len(data):
            raise RuntimeError("pcap ends inside a captured packet")
        packets += 1
    if not packets:
        raise RuntimeError("no real FlowTunnel TCP/UDP packets were captured on loopback")
    case_name = "real_flowtunnel_loopback_capture" if interface == "lo" else "real_flowtunnel_vpn_capture"
    return {"name": case_name, "passed": True, "interface": interface, "packets": packets,
            "bytes": len(data), "tcpdump_pid": pid, "pcap": str(results / (name + ".pcap"))}


def run_test(args) -> int:
    args.results = args.results.resolve()
    state = owned_state(args.results)
    device = client_e2e.Device(args.adb, args.serial)
    result = {"success": False, "probe_uid": args.probe_uid, "cases": [], "cleanup": [],
              "flow_carrier": "official WireGuard pure IP path over MuMu UDP NAT",
              "unverified": ["IPv6 application traffic and physical rooted handsets are not tested.",
                             "Native probes adopt the installed browser UID; browser UI traffic is not driven.",
                             "Default protected physical FakeTCP is blocked by MuMu proxy NAT; this test deliberately uses the WireGuard IP carrier."]}
    installed = staged = False
    stage = client_e2e.STAGE_PREFIX + secrets.token_hex(12)
    flow = None
    flow_log = None
    capture = None
    vpn_capture = None
    carrier_table = None
    carrier_android_rule = False
    started = time.monotonic()
    try:
        if device.root("pm list packages " + PACKAGE).strip() == "package:" + PACKAGE:
            raise RuntimeError("WireGuard is already installed; refusing to modify an existing app")
        if "userId=" + str(args.probe_uid) not in device.root("dumpsys package com.android.browser"):
            raise RuntimeError("the test UID does not identify the existing Android browser package")
        initial = android_snapshot(device, args.probe_uid)
        save(args.results / "android-before.json", initial)
        if re.search(r"NetworkAgentInfo.*\bVPN\b", initial["connectivity"]):
            raise RuntimeError("another Android VPN is already active; refusing to replace it")
        if CLIENT_ADDRESS in initial["vpn_addresses"] or initial["tun_present"]:
            raise RuntimeError("an interface already uses a test address or ft-client")
        result["carrier_setup"] = wsl(args, "_wsl_carrier")
        apk = args.apk.resolve()
        if not apk.is_file():
            raise RuntimeError("the official WireGuard APK must be downloaded before running")
        result["apk_sha256"] = hashlib.sha256(apk.read_bytes()).hexdigest()
        device.command("install", str(apk), timeout=60)
        installed = True
        package_info = device.root("dumpsys package " + PACKAGE)
        app_uid_match = re.search(r"\buserId=(\d+)", package_info)
        if not app_uid_match:
            raise RuntimeError("new WireGuard app UID cannot be determined")
        app_uid = app_uid_match.group(1)
        if int(app_uid) == args.probe_uid:
            raise RuntimeError("test traffic must use a UID different from WireGuard")
        result["wireguard_uid"] = int(app_uid)
        device.command("shell", "umask 077; mkdir " + shlex.quote(stage))
        staged = True
        preferences_path = args.results / "settings.preferences_pb"
        preferences_path.write_bytes(preferences())
        for local, name in ((args.probe, "flowtunnel_probe"), (args.results / "client.conf", "wireguard.conf"),
                            (preferences_path, "preferences.pb")):
            device.command("push", str(local.resolve()), stage + "/" + name)
        device.root("chown 0:0 " + shlex.join([stage, stage + "/flowtunnel_probe", stage + "/wireguard.conf", stage + "/preferences.pb"]) +
                    " && chmod 700 " + shlex.quote(stage) + " " + shlex.quote(stage + "/flowtunnel_probe") +
                    " && chmod 600 " + shlex.quote(stage + "/wireguard.conf"))
        device.root("am force-stop " + PACKAGE)
        files = "/data/user/0/" + PACKAGE + "/files"
        destination = files + "/" + state["tunnel_name"] + ".conf"
        preferences_destination = files + "/datastore/settings.preferences_pb"
        device.root("mkdir -p " + shlex.quote(files + "/datastore") + " && cp " + shlex.quote(stage + "/wireguard.conf") +
                    " " + shlex.quote(destination) + " && cp " + shlex.quote(stage + "/preferences.pb") + " " +
                    shlex.quote(preferences_destination) + " && chown -R " + app_uid + ":" + app_uid + " " + shlex.quote(files) +
                    " && chmod 600 " + shlex.quote(destination) + " " + shlex.quote(preferences_destination) +
                    " && restorecon -RF " + shlex.quote(files))
        device.root("cmd appops set " + PACKAGE + " ACTIVATE_VPN allow")
        device.root("am start -n " + PACKAGE + "/.activity.MainActivity")
        time.sleep(1)
        broadcast(device, state["tunnel_name"], True)
        deadline = time.monotonic() + 20
        active = None
        while time.monotonic() < deadline:
            active = android_snapshot(device, args.probe_uid)
            try:
                interface = vpn_interface(active)
                if "GoBackend$VpnService" in active["vpn_service"]:
                    break
            except RuntimeError:
                pass
            time.sleep(0.5)
        else:
            raise RuntimeError("the official WireGuard GoBackend VPN did not become active")
        if interface not in active["vpn_route_for_app"]:
            raise RuntimeError("browser UID does not route the WireGuard test address through the VPN")
        save(args.results / "android-vpn-active.json", active)
        if re.search(r"^8000:", "\n".join(active["rules"]), re.MULTILINE):
            raise RuntimeError("experimental route priority 8000 is occupied")
        for line in active["routes"]:
            if line.startswith("default ") and re.search(r"\bdev\s+" + re.escape(interface) + r"\b", line):
                match = re.search(r"\btable\s+([A-Za-z0-9_-]+)\b", line)
                if match:
                    carrier_table = match.group(1)
                    break
        if carrier_table is None:
            raise RuntimeError("the WireGuard VPN route table cannot be determined")
        device.root(shlex.join(["ip", "-4", "rule", "add", "priority", "8000", "to", FLOW_ENDPOINT + "/32", "lookup", carrier_table]))
        carrier_android_rule = True
        result["protected_outer_experimental_route"] = device.root(f"ip -4 route get {FLOW_ENDPOINT} mark 0x20000 uid 0")
        if interface not in result["protected_outer_experimental_route"]:
            raise RuntimeError("protected FlowTunnel outer traffic does not enter the experimental WireGuard carrier")
        before = wsl(args, "_wsl_stats")
        probe = run_vpn_probe(args, device, stage, state["fixture_nonce"], "vpn-before-flow")
        after = wsl(args, "_wsl_stats")
        if not after["latest_handshake"] or after["received_bytes"] <= before["received_bytes"] or after["sent_bytes"] <= before["sent_bytes"]:
            raise RuntimeError("WireGuard peer did not establish a handshake and transfer probe traffic")
        result["cases"].append({"name": "wireguard_go_vpn_before_flow", "passed": True, "probe": probe, "peer": after})
        capture = start_capture(device, stage)
        wait_capture(device, stage, capture)
        vpn_capture = start_capture(device, stage, "flow-vpn", interface)
        wait_capture(device, stage, vpn_capture, "flow-vpn")
        flow_results = args.results / "flowtunnel"
        flow_results.mkdir(exist_ok=True)
        marker = flow_results / "probes-complete.json"
        if marker.exists():
            raise RuntimeError("a stale FlowTunnel hold marker exists; use fresh results")
        flow_log = (args.results / "flowtunnel-host.log").open("w", encoding="utf-8")
        flow = subprocess.Popen([sys.executable, str(Path(client_e2e.__file__).resolve()), "--adb", args.adb, "--serial", args.serial,
                                 "--exe", str(args.exe.resolve()), "--probe", str(args.probe.resolve()), "--config", str(args.flow_config.resolve()),
                                 "--results", str(flow_results), "--expected-nonce", args.flow_nonce, "--probe-uid", str(args.probe_uid),
                                 "--hold-after-probe-seconds", "10"], stdout=flow_log, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline and not marker.exists():
            if flow.poll() is not None:
                raise RuntimeError("FlowTunnel test failed before its verified coexistence window")
            time.sleep(0.1)
        if not marker.exists():
            raise TimeoutError("FlowTunnel probes did not reach the coexistence window")
        hold = json.loads(marker.read_text())
        client_pid = hold["client_pid"]
        executable = hold["staging_directory"] + "/flowtunnel"
        coexist_before = android_snapshot(device, args.probe_uid)
        if not device.owns_process(client_pid, executable) or not coexist_before["tun_present"] or vpn_interface(coexist_before) != interface:
            raise RuntimeError("both owned FlowTunnel and WireGuard interfaces must be live during the probe")
        if "ft-client" not in coexist_before["flow_route_for_app"] or interface not in coexist_before["vpn_route_for_app"]:
            raise RuntimeError("the browser UID does not have separate FlowTunnel and VPN destination routes")
        save(args.results / "android-coexist-before.json", coexist_before)
        peer_before = wsl(args, "_wsl_stats")
        concurrent_probe = run_vpn_probe(args, device, stage, state["fixture_nonce"], "vpn-during-flow", timeout=5)
        coexist_after = android_snapshot(device, args.probe_uid)
        peer_after = wsl(args, "_wsl_stats")
        save(args.results / "android-coexist-after.json", coexist_after)
        if not device.owns_process(client_pid, executable) or not coexist_after["tun_present"] or vpn_interface(coexist_after) != interface:
            raise RuntimeError("FlowTunnel stopped before the simultaneous VPN probe completed")
        if peer_after["received_bytes"] <= peer_before["received_bytes"] or peer_after["sent_bytes"] <= peer_before["sent_bytes"]:
            raise RuntimeError("simultaneous WireGuard probe did not increase both peer counters")
        result["cases"].append({"name": "simultaneous_flowtunnel_and_wireguard", "passed": True, "probe": concurrent_probe,
                                "client_pid": client_pid, "vpn_interface": interface, "peer_before": peer_before, "peer_after": peer_after})
        if flow.wait(timeout=30):
            raise RuntimeError("FlowTunnel test or its cleanup failed; see flowtunnel/result.json")
        flow_result = json.loads((flow_results / "result.json").read_text())
        if not flow_result["success"]:
            raise RuntimeError("FlowTunnel did not report complete E2E success")
        result["cases"].append({"name": "flowtunnel_app_uid_e2e_and_cleanup", "passed": True, "result": flow_result})
        result["cases"].append(finish_capture(device, stage, capture, args.results))
        capture = None
        result["cases"].append(finish_capture(device, stage, vpn_capture, args.results, "flow-vpn", interface))
        vpn_capture = None
        final_probe = run_vpn_probe(args, device, stage, state["fixture_nonce"], "vpn-after-flow")
        result["cases"].append({"name": "wireguard_vpn_after_flow_cleanup", "passed": True, "probe": final_probe,
                                "peer": wsl(args, "_wsl_stats")})
        if args.stress_large_udp:
            result["large_udp_stress_observation"] = observe_stress(args, device, stage, state["fixture_nonce"])
        result["success"] = True
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        try:
            result["wireguard_peer_on_failure"] = wsl(args, "_wsl_stats")
        except Exception:
            pass
        print("FAIL coexist: " + result["error"], flush=True)
    finally:
        if flow is not None and flow.poll() is None:
            flow.terminate()
            try:
                flow.wait(timeout=25)
            except subprocess.TimeoutExpired:
                flow.kill()
                flow.wait(timeout=5)
            result["success"] = False
        if flow_log is not None:
            flow_log.close()
        if capture is not None:
            try:
                result["cases"].append(finish_capture(device, stage, capture, args.results))
            except Exception as exc:
                result["success"] = False
                result["cleanup"].append({"name": "loopback_capture", "passed": False, "error": str(exc)})
        if vpn_capture is not None:
            try:
                result["cases"].append(finish_capture(device, stage, vpn_capture, args.results, "flow-vpn", interface))
            except Exception as exc:
                result["success"] = False
                result["cleanup"].append({"name": "vpn_capture", "passed": False, "error": str(exc)})
        if staged:
            try:
                client_e2e.finish_probe(device, stage)
                for name in ("flowtunnel_probe", "wireguard.conf", "preferences.pb", "probe.pid", "flow-loopback.pid", "flow-loopback.pcap",
                             "flow-loopback.log", "flow-vpn.pid", "flow-vpn.pcap", "flow-vpn.log"):
                    device.root("rm -f -- " + shlex.quote(stage + "/" + name))
                device.root("rmdir -- " + shlex.quote(stage))
                result["cleanup"].append({"name": "private_android_staging", "passed": True})
            except Exception as exc:
                result["success"] = False
                result["cleanup"].append({"name": "private_android_staging", "passed": False, "error": str(exc)})
        if installed:
            try:
                if carrier_android_rule:
                    device.root(shlex.join(["ip", "-4", "rule", "delete", "priority", "8000", "to", FLOW_ENDPOINT + "/32", "lookup", carrier_table]))
                    carrier_android_rule = False
                broadcast(device, state["tunnel_name"], False)
                device.root("am force-stop " + PACKAGE)
                device.command("uninstall", PACKAGE, timeout=30)
                snapshot_after = android_snapshot(device, args.probe_uid)
                save(args.results / "android-after-cleanup.json", snapshot_after)
                removed = CLIENT_ADDRESS not in snapshot_after["vpn_addresses"] and not snapshot_after["tun_present"]
                if not removed:
                    raise RuntimeError("a test VPN or FlowTunnel interface remains after app removal")
                result["cleanup"].append({"name": "new_wireguard_app_and_vpn", "passed": True})
            except Exception as exc:
                result["success"] = False
                result["cleanup"].append({"name": "new_wireguard_app_and_vpn", "passed": False, "error": str(exc)})
        try:
            result["cleanup"].append({"name": "wsl_wireguard_fixture", "passed": wsl(args, "_wsl_cleanup")["success"]})
        except Exception as exc:
            result["success"] = False
            result["cleanup"].append({"name": "wsl_wireguard_fixture", "passed": False, "error": str(exc)})
        result["seconds"] = round(time.monotonic() - started, 3)
        save(args.results / "coexist-result.json", result)
        print("Result: " + str(args.results / "coexist-result.json"), flush=True)
    return 0 if result["success"] else 1


def main() -> int:
    if len(sys.argv) >= 3 and sys.argv[1].startswith("_wsl_"):
        mode, results = sys.argv[1], Path(sys.argv[2]).resolve()
        if mode == "_wsl_prepare":
            return prepare_server(results)
        if mode == "_wsl_stats":
            print(json.dumps(server_stats(results)))
            return 0
        if mode == "_wsl_cleanup":
            print(json.dumps(stop_server(results)))
            return 0
        if mode == "_wsl_carrier":
            print(json.dumps(setup_carrier(results)))
            return 0
        raise ValueError("unknown WSL mode")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "run", "cleanup"))
    parser.add_argument("--results", required=True, type=Path, help="Use a fresh directory; prepare stays in the foreground")
    parser.add_argument("--wsl", default="Debian")
    parser.add_argument("--adb")
    parser.add_argument("--serial")
    parser.add_argument("--exe", type=Path)
    parser.add_argument("--probe", type=Path)
    parser.add_argument("--flow-config", type=Path)
    parser.add_argument("--flow-nonce")
    parser.add_argument("--probe-uid", type=int, default=10023)
    parser.add_argument("--apk", type=Path, default=Path(__file__).resolve().parents[1] / "third_party/android/com.wireguard.android-1.0.20260315.apk")
    parser.add_argument("--stress-large-udp", action="store_true",
                        help="Run one separate large UDP stress observation after the functional checks")
    args = parser.parse_args()
    args.results = args.results.resolve()
    if args.action == "prepare":
        return subprocess.call(["wsl.exe", "-d", args.wsl, "-u", "root", "--exec", "python3", wsl_path(Path(__file__)),
                                "_wsl_prepare", wsl_path(args.results)])
    if args.action == "cleanup":
        print(json.dumps(wsl(args, "_wsl_cleanup")))
        return 0
    if not all((args.adb, args.serial, args.exe, args.probe, args.flow_config, args.flow_nonce)):
        parser.error("run requires adb, serial, exe, probe, flow-config and flow-nonce")
    return run_test(args)


if __name__ == "__main__":
    raise SystemExit(main())
