"""Exercise a rooted Android TUN client against a separately managed server."""

from __future__ import annotations

import argparse
import ipaddress
import json
from pathlib import Path
import re
import secrets
import shlex
import signal
import subprocess
import time
import tomllib
from datetime import datetime, timezone


TUN_NAME = "ft-client"
STAGE_PREFIX = "/data/local/tmp/flowtunnel-e2e-"


class Device:
    def __init__(self, adb: str, serial: str):
        self.base = [adb, "-s", serial]

    def command(self, *arguments: str, timeout: int = 15) -> subprocess.CompletedProcess:
        completed = subprocess.run([*self.base, *arguments], capture_output=True, text=True, encoding="utf-8", timeout=timeout)
        if completed.returncode:
            raise RuntimeError(f"adb {arguments[0]} exited {completed.returncode}: {completed.stderr.strip()}")
        return completed

    def root_arguments(self, *command: str) -> list[str]:
        return [*self.base, "shell", shlex.join(["su", "0", *command])]

    def root(self, script: str, timeout: int = 15) -> str:
        completed = subprocess.run(self.root_arguments("/system/bin/sh"), input=script + "\n",
                                   capture_output=True, text=True, encoding="utf-8", timeout=timeout)
        if completed.returncode:
            raise RuntimeError(f"Android root command exited {completed.returncode}: {completed.stderr.strip()}")
        return completed.stdout.strip()

    def read_optional(self, remote: str) -> str:
        path = shlex.quote(remote)
        return self.root(f"if [ -f {path} ]; then cat {path}; fi")

    def owns_process(self, pid: int, executable: str) -> bool:
        return self.root(f"readlink /proc/{pid}/exe 2>/dev/null || true") == executable

    def pull_optional(self, remote: str, local: Path) -> bool:
        if self.root(f"if [ -f {shlex.quote(remote)} ]; then printf yes; fi") != "yes":
            return False
        local.write_text(self.root("cat " + shlex.quote(remote)) + "\n", encoding="utf-8")
        return True


def snapshot(device: Device) -> dict:
    links = device.root("ip link show")
    rules = device.root("ip -4 rule show")
    routes = device.root("ip -4 route show table all")
    firewall = device.root("iptables -w 2 -t filter -S")
    return {
        "tun_present": bool(re.search(r"^\d+:\s+ft-client(?:@[^:]+)?:", links, re.MULTILINE)),
        "chains": sorted(line.split()[1] for line in firewall.splitlines() if line.startswith("-N ")),
        "rules": rules.splitlines(),
        "routes": routes.splitlines(),
    }


def destination_rule(line: str, virtual_ip: str) -> bool:
    return bool(re.search(r"\bto\s+" + re.escape(virtual_ip) + r"(?:/32)?(?:\s|$)", line))


def debug_snapshot(device: Device, results: Path, label: str, pid: int | None):
    observation = {"client_pid": pid, "collected_at": datetime.now(timezone.utc).isoformat(), "tools": {}}
    commands = {
        "nfnetlink_queue": "cat /proc/net/netfilter/nfnetlink_queue",
        "snmp": "cat /proc/net/snmp",
        "udp": "cat /proc/net/udp",
        "udp6": "cat /proc/net/udp6",
        "netlink": "cat /proc/net/netlink",
        "softnet_stat": "cat /proc/net/softnet_stat",
        "udp_socket_memory": "ss -u -a -n -m -p",
        "link_counters": "ip -s link",
        "wireguard_package": "dumpsys package com.wireguard.android",
    }
    for name, command in commands.items():
        try:
            observation["tools"][name] = {"output": device.root(command)}
        except Exception as error:
            observation["tools"][name] = {"error": str(error)}
    package = observation["tools"]["wireguard_package"].get("output", "")
    match = re.search(r"\buserId=(\d+)", package)
    wireguard_uid = int(match.group(1)) if match else None
    observation["wireguard_uid"] = wireguard_uid
    queues = []
    for line in observation["tools"]["nfnetlink_queue"].get("output", "").splitlines():
        fields = line.split()
        if len(fields) >= 8 and all(field.isdigit() for field in fields[:8]):
            queues.append(dict(zip(("queue_number", "peer_port_id", "queue_total", "copy_mode", "copy_range", "queue_dropped", "user_dropped", "sequence"),
                                   map(int, fields[:8]))))
    observation["nfqueue_counters"] = queues
    udp_sockets = []
    for family in ("udp", "udp6"):
        for line in observation["tools"][family].get("output", "").splitlines()[1:]:
            fields = line.split()
            if len(fields) >= 10:
                try:
                    udp_sockets.append({"family": family, "local_address_hex": fields[1], "port": int(fields[1].split(":")[1], 16),
                                        "uid": int(fields[7]), "inode": fields[9], "drops": int(fields[-1])})
                except ValueError:
                    pass
    observation["wireguard_udp_sockets"] = [item for item in udp_sockets if item["uid"] == wireguard_uid]
    try:
        (results / (label + ".json")).write_text(json.dumps(observation, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    except Exception as error:
        print(f"Debug snapshot could not be saved: {error}", flush=True)


def owned_policy(before: dict, during: dict, virtual_ip: str) -> dict:
    new_rules = [line for line in during["rules"] if line not in before["rules"] and destination_rule(line, virtual_ip)]
    tables = sorted({match.group(1) for line in new_rules if (match := re.search(r"\b(?:lookup|table)\s+(\d+)\b", line))})
    routes = [line for line in during["routes"] if line not in before["routes"] and re.search(r"\bdev\s+ft-client(?:\s|$)", line)]
    return {"rules": new_rules, "tables": tables, "routes": routes}


def clean_stage(device: Device, stage: str):
    if not re.fullmatch(re.escape(STAGE_PREFIX) + r"[0-9a-f]{24}", stage):
        raise RuntimeError("refusing to remove a directory outside the owned Android staging path")
    allowed = {"flowtunnel", "flowtunnel_probe", "client.toml", "runner.sh", "client.pid", "client.exit", "client.log", "probe.pid"}
    entries = set(device.root("ls -A " + shlex.quote(stage)).splitlines())
    if entries - allowed:
        raise RuntimeError("unexpected files exist in the owned staging directory; preserving it")
    for name in sorted(entries):
        device.root("rm -- " + shlex.quote(stage + "/" + name))
    device.root("rmdir -- " + shlex.quote(stage))


def wait_for_client(device: Device, stage: str, runner: subprocess.Popen, timeout: int = 30) -> int:
    deadline = time.monotonic() + timeout
    pid = None
    while time.monotonic() < deadline:
        text = device.read_optional(stage + "/client.pid")
        if text:
            if not re.fullmatch(r"[1-9][0-9]*", text) or int(text) < 2:
                raise RuntimeError("client PID file is invalid")
            pid = int(text)
        log = device.read_optional(stage + "/client.log")
        if "client ready" in log.lower():
            if pid is None or not device.owns_process(pid, stage + "/flowtunnel"):
                raise RuntimeError("ready log is not associated with the owned running client")
            return pid
        if device.read_optional(stage + "/client.exit") or runner.poll() is not None:
            raise RuntimeError("client exited before ready; see client.log")
        time.sleep(0.3)
    raise TimeoutError("Android client did not become ready in 30 seconds")


def stop_client(device: Device, stage: str, pid: int | None) -> dict:
    if pid is None:
        text = device.read_optional(stage + "/client.pid")
        if re.fullmatch(r"[1-9][0-9]*", text) and int(text) >= 2:
            pid = int(text)
    result = {"name": "sigterm_graceful_shutdown", "pid": pid, "method": "already_exited", "passed": False}
    if pid is not None and device.owns_process(pid, stage + "/flowtunnel"):
        device.root(f"kill -TERM {pid}")
        result["method"] = "sigterm"
    deadline = time.monotonic() + 15
    code = ""
    while time.monotonic() < deadline:
        code = device.read_optional(stage + "/client.exit")
        if code:
            break
        if pid is None:
            break
        time.sleep(0.3)
    if not code and pid is not None and device.owns_process(pid, stage + "/flowtunnel"):
        device.root(f"kill -KILL {pid}")
        result["method"] = "sigkill"
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            code = device.read_optional(stage + "/client.exit")
            if code:
                break
            time.sleep(0.3)
    result["exit_code"] = int(code) if re.fullmatch(r"[0-9]+", code) else None
    result["exited"] = pid is None or not device.owns_process(pid, stage + "/flowtunnel")
    result["passed"] = result["method"] == "sigterm" and result["exit_code"] == 0 and result["exited"]
    return result


def finish_probe(device: Device, stage: str) -> dict | None:
    text = device.read_optional(stage + "/probe.pid")
    if not text:
        return None
    if not re.fullmatch(r"[1-9][0-9]*", text) or int(text) < 2:
        raise RuntimeError("probe PID file is invalid")
    pid = int(text)
    method = "already_exited"
    if device.owns_process(pid, stage + "/flowtunnel_probe"):
        method = "sigterm"
        device.root(f"kill -TERM {pid}")
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and device.owns_process(pid, stage + "/flowtunnel_probe"):
            time.sleep(0.2)
        if device.owns_process(pid, stage + "/flowtunnel_probe"):
            method = "sigkill"
            device.root(f"kill -KILL {pid}")
    exited = not device.owns_process(pid, stage + "/flowtunnel_probe")
    return {"name": "probe_process", "pid": pid, "method": method, "exited": exited, "passed": exited}


def verify_probe(probe: dict, expected_uid: int):
    if not probe.get("success"):
        raise RuntimeError("Android socket probes failed; see probe.json")
    if probe.get("uid") != expected_uid or probe.get("euid") != expected_uid:
        raise RuntimeError("socket probes did not execute under the requested Android UID")
    cases = {item["name"]: item for item in probe["cases"]}
    for name in ("tcp_concurrent_binary_streams", "udp_independent_sessions"):
        sessions = cases[name]["details"]
        if len(sessions) != 4 or len({item["local_endpoint"]["port"] for item in sessions}) != 4:
            raise RuntimeError(f"{name} did not use four distinct local source ports")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adb", required=True, help="Use the executable associated with the existing adb server")
    parser.add_argument("--serial", required=True)
    parser.add_argument("--exe", required=True, type=Path, help="Android FlowTunnel ELF matching the device ABI")
    parser.add_argument("--probe", required=True, type=Path, help="Android flowtunnel_probe ELF")
    parser.add_argument("--config", required=True, type=Path, help="Private client TOML; copied without logging its key")
    parser.add_argument("--results", required=True, type=Path)
    parser.add_argument("--expected-nonce", required=True)
    parser.add_argument("--probe-uid", type=int, default=10000, help="Run socket probes under this UID; default simulates an application")
    parser.add_argument("--timeout-seconds", type=int, default=15)
    parser.add_argument("--hold-after-probe-seconds", type=int, default=0,
                        help="Keep the verified client running briefly for a simultaneous VPN probe")
    args = parser.parse_args()
    if args.probe_uid < 0 or not 1 <= args.timeout_seconds <= 120:
        parser.error("probe UID must be nonnegative and timeout must be 1..120 seconds")
    if not 0 <= args.hold_after_probe_seconds <= 60:
        parser.error("hold duration must be 0..60 seconds")
    for path in (args.exe, args.probe, args.config):
        if not path.is_file():
            parser.error(f"required file is missing: {path}")
    config = tomllib.loads(args.config.read_text(encoding="utf-8-sig"))
    if config.get("mode") != "client":
        parser.error("the private configuration must select client mode")
    virtual_ip = str(ipaddress.IPv4Address(config.get("virtual_ip", "10.200.0.1")))
    results = args.results.resolve()
    results.mkdir(parents=True, exist_ok=True)
    stage = STAGE_PREFIX + secrets.token_hex(12)
    device = Device(args.adb, args.serial)
    started = time.monotonic()
    result = {"success": False, "serial": args.serial, "virtual_ip": virtual_ip, "probe_uid": args.probe_uid,
              "staging_directory": stage, "cases": [], "cleanup": [],
              "unverified": ["The probe uses POSIX sockets under a selected UID; it is not an installed Android app.",
                             "An existing VPN must be managed separately to test simultaneous VPN operation."]}
    staged = False
    runner = None
    runner_output = None
    pid = None
    before = during = None
    policy = {"rules": [], "tables": [], "routes": []}
    resources_clean = False
    exited = False

    def interrupted(signum, _frame):
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        raise RuntimeError(f"Android test interrupted by signal {signum}")

    signal.signal(signal.SIGINT, interrupted)
    signal.signal(signal.SIGTERM, interrupted)
    try:
        if device.root("id -u") != "0":
            raise PermissionError("the selected Android device does not grant root through su 0")
        before = snapshot(device)
        result["resources_before"] = before
        if before["tun_present"]:
            raise RuntimeError("ft-client already exists; refusing to interfere with another client")
        device.command("shell", "umask 077; mkdir " + shlex.quote(stage))
        staged = True
        for source, name in ((args.exe, "flowtunnel"), (args.probe, "flowtunnel_probe"), (args.config, "client.toml")):
            device.command("push", str(source.resolve()), stage + "/" + name)
        runner_path = results / "runner.sh"
        runner_path.write_text(
            "#!/system/bin/sh\numask 077\n" +
            shlex.quote(stage + "/flowtunnel") + " run " + shlex.quote(stage + "/client.toml") +
            " >" + shlex.quote(stage + "/client.log") + " 2>&1 &\n" +
            "client=$!\nprintf '%s\\n' \"$client\" >" + shlex.quote(stage + "/client.pid") + "\n" +
            "wait \"$client\"\nstatus=$?\nprintf '%s\\n' \"$status\" >" + shlex.quote(stage + "/client.exit") +
            "\nexit \"$status\"\n", encoding="utf-8", newline="\n")
        device.command("push", str(runner_path), stage + "/runner.sh")
        uploaded = [stage, *(stage + "/" + name for name in ("flowtunnel", "flowtunnel_probe", "client.toml", "runner.sh"))]
        device.root("chown 0:0 " + shlex.join(uploaded) + " && chmod 700 " + shlex.quote(stage) + " " +
                    shlex.quote(stage + "/flowtunnel") + " " + shlex.quote(stage + "/flowtunnel_probe") +
                    " && chmod 600 " + shlex.quote(stage + "/client.toml") + " " + shlex.quote(stage + "/runner.sh"))
        runner_output = (results / "adb-runner.log").open("w", encoding="utf-8")
        runner = subprocess.Popen(device.root_arguments("/system/bin/sh", stage + "/runner.sh"),
                                  stdout=runner_output, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        pid = wait_for_client(device, stage, runner)
        result["client_pid"] = pid
        print(f"Android client ready pid={pid} virtual_ip={virtual_ip} probe_uid={args.probe_uid}", flush=True)
        during = snapshot(device)
        result["resources_during"] = during
        policy = owned_policy(before, during, virtual_ip)
        result["owned_android_policy"] = policy
        route_case = {"name": "android_destination_policy_route", "passed": bool(policy["rules"] and policy["tables"] and policy["routes"])}
        result["cases"].append(route_case)
        if not route_case["passed"]:
            raise RuntimeError("client does not have an observed destination-specific Android policy rule and TUN route")
        debug_snapshot(device, results, "debug-before-probe", pid)
        command = [stage + "/flowtunnel_probe", "--target", virtual_ip, "--expected-nonce", args.expected_nonce,
                   "--uid", str(args.probe_uid), "--timeout-seconds", str(args.timeout_seconds)]
        probe_script = (shlex.join(command) + " &\nprobe=$!\nprintf '%s\\n' \"$probe\" >" +
                        shlex.quote(stage + "/probe.pid") + "\nwait \"$probe\"\n")
        completed = subprocess.run(device.root_arguments("/system/bin/sh"), input=probe_script,
                                   capture_output=True, text=True, encoding="utf-8",
                                   timeout=args.timeout_seconds * 6 + 15)
        (results / "probe.stdout.json").write_text(completed.stdout, encoding="utf-8")
        (results / "probe.stderr.log").write_text(completed.stderr, encoding="utf-8")
        probe = json.loads(completed.stdout)
        (results / "probe.json").write_text(json.dumps(probe, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        result["probe_exit_code"] = completed.returncode
        result["probe"] = probe
        result["cases"].extend(probe.get("cases", []))
        if completed.returncode:
            raise RuntimeError(f"Android socket probes exited {completed.returncode}; see probe.json")
        verify_probe(probe, args.probe_uid)
        if args.hold_after_probe_seconds:
            (results / "probes-complete.json").write_text(json.dumps({"client_pid": pid, "staging_directory": stage,
                                                                      "hold_seconds": args.hold_after_probe_seconds}) + "\n",
                                                         encoding="utf-8")
            print(f"Android probes passed; holding client pid={pid} seconds={args.hold_after_probe_seconds}", flush=True)
            time.sleep(args.hold_after_probe_seconds)
        result["success"] = True
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        print(f"FAIL Android: {result['error']}", flush=True)
    finally:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        if staged and runner is not None:
            debug_snapshot(device, results, "debug-before-client-stop", pid)
            try:
                probe_cleanup = finish_probe(device, stage)
                if probe_cleanup is not None:
                    result["cleanup"].append(probe_cleanup)
                    result["success"] = result["success"] and probe_cleanup["passed"]
            except Exception as exc:
                result["success"] = False
                result["cleanup"].append({"name": "probe_process", "passed": False, "error": str(exc)})
            try:
                stopped = stop_client(device, stage, pid)
                exited = stopped["exited"]
                pid = stopped["pid"]
                result["cleanup"].append(stopped)
                result["cases"].append(stopped)
                result["success"] = result["success"] and stopped["passed"]
            except Exception as exc:
                result["success"] = False
                result["cleanup"].append({"name": "client_process", "passed": False, "error": str(exc)})
            try:
                after = snapshot(device)
                result["resources_after"] = after
                owned_chains = {f"FTI_{pid}", f"FTO_{pid}", f"FTF_{pid}"} if pid is not None else set()
                remaining_chains = sorted(owned_chains & set(after["chains"]))
                remaining_rules = [line for line in after["rules"] if line in policy["rules"] or
                                   (line not in before["rules"] and destination_rule(line, virtual_ip))]
                remaining_routes = [line for line in after["routes"] if re.search(r"\bdev\s+ft-client(?:\s|$)", line)]
                remaining_tables = {table: [line for line in after["routes"] if re.search(r"\btable\s+" + table + r"(?:\s|$)", line)]
                                    for table in policy["tables"]}
                remaining_tables = {table: routes for table, routes in remaining_tables.items() if routes}
                resources_clean = not after["tun_present"] and not remaining_chains and not remaining_rules and not remaining_routes and not remaining_tables
                cleanup = {"name": "client_resources", "passed": resources_clean, "remaining_chains": remaining_chains,
                           "remaining_rules": remaining_rules, "remaining_routes": remaining_routes,
                           "remaining_tables": remaining_tables, "tun_removed": not after["tun_present"]}
                result["cleanup"].append(cleanup)
                result["cases"].append(cleanup)
                result["success"] = result["success"] and resources_clean
            except Exception as exc:
                result["success"] = False
                result["cleanup"].append({"name": "client_resources", "passed": False, "error": str(exc)})
            try:
                device.pull_optional(stage + "/client.log", results / "client.log")
                device.pull_optional(stage + "/client.exit", results / "client.exit")
            except Exception as exc:
                result["cleanup"].append({"name": "client_logs", "error": str(exc)})
            try:
                runner.wait(timeout=5)
            except subprocess.TimeoutExpired:
                runner.terminate()
                try:
                    runner.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    runner.kill()
                    runner.wait(timeout=5)
                result["success"] = False
                result["cleanup"].append({"name": "adb_runner", "passed": False, "error": "owned adb shell did not exit normally"})
        if runner_output is not None:
            runner_output.close()
        if staged:
            try:
                if runner is None or (exited and resources_clean):
                    clean_stage(device, stage)
                    result["cleanup"].append({"name": "private_staging_directory", "passed": True})
                else:
                    result["cleanup"].append({"name": "private_staging_directory", "passed": False,
                                              "error": "preserved for inspection because client or resource cleanup was not confirmed"})
            except Exception as exc:
                result["success"] = False
                result["cleanup"].append({"name": "private_staging_directory", "passed": False, "error": str(exc)})
        result["passed_cases"] = sum(bool(item.get("passed")) for item in result["cases"])
        result["total_cases"] = len(result["cases"])
        result["seconds"] = round(time.monotonic() - started, 3)
        (results / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"Result: {results / 'result.json'}", flush=True)
    return 0 if result["success"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
