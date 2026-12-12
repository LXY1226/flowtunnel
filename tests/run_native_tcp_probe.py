"""Capture two 200 MiB native HTTP downloads on the Windows loopback adapter."""

import argparse
from datetime import datetime
import json
from pathlib import Path
import subprocess
import sys
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", required=True, type=Path)
    parser.add_argument("--dumpcap", type=Path, default=Path(r"C:\Program Files\Wireshark\dumpcap.exe"))
    parser.add_argument("--tshark", type=Path, default=Path(r"C:\Program Files\Wireshark\tshark.exe"))
    args = parser.parse_args()
    if not args.results.is_absolute():
        parser.error("--results must be absolute")
    if args.results.exists():
        parser.error("use a new results directory so earlier captures are preserved")
    args.results.mkdir(parents=True)
    scripts = Path(__file__).resolve().parent
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    server = capture = None
    logs = []
    report = {"success": False, "started_at": datetime.now().astimezone().isoformat(), "cases": []}
    try:
        server_log = (args.results / "server.log").open("w", encoding="utf-8")
        logs.append(server_log)
        ready = args.results / "server-ready.json"
        server = subprocess.Popen([
            sys.executable, "-u", str(scripts / "http_transfer.py"), "server", "--port", "0",
            "--ready-file", str(ready), "--results", str(args.results / "server-transfers.json")
        ], stdout=server_log, stderr=subprocess.STDOUT, creationflags=flags)
        deadline = time.monotonic() + 10
        while not ready.exists():
            if server.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError("HTTP server did not start; see server.log")
            time.sleep(0.05)
        port = json.loads(ready.read_text(encoding="utf-8"))["port"]
        report["server_port"] = port
        for name, delay in (("fast", 0), ("slow", 5)):
            pcap = args.results / f"{name}.pcapng"
            capture_log = (args.results / f"{name}-capture.log").open("w", encoding="utf-8")
            logs.append(capture_log)
            capture = subprocess.Popen([
                str(args.dumpcap), "-q", "-i", r"\Device\NPF_Loopback", "-f", f"tcp port {port}",
                "-s", "128", "-B", "64", "-a", "duration:20", "-w", str(pcap)
            ], stdout=capture_log, stderr=subprocess.STDOUT, creationflags=flags)
            deadline = time.monotonic() + 5
            while not pcap.exists() or pcap.stat().st_size == 0:
                if capture.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(f"Capture did not start; see {name}-capture.log")
                time.sleep(0.05)
            client_file = args.results / f"{name}-client.json"
            subprocess.run([
                sys.executable, str(scripts / "http_transfer.py"), "client",
                "--url", f"http://127.0.0.1:{port}/download", "--expected-mib", "200",
                "--read-delay-ms", str(delay), "--results", str(client_file)
            ], check=True, timeout=60, creationflags=flags)
            if capture.wait(timeout=25) != 0:
                raise RuntimeError(f"Capture failed; see {name}-capture.log")
            capture = None
            analysis_file = args.results / f"{name}-analysis.json"
            subprocess.run([
                sys.executable, str(scripts / "analyze_tcp_capture.py"), "--capture", str(pcap),
                "--server-port", str(port), "--tshark", str(args.tshark), "--results", str(analysis_file)
            ], check=True, timeout=30, creationflags=flags)
            stream = json.loads(analysis_file.read_text(encoding="utf-8"))["selected_stream"]
            client = json.loads(client_file.read_text(encoding="utf-8"))
            if (not stream["complete_syn_handshake_observed"] or
                    stream["server_to_client"]["fin_packets"] != 1 or
                    stream["client_to_server"]["fin_packets"] != 1 or
                    stream["server_to_client"]["sum_tcp_payload_bytes_including_retransmissions"] < client["received_bytes"]):
                raise RuntimeError(f"{name} capture is incomplete; no full-transfer conclusion is valid")
            report["cases"].append({"name": name, "success": client["success"],
                                    "received_bytes": client["received_bytes"], "sha256": client["sha256"],
                                    "analysis": str(analysis_file), "capture": str(pcap)})
        if len({case["sha256"] for case in report["cases"]}) != 1:
            raise RuntimeError("Download contents differ")
        report["success"] = True
    except Exception as error:
        report["error"] = f"{type(error).__name__}: {error}"
    finally:
        for owned_process in (capture, server):
            if owned_process is not None and owned_process.poll() is None:
                owned_process.terminate()
                try:
                    owned_process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    owned_process.kill()
                    owned_process.wait(timeout=5)
        for log in logs:
            log.close()
        (args.results / "result.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["success"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
