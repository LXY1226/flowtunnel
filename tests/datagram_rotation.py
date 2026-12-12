"""Exercise FTD2 rotation and path failure on isolated Windows loopback processes."""

from __future__ import annotations

import argparse
import base64
import ctypes
import json
import os
from pathlib import Path
import re
import secrets
import select
import socket
import subprocess
import threading
import time

from datagram_wire import Address, DatagramDecoder, DivertAPI, Fixture, Tap, VIRTUAL_IP, require
from local_e2e import stop_process


MAX_SECONDS = 180
PHASES = {16: "prepare", 17: "ready", 18: "commit", 19: "committed", 20: "confirm", 21: "confirmed"}


def payload_bounds(raw):
    start = (raw[0] & 15) * 4
    return start + (raw[start + 12] >> 4) * 4, int.from_bytes(raw[2:4], "big")


class TcpRowOwnerPid(ctypes.Structure):
    _fields_ = [("state", ctypes.c_uint32), ("local_address", ctypes.c_uint32),
                ("local_port", ctypes.c_uint32), ("remote_address", ctypes.c_uint32),
                ("remote_port", ctypes.c_uint32), ("pid", ctypes.c_uint32)]


def tcp_listening_ports(pid):
    get_table = ctypes.windll.iphlpapi.GetExtendedTcpTable
    get_table.argtypes = (ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32), ctypes.c_int,
                         ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32)
    get_table.restype = ctypes.c_uint32
    listener_table = 3
    size = ctypes.c_uint32()
    status = get_table(None, ctypes.byref(size), False, socket.AF_INET, listener_table, 0)
    if status not in (0, 122):
        raise ctypes.WinError(status)
    for _ in range(4):
        table = ctypes.create_string_buffer(size.value)
        status = get_table(table, ctypes.byref(size), False, socket.AF_INET, listener_table, 0)
        if status == 0:
            break
        if status != 122:
            raise ctypes.WinError(status)
    else:
        raise ctypes.WinError(status)
    count = ctypes.c_uint32.from_buffer(table).value
    offset = ctypes.sizeof(ctypes.c_uint32)
    row_size = ctypes.sizeof(TcpRowOwnerPid)
    require(offset + count * row_size <= len(table), "native TCP inventory exceeded its returned buffer")
    rows = [TcpRowOwnerPid.from_buffer(table, offset + index * row_size) for index in range(count)]
    return sorted(socket.ntohs(row.local_port & 0xffff) for row in rows if row.pid == pid)


class RotationTap(Tap):
    def __init__(self, api, packet_filter, public_port, key):
        self.phase_fault = None
        self.nat = None
        self.original_responses = {}
        self.overlap_fault = None
        super().__init__(api, packet_filter, 1000, public_port, faults=True, decoder=DatagramDecoder(key))

    def arm_phase(self, logical_id, generation, kind):
        with self.lock:
            require(self.phase_fault is None, "previous phase fault is still armed")
            self.phase_fault = {"logical_id": logical_id, "generation": generation, "kind": kind}

    def _forward(self, raw, address, row):
        logical = row.get("logical_id")
        start, end = payload_bounds(raw)
        if row["kind"] == "response" and logical:
            self.original_responses.setdefault(logical, raw[start:end])
        overlap = self.overlap_fault
        if overlap and logical == overlap["logical_id"]:
            generation = row.get("generation", 0)
            if generation == overlap["blocked_generation"]:
                if row["direction"] == "c2s" and row.get("message_kind") == 18 and overlap["commit_time"] is None:
                    overlap["commit_time"] = row["time"]
                    self.actions.append({**row, "action": "overlap_commit_observed"})
                if (overlap["commit_time"] is not None and row["direction"] == "s2c" and row["kind"] == "record"):
                    self.actions.append({**row, "action": "drop_committed_path_downstream"})
                    return
            elif generation > overlap["blocked_generation"]:
                if row["direction"] == "c2s" and row.get("message_kind") == 16:
                    if overlap["higher_prepare_time"] is None:
                        overlap["higher_prepare_time"] = row["time"]
                    self.actions.append({**row, "action": "overlap_higher_prepare_observed"})
                if (row["direction"] == "s2c" and row.get("message_kind") == 17 and not overlap["release_ready"]):
                    self.actions.append({**row, "action": "drop_overlap_higher_ready"})
                    return
        if self.nat and row["direction"] == "c2s" and row["peer_port"] == self.nat[0]:
            packet = bytearray(raw)
            tcp = (packet[0] & 15) * 4
            packet[tcp:tcp + 2] = self.nat[1].to_bytes(2, "big")
            packet = self.api.recalculate_checksums(bytes(packet), address)
            self.actions.append({**row, "action": "nat_source_port", "rewritten_peer_port": self.nat[1]})
            self.api.send(self.handle, packet, address)
            return
        fault = self.phase_fault
        if (fault and logical == fault["logical_id"] and row.get("generation", 0) >= fault["generation"]):
            if fault["kind"] == "old_response" and row["kind"] == "response":
                old = self.original_responses[logical]
                require(old != raw[start:end] and len(old) == end - start, "response replay lacks a fresh candidate")
                packet = bytearray(raw)
                packet[start:end] = old
                packet = self.api.recalculate_checksums(bytes(packet), address)
                self.actions.append({**row, "action": "replay_old_response"})
                self.phase_fault = None
                self.api.send(self.handle, packet, address)
                return
            if row.get("message_kind") == fault["kind"]:
                self.actions.append({**row, "action": "drop_phase"})
                self.phase_fault = None
                return
        self.api.send(self.handle, raw, address)


class ReturnNat(Tap):
    def __init__(self, api, packet_filter, public_port):
        self.mapping = None
        super().__init__(api, packet_filter, 150, public_port, faults=True)

    def _forward(self, raw, address, row):
        if self.mapping and row["direction"] == "s2c":
            old, rebound, uplink_only = self.mapping
            if row["peer_port"] == old and not uplink_only:
                self.actions.append({**row, "action": "drop_stale_mapping"})
                return
            if row["peer_port"] == rebound:
                packet = bytearray(raw)
                tcp = (packet[0] & 15) * 4
                packet[tcp + 2:tcp + 4] = old.to_bytes(2, "big")
                packet = self.api.recalculate_checksums(bytes(packet), address)
                self.actions.append({**row, "action": "nat_return_port"})
                self.api.send(self.handle, packet, address)
                return
        self.api.send(self.handle, raw, address)


class LiveFlow:
    def __init__(self, fixture, application, *, seed_records=0, payload_size=None, send_interval=0.005):
        self.fixture, self.application = fixture, application
        self.port = application.getsockname()[1]
        self.lock = threading.Lock()
        self.sent, self.received, self.pushes = {}, [], []
        self.errors = []
        self.stopping = threading.Event()
        self.sequence = 1
        self.seed_records = seed_records
        self.payload_size = payload_size
        self.send_interval = send_interval
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _send(self):
        sequence = self.sequence
        self.sequence += 1
        size = self.payload_size if self.payload_size is not None else 2000 if sequence % 20 == 0 else 128
        body = self.fixture.message(sequence, size)
        sent_at = time.perf_counter()
        require(self.application.sendto(body, (VIRTUAL_IP, self.fixture.port)) == size, "partial UDP stream send")
        with self.lock:
            self.sent[sequence] = (sent_at, size)

    def _receive(self):
        while select.select([self.application], [], [], 0)[0]:
            raw, peer = self.application.recvfrom(65535)
            require(peer == (VIRTUAL_IP, self.fixture.port), "UDP stream peer changed")
            sequence = self.fixture.decode(raw)
            row = {"sequence": sequence, "time": time.perf_counter(), "bytes": len(raw)}
            with self.lock:
                if sequence >= 1000000:
                    self.pushes.append(row)
                else:
                    require(sequence in self.sent and len(raw) == self.sent[sequence][1], "unknown/corrupt stream echo")
                    require(not any(item["sequence"] == sequence for item in self.received[-64:]), "duplicate stream echo")
                    self.received.append(row)

    def _run(self):
        try:
            for index in range(self.seed_records):
                if self.stopping.is_set():
                    return
                self._send()
                if index % 8 == 0:
                    self._receive()
                    time.sleep(0.001)
            next_send = time.perf_counter()
            while not self.stopping.is_set():
                now = time.perf_counter()
                batch = 0
                while now >= next_send and batch < 32:
                    self._send()
                    next_send += self.send_interval
                    batch += 1
                    now = time.perf_counter()
                if batch == 32 and now > next_send:
                    next_send = now + self.send_interval
                self._receive()
                self.stopping.wait(min(0.001, max(0, next_send - time.perf_counter())))
        except Exception as error:
            self.errors.append(f"{type(error).__name__}: {error}")

    def replies(self, since=0):
        with self.lock:
            return [dict(row) for row in self.received if row["time"] >= since]

    def rate(self, payload_size, send_interval):
        with self.lock:
            self.payload_size = payload_size
            self.send_interval = send_interval

    def traffic_metrics(self, since, until):
        with self.lock:
            sent = {sequence: item for sequence, item in self.sent.items() if since <= item[0] <= until}
            received = [dict(row) for row in self.received]
        delivered = {row["sequence"] for row in received}
        inside = [row for row in received if row["sequence"] in sent and since <= row["time"] <= until]
        duration = until - since
        sent_bytes = sum(size for _, size in sent.values())
        received_bytes = sum(row["bytes"] for row in inside)
        stamps = [since] + [row["time"] for row in inside] + [until]
        lost = len(set(sent) - delivered)
        return {"duration_seconds": round(duration, 6), "sent_datagrams": len(sent),
                "received_datagrams_in_window": len(inside), "sent_bytes": sent_bytes,
                "received_bytes_in_window": received_bytes, "lost_datagrams_after_drain": lost,
                "loss_fraction": round(lost / max(1, len(sent)), 6),
                "sent_mbps": round(sent_bytes * 8 / duration / 1000000, 3),
                "received_mbps": round(received_bytes * 8 / duration / 1000000, 3),
                "maximum_gap_ms": round(max(b - a for a, b in zip(stamps, stamps[1:])) * 1000, 3)}

    def assert_continuous(self, since, until, maximum_gap=0.5):
        replies = self.replies(since)
        require(len(replies) >= 10, "application did not exchange enough bidirectional datagrams")
        stamps = [since] + [row["time"] for row in replies if row["time"] <= until] + [until]
        gaps = [right - left for left, right in zip(stamps, stamps[1:])]
        require(max(gaps) < maximum_gap, f"application traffic stopped for {max(gaps):.3f}s")
        require(self.application.getsockname()[1] == self.port, "application socket changed")
        ports = {row["peer"][1] for row in self.fixture.rows()}
        require(len(ports) == 1, f"target UDP source port changed: {ports}")
        return {"echoes": len(replies), "maximum_gap_ms": round(max(gaps) * 1000, 3),
                "application_port": self.port, "target_source_port": next(iter(ports))}

    def close(self):
        self.stopping.set()
        self.thread.join(timeout=2)
        return {"stream_thread_exited": not self.thread.is_alive(), "errors": list(self.errors)}


class Environment:
    def __init__(self, exe, results, lifetime, *, deadline=None):
        self.exe, self.results, self.lifetime = exe, results, lifetime
        self.results.mkdir(parents=True, exist_ok=True)
        self.started = time.perf_counter()
        self.deadline = deadline if deadline is not None else self.started + MAX_SECONDS
        self.processes, self.logs, self.configs, self.fixtures, self.apps, self.streams, self.taps = [], [], [], [], [], [], []
        self.pre = self.faults = self.post = self.reverse = None
        self.cleanup = []

    def start(self):
        key = secrets.token_bytes(32)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
            reservation.bind(("127.0.0.1", 0))
            self.public_port = reservation.getsockname()[1]
        packet_filter = ("ip and tcp and ip.SrcAddr == 127.0.0.1 and ip.DstAddr == 127.0.0.1 and "
                         f"(tcp.SrcPort == {self.public_port} or tcp.DstPort == {self.public_port})")
        self.api = DivertAPI(self.exe.with_name("WinDivert.dll"))
        self.pre = Tap(self.api, packet_filter, 2000, self.public_port)
        self.taps.append(self.pre)
        self.faults = RotationTap(self.api, packet_filter, self.public_port, key)
        self.taps.append(self.faults)
        self.post = Tap(self.api, packet_filter, 500, self.public_port)
        self.taps.append(self.post)
        self.reverse = ReturnNat(self.api, packet_filter, self.public_port)
        self.taps.append(self.reverse)
        token = secrets.token_hex(8)
        for mode, field in (("server", "listen"), ("client", "endpoint")):
            config = self.results / f"rotation-{token}-{mode}.toml"
            self.configs.append(config)
            config.write_text(f'mode = "{mode}"\n{field} = "127.0.0.1:{self.public_port}"\n'
                              f'key = "{base64.b64encode(key).decode()}"\nudp_path_lifetime_seconds = {self.lifetime}\n',
                              encoding="utf-8")
            checked = subprocess.run([str(self.exe), "check", str(config)], capture_output=True, timeout=5)
            require(checked.returncode == 0, f"isolated {mode} configuration rejected")
            log_path = self.results / f"{mode}.log"
            log = log_path.open("wb")
            self.logs.append(log)
            process = subprocess.Popen([str(self.exe), "run", str(config)], cwd=self.exe.parent, stdout=log,
                                       stderr=subprocess.STDOUT,
                                       creationflags=subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW)
            self.processes.append((mode, process))
            self.wait(lambda: "ready" in log_path.read_text(encoding="utf-8", errors="replace"),
                      f"owned {mode} did not report ready", timeout=12)

    def healthy(self):
        require(time.perf_counter() < self.deadline, "isolated test environment exceeded its budget")
        for name, process in self.processes:
            require(process.poll() is None, f"owned {name} exited with {process.returncode}")
        for tap in self.taps:
            require(not tap.errors, f"WinDivert observation failed: {tap.errors}")
        for stream in self.streams:
            require(not stream.errors, f"UDP stream failed: {stream.errors}")
        for fixture in self.fixtures:
            require(not fixture.errors, f"UDP fixture failed: {fixture.errors}")

    def wait(self, predicate, message, timeout=12):
        until = time.perf_counter() + timeout
        while time.perf_counter() < until:
            self.healthy()
            value = predicate()
            if value:
                return value
            time.sleep(0.005)
        raise TimeoutError(message)

    def rows(self, logical=None, since=0):
        rows = self.faults.rows(since=since)
        return [row for row in rows if logical is None or row.get("logical_id") == logical]

    def paths(self, logical=None):
        with self.faults.lock:
            rows = self.faults.decoder.summaries()
        return [row for row in rows if logical is None or row["logical_id"] == logical]

    def completed(self, logical):
        with self.faults.lock:
            return self.faults.decoder.completed_generation(logical)

    def flow(self, seed_records=0):
        fixture = Fixture(True)
        fixture.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        self.fixtures.append(fixture)
        app = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        app.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        app.bind(("0.0.0.0", 0))
        app.settimeout(4)
        self.apps.append(app)
        body = fixture.message(0, 128)
        require(app.sendto(body, (VIRTUAL_IP, fixture.port)) == len(body), "partial bootstrap UDP send")
        raw, peer = app.recvfrom(65535)
        require(peer == (VIRTUAL_IP, fixture.port) and fixture.decode(raw) == 0, "bootstrap echo failed")
        logical = self.wait(lambda: next((path["logical_id"] for path in self.paths()
                                         if path["target_port"] == fixture.port), None), "FTD2 logical ID not captured")
        app.setblocking(False)
        stream = LiveFlow(fixture, app, seed_records=seed_records)
        self.streams.append(stream)
        return logical, stream

    def log_events(self):
        events = []
        for mode in ("client", "server"):
            path = self.results / f"{mode}.log"
            if not path.exists():
                continue
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                match = re.match(r"UDP path (\w+) (.*)", line)
                if match:
                    fields = dict(part.split("=", 1) for part in match[2].split() if "=" in part)
                    events.append({"event": match[1], **fields})
        return events

    def client_listeners(self):
        pid = next(process.pid for name, process in self.processes if name == "client")
        ports = tcp_listening_ports(pid)
        require(ports, "owned client had no TCP listener inventory")
        require(len(ports) <= 1 + len(self.streams), f"retired path leaked a reservation listener: {ports}")
        return ports

    def assert_paths(self, logical):
        paths = self.paths(logical)
        require(len(paths) >= 2, "no independent candidate path was established")
        require(len({path["client_nonce"] for path in paths}) == len(paths), "candidate reused a client nonce")
        require(len({path["server_nonce"] for path in paths if path["server_nonce"]}) ==
                sum(bool(path["server_nonce"]) for path in paths), "candidate reused a server nonce")
        for direction in ("c2s", "s2c"):
            fingerprints = [path["key_fingerprints"][direction] for path in paths if path["key_fingerprints"]]
            require(len(fingerprints) == len(set(fingerprints)), "two paths derived identical traffic keys")
        for path in paths:
            rows = [row for row in self.rows(logical) if row["peer_port"] == path["peer_port"]]
            for direction in ("c2s", "s2c"):
                counters = [row["counter"] for row in rows if row["direction"] == direction
                            and row.get("authenticated") and row["kind"] == "record"]
                if counters:
                    require(min(counters) == 1, "fresh path did not start its own record counter at one")
            syns = [row for row in self.pre.rows(peer_port=path["peer_port"]) if row["direction"] == "c2s" and row["flags"] & 2]
            require(syns and all(row["marker"] for row in syns), "new path lacked the Fake TCP SYN marker")
        events = [event for event in self.log_events() if event.get("logical_id") == logical]
        require(events and all(int(event["live_paths"]) <= 2 for event in events),
                "runtime path ownership exceeded two paths")
        retired = [event for event in events if event["event"] == "retired"]
        require(retired, "old path was never retired")
        require(all(int(event["live_paths"]) <= 1 for event in retired), "retired path retained live ownership")
        retired_generations = {int(event["generation"]) for event in retired}
        for path in paths:
            if path["generation"] in retired_generations:
                require(any(row["flags"] & 4 for row in self.pre.rows(peer_port=path["peer_port"])),
                        "retired path did not send a transport reset")
        return {"paths": paths, "path_events": events}

    def close(self):
        if self.faults:
            with self.faults.lock:
                self.faults.nat = self.faults.phase_fault = None
                self.faults.overlap_fault = None
        if self.reverse:
            with self.reverse.lock:
                self.reverse.mapping = None
        for stream in self.streams:
            self.cleanup.append(stream.close())
        for fixture in self.fixtures:
            self.cleanup.append(fixture.close())
        for name, process in reversed(self.processes):
            try:
                self.cleanup.append(stop_process(process, name))
            except Exception as error:
                self.cleanup.append({"name": name, "error": str(error)})
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=3)
        for app in self.apps:
            app.close()
        for tap in reversed(self.taps):
            self.cleanup.append(tap.close())
        for config in self.configs:
            config.unlink(missing_ok=True)
        for log in self.logs:
            log.close()
        capture = {}
        for name, tap in (("pre", self.pre), ("decoded", self.faults), ("post", self.post)):
            if tap:
                capture[name] = [{**row, "time": round(row["time"] - self.started, 6),
                                  "observed_time": round(row["observed_time"] - self.started, 6)} for row in tap.rows()]
        if self.faults:
            capture["actions"] = [{**row, "time": round(row["time"] - self.started, 6),
                                    "observed_time": round(row["observed_time"] - self.started, 6)} for row in self.faults.actions]
        (self.results / "wire-metadata.json").write_text(json.dumps(capture, indent=2) + "\n", encoding="utf-8")


def rotation_cases(env, cases):
    logical, stream = env.flow(seed_records=1100)
    env.wait(lambda: len(stream.replies()) >= 1050, "initial stream did not exercise a replay-window-sized counter range")
    for phase in (None, 16, 17, 18, 19, 20, 21, "old_response"):
        generation = env.completed(logical) + 1
        require(generation >= 2, "OPEN path was not fully established")
        name = "healthy_proactive_rotation" if phase is None else "replayed_old_response_is_rejected" if phase == "old_response" else f"rotation_survives_lost_{PHASES[phase]}"
        entry = {"name": name, "passed": False, "generation": generation}
        cases.append(entry)
        since = time.perf_counter()
        if phase is not None:
            env.faults.arm_phase(logical, generation, phase)
        env.wait(lambda: env.completed(logical) >= generation, f"{name} did not complete", timeout=13)
        env.wait(lambda: {event.get("role") for event in env.log_events()
                          if event["event"] == "retired" and event.get("logical_id") == logical
                          and int(event["generation"]) == generation - 1} == {"client", "server"},
                 "completed handoff did not retire its old path", timeout=5)
        until = time.perf_counter()
        entry.update(stream.assert_continuous(since, until))
        rows = env.rows(logical)
        new = [row for row in rows if row.get("generation") == generation]
        for direction, message in (("c2s", 16), ("s2c", 17)):
            old_chunks = [row["plaintext_size"] - 13 for row in rows if row.get("generation") == generation - 1
                          and row["direction"] == direction and row.get("message_kind") == 1
                          and row.get("datagram_total", 0) > row["plaintext_size"] - 13]
            negotiated = [row["chunk"] for row in new if row["direction"] == direction and row.get("message_kind") == message]
            require(old_chunks and negotiated and negotiated[0] == max(old_chunks),
                    f"{direction} candidate did not inherit its prior transmit chunk")
        if phase is not None:
            with env.faults.lock:
                actions = [dict(row) for row in env.faults.actions if row["time"] >= since
                           and row.get("logical_id") == logical and row.get("generation") == generation]
            expected = "replay_old_response" if phase == "old_response" else "drop_phase"
            require(sum(row["action"] == expected for row in actions) == 1, "scoped handshake fault was not applied exactly once")
            entry["fault_actions"] = actions
            fault_time = next(row["time"] for row in actions if row["action"] == expected)
            retried = [row for row in new if row["time"] > fault_time and
                       (row["kind"] == "response" if phase == "old_response" else row.get("message_kind") == phase)]
            require(retried, "faulted handshake message was never retransmitted")
            entry["retransmitted_records"] = len(retried)
        entry["client_listening_ports"] = env.client_listeners()
        entry.update(passed=True, seconds=round(until - since, 3))
    entry = {"name": "healthy_rotation_at_requested_stream_bitrate", "passed": False,
             "requested_payload_bytes": 1040, "requested_datagrams_per_second": 2500, "target_mbps": 20}
    cases.append(entry)
    old_generation = env.completed(logical)
    since = time.perf_counter()
    stream.rate(1040, 1 / 2500)
    try:
        env.wait(lambda: time.perf_counter() - since >= 10, "bitrate sampling window did not finish", timeout=11)
    finally:
        until = time.perf_counter()
        stream.rate(None, 0.005)
    env.wait(lambda: time.perf_counter() - until >= 0.3, "bitrate drain did not finish", timeout=1)
    entry["traffic"] = stream.traffic_metrics(since, until)
    entry["target_20mbps_verified"] = (entry["traffic"]["received_mbps"] >= 20
                                      and entry["traffic"]["loss_fraction"] == 0
                                      and entry["traffic"]["maximum_gap_ms"] < 500)
    require(env.completed(logical) > old_generation, "no proactive handoff completed during the bitrate window")
    require(len({row["peer"][1] for row in stream.fixture.rows()}) == 1, "bitrate rotation changed the target source port")
    entry["completed_generations"] = env.completed(logical) - old_generation
    entry["passed"] = True
    paths = env.assert_paths(logical)
    counters = [row["counter"] for row in env.rows(logical) if row.get("generation") == 1 and row["kind"] == "record"]
    require(counters and max(counters) > 1024, "old path never crossed the record replay-window length")
    return paths


def recovery_case(env, cases, uplink_only):
    logical, stream = env.flow()
    control_id, control = env.flow()
    paths = env.paths(logical)
    old_peer = paths[-1]["peer_port"]
    entry = {"name": "uplink_failure_with_live_downstream" if uplink_only else "nat_rebinding_recovers_original_application",
             "passed": False}
    cases.append(entry)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reserved:
        reserved.bind(("127.0.0.1", 0))
        reserved.listen(1)
        rebound = reserved.getsockname()[1]
        require(rebound != old_peer, "NAT port reservation collided")
        with env.reverse.lock:
            env.reverse.mapping = old_peer, rebound, uplink_only
        with env.faults.lock:
            env.faults.nat = old_peer, rebound
        since = time.perf_counter()
        target_peer = tuple(stream.fixture.rows()[0]["peer"])
        pushed = 0
        next_push = since
        new_sequences = None
        try:
            until = since + 7
            while time.perf_counter() < until:
                env.healthy()
                now = time.perf_counter()
                if uplink_only and now >= next_push:
                    body = stream.fixture.message(1000000 + pushed, 128)
                    require(stream.fixture.socket.sendto(body, target_peer) == len(body), "partial downstream push")
                    pushed += 1
                    next_push += 0.1
                if env.completed(logical) >= 2:
                    if new_sequences is None:
                        new_sequences = {row["application_sequence"] for row in env.rows(logical, since)
                                         if row["direction"] == "c2s" and row.get("generation", 0) >= 2
                                         and row.get("message_kind") == 1 and "application_sequence" in row}
                    if any(row["sequence"] in new_sequences for row in stream.replies(since)):
                        break
                time.sleep(0.005)
            recovered = [row for row in stream.replies(since) if row["sequence"] in (new_sequences or ())]
            require(env.completed(logical) >= 2 and recovered, "original application did not recover within seven seconds")
            require(any(row["sequence"] == recovered[0]["sequence"] and row["time"] >= since
                        for row in stream.fixture.rows()), "downstream push was mistaken for upstream recovery")
            entry["control"] = control.assert_continuous(since, time.perf_counter())
            entry["original_application_port"] = stream.port
            require(stream.application.getsockname()[1] == stream.port, "application socket was replaced")
            require(len({row["peer"][1] for row in stream.fixture.rows()}) == 1, "target UDP socket was replaced")
            entry["target_source_port"] = stream.fixture.rows()[0]["peer"][1]
            if uplink_only:
                with stream.lock:
                    pushes = [dict(row) for row in stream.pushes if since <= row["time"] <= recovered[0]["time"]]
                require(len(pushes) >= 10, "downstream was not alive during the upstream outage")
                stamps = [since] + [row["time"] for row in pushes] + [recovered[0]["time"]]
                require(max(b - a for a, b in zip(stamps, stamps[1:])) < 0.5, "downstream stopped during upstream recovery")
                entry["downstream_push_received"] = len(pushes)
            entry.update(recovery_ms=round((recovered[0]["time"] - since) * 1000, 3),
                         old_outer_peer=old_peer, rebound_outer_peer=rebound, passed=True)
        finally:
            with env.faults.lock:
                env.faults.nat = None
            with env.reverse.lock:
                env.reverse.mapping = None
    env.wait(lambda: {event.get("role") for event in env.log_events()
                      if event["event"] == "retired" and event.get("logical_id") == logical} == {"client", "server"},
             "recovery did not retire the failed path", timeout=6)
    entry["client_listening_ports"] = env.client_listeners()
    return env.assert_paths(logical)


def overlap_case(env, cases):
    logical, stream = env.flow()
    initial_path = next(path for path in env.paths(logical) if path["generation"] == 1)
    original_target_port = stream.fixture.rows()[0]["peer"][1]
    entry = {"name": "higher_prepare_preserves_unconfirmed_retired_uplink", "passed": False,
             "original_application_port": stream.port, "target_source_port": original_target_port}
    cases.append(entry)
    started = time.perf_counter()
    deadline = started + 22
    rule = {"logical_id": logical, "blocked_generation": 2, "commit_time": None,
            "higher_prepare_time": None, "release_ready": False}
    with env.faults.lock:
        env.faults.overlap_fault = rule

    def wait(predicate, message, timeout=12):
        return env.wait(predicate, message, timeout=min(timeout, max(0, deadline - time.perf_counter())))

    def uplink_metrics(since, until):
        old_sequences = {row["application_sequence"] for row in env.rows(logical, since)
                         if row.get("generation") == 1 and row["direction"] == "c2s"
                         and row.get("message_kind") == 1 and "application_sequence" in row}
        delivered = [row for row in stream.fixture.rows()
                     if since <= row["time"] <= until and row["sequence"] in old_sequences]
        require(len(delivered) >= 10, "higher PREPARE interrupted delivery through the original uplink")
        stamps = [since] + [row["time"] for row in delivered] + [until]
        gap = max(b - a for a, b in zip(stamps, stamps[1:]))
        require(gap < 0.5, f"higher PREPARE blackholed the original uplink for {gap:.3f}s")
        require({row["peer"][1] for row in stream.fixture.rows()} == {original_target_port},
                "overlap recovery replaced the target UDP socket")
        require(stream.application.getsockname()[1] == stream.port, "overlap recovery replaced the application socket")
        return {"received_original_uplink_datagrams": len(delivered), "maximum_original_uplink_gap_ms": round(gap * 1000, 3)}

    try:
        wait(lambda: rule["higher_prepare_time"], "client did not abandon the blocked committed path for a higher generation")
        require(rule["commit_time"] is not None, "downstream fault did not follow the second path COMMIT")
        since = rule["higher_prepare_time"]
        window_end = since + 1.2
        wait(lambda: time.perf_counter() >= window_end, "overlap observation window did not finish", timeout=2)
        entry.update(uplink_metrics(since, window_end))
        rows = env.rows(logical)
        require(not [row for row in rows if row.get("generation") == 2
                     and row["direction"] == "c2s" and row.get("message_kind") == 20],
                "blocked path unexpectedly received retirement permission")
        events = env.log_events()
        require(not [event for event in events if event.get("logical_id") == logical
                     and event.get("role") == "server" and event.get("generation") == "1"
                     and event["event"] in ("retired", "superseded", "failed", "closed")],
                "server deleted the original receive path before CONFIRM")
        require(not [event for event in events if event.get("logical_id") == logical
                     and event.get("role") == "server" and event.get("generation") == "2"
                     and event["event"] == "failed"],
                "test missed the committed-path overlap window before server timeout")
        rejects = [row for row in rows if row.get("generation", 0) >= 3 and row["direction"] == "s2c"
                   and row.get("message_kind") == 22 and row["time"] <= window_end]
        require(rejects, "server did not reject the competing higher-generation candidate")
        with env.faults.lock:
            rule["release_ready"] = True
        wait(lambda: env.completed(logical) >= 3, "higher generation did not complete after the failed committed path was reclaimed")
        recovered_generation = env.completed(logical)
        wait(lambda: {event.get("role") for event in env.log_events() if event.get("logical_id") == logical
                      and event.get("generation") == "1" and event["event"] == "retired"} == {"client", "server"},
             "original path did not retire after the successful higher-generation confirmation", timeout=5)
        finished = time.perf_counter()
        delivered = [row for row in stream.fixture.rows() if since <= row["time"] <= finished]
        stamps = [since] + [row["time"] for row in delivered] + [finished]
        overall_gap = max(b - a for a, b in zip(stamps, stamps[1:]))
        require(overall_gap < 0.5, f"application uplink stopped during overlap recovery for {overall_gap:.3f}s")
        require({row["peer"][1] for row in stream.fixture.rows()} == {original_target_port},
                "successful higher-generation handoff replaced the target UDP socket")
        server_events = [event for event in env.log_events() if event.get("logical_id") == logical
                         and event.get("role") == "server"]
        failed = next((index for index, event in enumerate(server_events)
                       if event.get("generation") == "2" and event["event"] == "failed"), None)
        accepted = next((index for index, event in enumerate(server_events)
                         if int(event.get("generation", "0")) >= 3 and event["event"] == "prepared"), None)
        require(failed is not None and accepted is not None and failed < accepted,
                "higher generation replaced the unconfirmed committed path before its failure cleanup")
        entry.update(passed=True, logical_id=logical, original_outer_peer=initial_path["peer_port"],
                     blocked_generation=2, recovered_generation=recovered_generation,
                     competing_candidate_rejects=len(rejects),
                     maximum_total_uplink_gap_ms=round(overall_gap * 1000, 3),
                     commit_to_higher_prepare_ms=round((since - rule["commit_time"]) * 1000, 3),
                     seconds=round(finished - started, 3))
        report = env.assert_paths(logical)
        entry["client_listening_ports"] = env.client_listeners()
        return report
    finally:
        with env.faults.lock:
            env.faults.overlap_fault = None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--scenario", choices=("all", "rotation", "recovery", "overlap"), default="all")
    args = parser.parse_args()
    require(args.exe.is_absolute() and args.results.is_absolute(), "exe and results paths must be absolute")
    require(os.name == "nt" and ctypes.windll.shell32.IsUserAnAdmin(), "administrator Windows session required")
    require(args.exe.is_file(), "FlowTunnel executable does not exist")
    args.results.mkdir(parents=True, exist_ok=True)
    result = {"success": False, "cases": [], "environments": [], "maximum_seconds": MAX_SECONDS}
    started = time.perf_counter()
    try:
        scenarios = ["rotation", "recovery"] if args.scenario == "all" else [args.scenario]
        for scenario in scenarios:
            env = Environment(args.exe.resolve(), args.results / scenario, 4 if scenario in ("rotation", "overlap") else 60,
                              deadline=started + MAX_SECONDS)
            report = {"scenario": scenario}
            result["environments"].append(report)
            try:
                env.start()
                if scenario == "rotation":
                    report.update(rotation_cases(env, result["cases"]))
                elif scenario == "overlap":
                    report.update(overlap_case(env, result["cases"]))
                else:
                    report["nat"] = recovery_case(env, result["cases"], False)
                    report["uplink_only"] = recovery_case(env, result["cases"], True)
            finally:
                env.close()
                report["cleanup"] = env.cleanup
                require(all(not item.get("errors") and "error" not in item and item.get("exited", True)
                            and item.get("exit_code", 0) == 0 and item.get("thread_exited", True)
                            and item.get("stream_thread_exited", True) for item in env.cleanup),
                        "isolated environment cleanup failed")
        result["success"] = True
    except Exception as error:
        result["error"] = f"{type(error).__name__}: {error}"
    result["seconds"] = round(time.perf_counter() - started, 3)
    (args.results / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2), flush=True)
    return 0 if result["success"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

