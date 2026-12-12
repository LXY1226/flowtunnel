"""Summarize a native TCP capture without retaining packet payloads."""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
import json
import math
from pathlib import Path
import random
import subprocess
import tempfile


FIELDS = (
    "frame.number", "frame.time_epoch", "frame.len", "tcp.stream",
    "ip.src", "ip.dst", "ipv6.src", "ipv6.dst", "tcp.srcport", "tcp.dstport",
    "tcp.seq_raw", "tcp.ack_raw", "tcp.len", "tcp.flags",
    "tcp.window_size_value", "tcp.window_size", "tcp.window_size_scalefactor",
    "tcp.options.wscale.shift", "tcp.options.mss_val", "tcp.options.sack_perm",
    "tcp.options.sack.count", "tcp.analysis.bytes_in_flight",
    "tcp.analysis.retransmission", "tcp.analysis.fast_retransmission",
    "tcp.analysis.spurious_retransmission", "tcp.analysis.duplicate_ack",
    "tcp.analysis.ack_rtt",
)
SYN, FIN, RST, ACK = 0x02, 0x01, 0x04, 0x10
MOD32, HALF32 = 1 << 32, 1 << 31
QUANTILES = (("p10", .10), ("p25", .25), ("median", .50), ("p75", .75),
             ("p90", .90), ("p95", .95), ("p99", .99))
CANDIDATE_WINDOW = 1_048_576
CANDIDATE_ACK_BYTES = 1_048_576
CANDIDATE_ACK_INTERVAL_NS = 200_000_000


def optional_integer(value: str) -> int | None:
    return int(value, 16 if value.startswith("0x") else 10) if value else None


def epoch_ns(value: str) -> int:
    negative = value.startswith("-")
    if negative:
        value = value[1:]
    seconds, _, fraction = value.partition(".")
    result = int(seconds) * 1_000_000_000 + int((fraction + "000000000")[:9])
    return -result if negative else result


def present(value: str) -> bool:
    return bool(value and value != "0")


@dataclass(frozen=True)
class Packet:
    frame: int
    time_ns: int
    frame_length: int
    stream: int
    source: str
    destination: str
    source_port: int
    destination_port: int
    seq: int
    ack: int
    payload: int
    flags: int
    raw_window: int
    calculated_window: int | None
    scale_factor: int | None
    window_shift: int | None
    mss: int | None
    sack_permitted: bool
    sack_blocks: int
    bytes_in_flight: int | None
    retransmission: bool
    fast_retransmission: bool
    spurious_retransmission: bool
    duplicate_ack: bool
    ack_rtt_ns: int | None

    @property
    def pure_ack(self) -> bool:
        return bool(self.flags & ACK) and not self.payload and not self.flags & (SYN | FIN | RST)


def parse_record(line: str) -> Packet:
    values = line.rstrip("\r\n").split("\t")
    if len(values) != len(FIELDS):
        raise ValueError(f"expected {len(FIELDS)} fields, received {len(values)}")
    return Packet(
        frame=int(values[0]), time_ns=epoch_ns(values[1]), frame_length=int(values[2]),
        stream=int(values[3]), source=values[4] or values[6], destination=values[5] or values[7],
        source_port=int(values[8]), destination_port=int(values[9]),
        seq=int(values[10]), ack=int(values[11]), payload=int(values[12]),
        flags=int(values[13], 16), raw_window=int(values[14]),
        calculated_window=optional_integer(values[15]), scale_factor=optional_integer(values[16]),
        window_shift=optional_integer(values[17]), mss=optional_integer(values[18]),
        sack_permitted=present(values[19]), sack_blocks=int(values[20] or 0),
        bytes_in_flight=optional_integer(values[21]), retransmission=present(values[22]),
        fast_retransmission=present(values[23]), spurious_retransmission=present(values[24]),
        duplicate_ack=present(values[25]),
        ack_rtt_ns=epoch_ns(values[26]) if values[26] else None,
    )


class Distribution:
    def __init__(self, *, exact: bool = False, threshold: int | None = None):
        self.exact = exact
        self.threshold = threshold
        self.count = self.total = self.at_least_threshold = 0
        self.minimum: int | None = None
        self.maximum: int | None = None
        self.histogram: Counter[int] = Counter()
        self.sample: list[int] = []
        self.random = random.Random(0)

    def add(self, value: int):
        self.count += 1
        self.total += value
        self.minimum = value if self.minimum is None else min(self.minimum, value)
        self.maximum = value if self.maximum is None else max(self.maximum, value)
        if self.threshold is not None and value >= self.threshold:
            self.at_least_threshold += 1
        if self.exact:
            self.histogram[value] += 1
        elif len(self.sample) < 8192:
            self.sample.append(value)
        else:
            index = self.random.randrange(self.count)
            if index < len(self.sample):
                self.sample[index] = value

    def summary(self, divisor: int = 1) -> dict:
        result = {"count": self.count, "min": None, "max": None, "mean": None,
                  "quantiles": {}, "quantile_method": "exact nearest rank" if self.exact
                  else "nearest rank of deterministic reservoir, at most 8192 samples"}
        if not self.count:
            return result
        result.update(min=self.minimum / divisor, max=self.maximum / divisor,
                      mean=self.total / self.count / divisor)
        if self.exact:
            ordered = sorted(self.histogram.items())
            for name, probability in QUANTILES:
                rank, cumulative = math.ceil(self.count * probability), 0
                for value, count in ordered:
                    cumulative += count
                    if cumulative >= rank:
                        result["quantiles"][name] = value / divisor
                        break
        else:
            ordered = sorted(self.sample)
            result["quantile_sample_count"] = len(ordered)
            for name, probability in QUANTILES:
                result["quantiles"][name] = ordered[math.ceil(len(ordered) * probability) - 1] / divisor
        if self.threshold is not None:
            result.update(threshold=self.threshold / divisor,
                          count_at_least_threshold=self.at_least_threshold)
        return result


class Windows:
    def __init__(self):
        self.raw = Distribution(exact=True)
        self.calculated = Distribution(exact=True)
        self.scale_factors: Counter[int] = Counter()

    def add(self, packet: Packet):
        self.raw.add(packet.raw_window)
        if packet.calculated_window is not None:
            self.calculated.add(packet.calculated_window)
        if packet.scale_factor is not None:
            self.scale_factors[packet.scale_factor] += 1

    def summary(self) -> dict:
        return {"raw_16bit_field_bytes": self.raw.summary(),
                "tshark_calculated_bytes": self.calculated.summary(),
                "tshark_scale_factor_packet_counts": dict(sorted(self.scale_factors.items()))}


def packet_example(packet: Packet) -> dict:
    return {"frame": packet.frame, "time_epoch": packet.time_ns / 1_000_000_000,
            "time_epoch_ns": packet.time_ns,
            "seq_raw": packet.seq, "ack_raw": packet.ack, "flags": f"0x{packet.flags:03x}",
            "tcp_payload_bytes": packet.payload,
            "raw_window_bytes": packet.raw_window,
            "tshark_calculated_window_bytes": packet.calculated_window,
            "window_scale_shift_offer": packet.window_shift,
            "mss_offer_bytes": packet.mss, "sack_permitted": packet.sack_permitted,
            "tshark_ack_rtt_ms": packet.ack_rtt_ns / 1_000_000 if packet.ack_rtt_ns is not None else None}


class Direction:
    def __init__(self):
        self.packet_count = self.frame_bytes = self.data_packet_count = self.payload_bytes = 0
        self.pure_ack_count = self.sack_packet_count = self.syn_packet_count = 0
        self.retransmission_count = self.fast_retransmission_count = self.spurious_retransmission_count = 0
        self.tshark_duplicate_ack_count = self.retransmission_any_count = 0
        self.fin_count = self.rst_count = self.advancing_ack_count = self.repeated_ack_count = 0
        self.old_ack_count = self.advancing_pure_ack_count = 0
        self.first_time_ns: int | None = None
        self.last_time_ns: int | None = None
        self.first_data_time_ns: int | None = None
        self.last_data_time_ns: int | None = None
        self.high_ack: int | None = None
        self.last_advancing_ack_time_ns: int | None = None
        self.syn: Packet | None = None
        self.first_fin: Packet | None = None
        self.windows = Windows()
        self.bytes_in_flight = Distribution()
        self.ack_rtt = Distribution()
        self.negative_ack_rtt_count = 0
        self.ack_increments = Distribution(threshold=CANDIDATE_ACK_BYTES)
        self.ack_intervals = Distribution(threshold=CANDIDATE_ACK_INTERVAL_NS)
        self.pure_ack_increments = Distribution(threshold=CANDIDATE_ACK_BYTES)
        self.pure_ack_intervals = Distribution(threshold=CANDIDATE_ACK_INTERVAL_NS)
        self.last_advancing_pure_ack_time_ns: int | None = None
        self.negative_time_interval_count = 0

    def add(self, packet: Packet) -> bool:
        self.packet_count += 1
        self.frame_bytes += packet.frame_length
        self.first_time_ns = packet.time_ns if self.first_time_ns is None else self.first_time_ns
        self.last_time_ns = packet.time_ns
        if packet.payload:
            self.data_packet_count += 1
            self.payload_bytes += packet.payload
            self.first_data_time_ns = packet.time_ns if self.first_data_time_ns is None else self.first_data_time_ns
            self.last_data_time_ns = packet.time_ns
        self.pure_ack_count += int(packet.pure_ack)
        self.sack_packet_count += int(packet.sack_blocks > 0)
        self.fin_count += int(bool(packet.flags & FIN))
        if packet.flags & FIN and self.first_fin is None:
            self.first_fin = packet
        self.rst_count += int(bool(packet.flags & RST))
        self.retransmission_count += int(packet.retransmission)
        self.fast_retransmission_count += int(packet.fast_retransmission)
        self.spurious_retransmission_count += int(packet.spurious_retransmission)
        self.retransmission_any_count += int(packet.retransmission or packet.fast_retransmission or packet.spurious_retransmission)
        self.tshark_duplicate_ack_count += int(packet.duplicate_ack)
        if packet.flags & SYN:
            self.syn_packet_count += 1
            if self.syn is None:
                self.syn = packet
        else:
            self.windows.add(packet)
        if packet.bytes_in_flight is not None:
            self.bytes_in_flight.add(packet.bytes_in_flight)
        if packet.ack_rtt_ns is not None:
            if packet.ack_rtt_ns >= 0:
                self.ack_rtt.add(packet.ack_rtt_ns)
            else:
                self.negative_ack_rtt_count += 1
        if not packet.flags & ACK:
            return False
        if self.high_ack is None:
            self.high_ack = packet.ack
            self.last_advancing_ack_time_ns = packet.time_ns
            return False
        increment = (packet.ack - self.high_ack) % MOD32
        if not increment:
            self.repeated_ack_count += 1
            return False
        if increment >= HALF32:
            self.old_ack_count += 1
            return False
        self.high_ack = packet.ack
        self.advancing_ack_count += 1
        self.ack_increments.add(increment)
        interval = packet.time_ns - self.last_advancing_ack_time_ns
        if interval >= 0:
            self.ack_intervals.add(interval)
        else:
            self.negative_time_interval_count += 1
        self.last_advancing_ack_time_ns = packet.time_ns
        if packet.pure_ack:
            self.advancing_pure_ack_count += 1
            self.pure_ack_increments.add(increment)
            if self.last_advancing_pure_ack_time_ns is not None:
                interval = packet.time_ns - self.last_advancing_pure_ack_time_ns
                if interval >= 0:
                    self.pure_ack_intervals.add(interval)
                else:
                    self.negative_time_interval_count += 1
            self.last_advancing_pure_ack_time_ns = packet.time_ns
        return True

    def completion_summary(self, peer: Direction) -> dict:
        fin_sequence = ((self.first_fin.seq + self.first_fin.payload) % MOD32
                        if self.first_fin is not None else None)
        payload_span = ((fin_sequence - self.syn.seq - 1) % MOD32
                        if fin_sequence is not None and self.syn is not None else None)
        fin_acknowledged = ((peer.high_ack - fin_sequence - 1) % MOD32 < HALF32
                            if fin_sequence is not None and peer.high_ack is not None else None)
        return {
            "first_fin": packet_example(self.first_fin) if self.first_fin is not None else None,
            "fin_sequence_raw": fin_sequence,
            "first_fin_acknowledged_by_observed_peer_ack": fin_acknowledged,
            "payload_sequence_span_syn_to_first_fin_bytes": payload_span,
            "captured_payload_bytes_including_retransmissions": self.payload_bytes,
            "payload_sum_matches_syn_to_first_fin_sequence_span":
                self.payload_bytes == payload_span if payload_span is not None else None,
        }

    def summary(self, negotiated_shift: int | None, capture_at_sender: bool | None) -> dict:
        flight = self.bytes_in_flight.summary()
        flight.update(origin="capture-derived", capture_at_this_direction_sender=capture_at_sender)
        ack_rtt = self.ack_rtt.summary(1_000_000)
        ack_rtt["negative_capture_time_samples_excluded"] = self.negative_ack_rtt_count
        ack_rtt["capture_at_timed_segment_sender"] = None if capture_at_sender is None else not capture_at_sender
        result = {
            "packets": self.packet_count, "sum_frame_len_bytes": self.frame_bytes,
            "data_packets": self.data_packet_count, "sum_tcp_payload_bytes_including_retransmissions": self.payload_bytes,
            "pure_ack_packets": self.pure_ack_count, "syn_packets": self.syn_packet_count,
            "fin_packets": self.fin_count, "rst_packets": self.rst_count,
            "sack_packets": self.sack_packet_count,
            "syn_or_synack": packet_example(self.syn) if self.syn else None,
            "negotiated_window_shift_for_this_senders_advertisements": negotiated_shift,
            "post_syn_advertised_windows": self.windows.summary(),
            "tshark_bytes_in_flight": flight,
            "tshark_ack_rtt_ms": ack_rtt,
            "tshark_suspected_retransmissions": {
                "any_flag_packets": self.retransmission_any_count,
                "retransmission": self.retransmission_count, "fast_retransmission": self.fast_retransmission_count,
                "spurious_retransmission": self.spurious_retransmission_count,
            },
            "ack_progress": {
                "advancing_ack_packets": self.advancing_ack_count,
                "repeated_ack_number_packets": self.repeated_ack_count,
                "old_or_reordered_ack_number_packets": self.old_ack_count,
                "tshark_duplicate_ack_packets": self.tshark_duplicate_ack_count,
                "sequence_space_increments_bytes": self.ack_increments.summary(),
                "advancing_ack_intervals_ms": self.ack_intervals.summary(1_000_000),
                "advancing_pure_ack_packets": self.advancing_pure_ack_count,
                "pure_ack_sequence_space_increments_bytes": self.pure_ack_increments.summary(),
                "advancing_pure_ack_intervals_ms": self.pure_ack_intervals.summary(1_000_000),
                "negative_capture_time_intervals_excluded": self.negative_time_interval_count,
            },
        }
        if self.first_data_time_ns is not None:
            result["data_packet_span_seconds"] = (self.last_data_time_ns - self.first_data_time_ns) / 1_000_000_000
        if negotiated_shift is not None:
            expected = self.windows.raw.summary(divisor=1 / (1 << negotiated_shift))
            result["post_syn_raw_window_shifted_by_negotiated_scale_bytes"] = expected
        return result


class Stream:
    def __init__(self, first_syn: Packet):
        self.index = first_syn.stream
        self.client = f"{first_syn.source}:{first_syn.source_port}"
        self.server = f"{first_syn.destination}:{first_syn.destination_port}"
        self.client_to_server, self.server_to_client = Direction(), Direction()
        self.final_handshake_ack: Packet | None = None
        self.client_response_ack_windows = Windows()
        self.window_changes: list[dict] = []
        self.window_change_count = 0
        self.previous_response_window: tuple[int, int | None] | None = None

    def add(self, packet: Packet, server_port: int):
        from_server = packet.source_port == server_port
        direction = self.server_to_client if from_server else self.client_to_server
        direction.add(packet)
        client_syn, server_syn = self.client_to_server.syn, self.server_to_client.syn
        if not from_server and not packet.flags & (SYN | FIN | RST) and packet.flags & ACK and server_syn and client_syn:
            if (server_syn.flags & ACK and server_syn.ack == (client_syn.seq + 1) % MOD32
                    and packet.seq == (client_syn.seq + 1) % MOD32
                    and packet.ack == (server_syn.seq + 1) % MOD32 and self.final_handshake_ack is None):
                self.final_handshake_ack = packet
        if not from_server and packet.pure_ack and self.server_to_client.first_data_time_ns is not None:
            self.client_response_ack_windows.add(packet)
            window = packet.raw_window, packet.calculated_window
            if window != self.previous_response_window:
                self.window_change_count += 1
                example = {"frame": packet.frame, "seconds_since_first_server_payload":
                           (packet.time_ns - self.server_to_client.first_data_time_ns) / 1_000_000_000,
                           "ack_raw": packet.ack, "raw_window_bytes": packet.raw_window,
                           "tshark_calculated_window_bytes": packet.calculated_window}
                if len(self.window_changes) < 12:
                    self.window_changes.append(example)
                else:
                    self.window_changes[-1] = example
                self.previous_response_window = window

    @property
    def complete_handshake(self) -> bool:
        return self.final_handshake_ack is not None

    def shifts(self) -> tuple[int | None, int | None]:
        client_syn, server_syn = self.client_to_server.syn, self.server_to_client.syn
        if client_syn is None or server_syn is None:
            return None, None
        if client_syn.window_shift is None or server_syn.window_shift is None:
            return 0, 0
        return client_syn.window_shift, server_syn.window_shift

    def summary(self, vantage: str) -> dict:
        client_shift, server_shift = self.shifts()
        client_syn, server_syn = self.client_to_server.syn, self.server_to_client.syn
        syn_to_synack_ms = ((server_syn.time_ns - client_syn.time_ns) / 1_000_000
                            if server_syn is not None and client_syn is not None else None)
        synack_to_ack_ms = ((self.final_handshake_ack.time_ns - server_syn.time_ns) / 1_000_000
                           if self.final_handshake_ack is not None and server_syn is not None else None)
        rtt_interval = "syn_to_synack" if vantage == "remote_client" else "synack_to_third_ack" if vantage == "server" else None
        rtt_ms = syn_to_synack_ms if vantage == "remote_client" else synack_to_ack_ms if vantage == "server" else None
        negative_rtt_interval = rtt_ms is not None and rtt_ms < 0
        client_completion = self.client_to_server.completion_summary(self.server_to_client)
        server_completion = self.server_to_client.completion_summary(self.client_to_server)
        both_fin = self.client_to_server.first_fin is not None and self.server_to_client.first_fin is not None
        both_fin_acknowledged = (client_completion["first_fin_acknowledged_by_observed_peer_ack"] is True
                                 and server_completion["first_fin_acknowledged_by_observed_peer_ack"] is True)
        payload_sums_align = (client_completion["payload_sum_matches_syn_to_first_fin_sequence_span"] is True
                             and server_completion["payload_sum_matches_syn_to_first_fin_sequence_span"] is True)
        reset_observed = bool(self.client_to_server.rst_count or self.server_to_client.rst_count)
        window = self.client_response_ack_windows.calculated
        ack = self.client_to_server.pure_ack_increments
        interval = self.client_to_server.pure_ack_intervals
        result = {
            "tcp_stream": self.index, "client": self.client, "server": self.server,
            "complete_syn_handshake_observed": self.complete_handshake,
            "final_handshake_ack": packet_example(self.final_handshake_ack) if self.final_handshake_ack else None,
            "handshake_rtt_ms": {
                "syn_to_synack_observed_interval": syn_to_synack_ms,
                "synack_to_third_ack_observed_interval": synack_to_ack_ms,
                "rtt_interval_for_capture_vantage": rtt_interval,
                "rtt_for_capture_vantage": None if negative_rtt_interval else rtt_ms,
                "negative_observed_interval_excluded_from_rtt": negative_rtt_interval,
            },
            "capture_completion": {
                "both_endpoint_fin_observed": both_fin,
                "both_endpoint_fin_acknowledged": both_fin_acknowledged,
                "connection_reset_observed": reset_observed,
                "payload_sums_align_with_syn_to_first_fin_sequence_spans": payload_sums_align,
                "observed_orderly_close_and_payload_sum_alignment":
                    both_fin and both_fin_acknowledged and payload_sums_align and not reset_observed,
                "server_to_client": server_completion,
                "client_to_server": client_completion,
            },
            "server_to_client": self.server_to_client.summary(server_shift, None if vantage == "local" else vantage == "server"),
            "client_to_server": self.client_to_server.summary(client_shift, None if vantage == "local" else vantage == "remote_client"),
            "client_pure_ack_windows_after_first_server_payload": self.client_response_ack_windows.summary(),
            "client_window_change_count_after_first_server_payload": self.window_change_count,
            "client_window_change_samples": self.window_changes,
            "window_change_sample_policy": "first 11 changes and latest change, at most 12",
            "candidate_numeric_comparison": {
                "advertised_window_bytes": CANDIDATE_WINDOW,
                "within_observed_client_response_ack_window_min_max":
                    window.minimum <= CANDIDATE_WINDOW <= window.maximum if window.count else None,
                "ack_every_bytes": CANDIDATE_ACK_BYTES,
                "within_observed_advancing_client_pure_ack_increment_min_max":
                    ack.minimum <= CANDIDATE_ACK_BYTES <= ack.maximum if ack.count else None,
                "ack_interval_ms": CANDIDATE_ACK_INTERVAL_NS / 1_000_000,
                "within_observed_advancing_client_pure_ack_interval_min_max":
                    interval.minimum <= CANDIDATE_ACK_INTERVAL_NS <= interval.maximum if interval.count else None,
            },
        }
        return result


def analyze(lines, server_port: int, vantage: str = "local") -> dict:
    streams: dict[int, Stream] = {}
    matching_packets = untracked_packets = 0
    first_time_ns = last_time_ns = None
    for line in lines:
        if not line.strip():
            continue
        packet = parse_record(line)
        matching_packets += 1
        first_time_ns = packet.time_ns if first_time_ns is None else first_time_ns
        last_time_ns = packet.time_ns
        if packet.stream not in streams:
            if packet.destination_port == server_port and packet.flags & SYN and not packet.flags & ACK:
                streams[packet.stream] = Stream(packet)
            else:
                untracked_packets += 1
                continue
        streams[packet.stream].add(packet, server_port)
    complete = [stream for stream in streams.values() if stream.complete_handshake]
    if not complete:
        raise RuntimeError("capture has no connection with an observed client SYN, matching server SYN-ACK and client ACK")
    selected = max(complete, key=lambda stream: stream.server_to_client.payload_bytes)
    return {
        "server_port": server_port, "capture_vantage": vantage, "matching_tcp_packets": matching_packets,
        "untracked_packets_without_initial_client_syn": untracked_packets,
        "capture_matching_packet_span_seconds": (last_time_ns - first_time_ns) / 1_000_000_000,
        "selection": "complete observed SYN handshake with the largest server-to-client TCP payload sum",
        "streams_with_initial_client_syn": len(streams), "streams_with_complete_handshake": len(complete),
        "stream_payload_totals": [{"tcp_stream": stream.index, "complete_handshake": stream.complete_handshake,
                                  "server_to_client_payload_bytes": stream.server_to_client.payload_bytes,
                                  "client_to_server_payload_bytes": stream.client_to_server.payload_bytes}
                                 for stream in streams.values()],
        "selected_stream": selected.summary(vantage),
        "limitations": [
            "TCP advertised receive windows are changing protocol values, not measurements of allocated receive-buffer capacity.",
            "SYN and SYN-ACK windows are unscaled. Post-SYN scaling applies only when both endpoints offered it; each offer applies to that sender's advertised receive window.",
            "Payload sums include retransmissions and overlap; unique captured application payload coverage is not inferred.",
            "frame.len sums are capture-reported frame lengths. Loopback capture and segmentation/coalescing offload can differ from packets and bytes physically transmitted on a link.",
            "tshark bytes-in-flight and retransmission labels are capture-based TCP analysis, limited by capture loss, ordering, offload and missing packets. No bytes-in-flight samples is reported as unavailable, not zero.",
            "For this download, only server vantage captures bytes-in-flight at the sending endpoint. Remote-client receive-side analysis cannot establish the server's actual outstanding bytes; local vantage does not identify a sending endpoint.",
            "Handshake SYN-to-SYNACK is a remote-client round-trip observation only at remote_client vantage; SYNACK-to-third-ACK is a server round-trip observation only at server vantage. The other interval is endpoint processing plus capture effects, not a network RTT. Negative capture-time intervals are retained as observations but excluded from the RTT value; SYN retransmissions can inflate an interval.",
            "Each direction's tshark ACK RTT samples belong to ACK packets in that direction and time segments sent in the reverse direction; samples can include handshake and close packets. At the timed segment's receiving endpoint, segment-to-ACK intervals observe local ACK response rather than the network round trip. Negative capture-time samples are counted and excluded from the RTT distribution. Intervals include endpoint ACK delay, scheduling and capture effects. Available samples and retransmission ambiguity introduce sampling bias; these are not exact network RTT measurements.",
            "ACK advancement uses unsigned 32-bit deltas smaller than 2^31. Repeated ACK numbers are separate from tshark duplicate-ACK classifications. ACK increments include SYN/FIN sequence-space consumption and do not measure the application's read calls.",
            "Client response-window samples cover pure ACKs after the first observed server payload through capture end, including trailing ACKs and repeated ACKs; they are not limited to ACKs that advance progress.",
            "ACK time intervals reflect captured advancing ACK arrival times. They are not measurements of a configured delayed-ACK timer; the first ACK establishes a baseline.",
            "Window quantiles are exact. ACK increment, interval, ACK RTT and bytes-in-flight quantiles use a bounded deterministic reservoir; their counts, minima, maxima, sums and threshold counts are exact.",
            "An observed handshake does not establish capture completeness. Both FINs, peer FIN acknowledgments and payload sums matching SYN-to-FIN sequence spans are closure evidence, not proof that every packet or the complete HTTP body was captured. Equal sums can conceal compensating capture gaps and overlaps; endpoint HTTP byte counts must establish download completion.",
            "SYN-to-first-FIN payload spans use unsigned 32-bit sequence deltas; transfers spanning a full sequence-number cycle are not distinguished. Payload sums include retransmissions, so mismatches alone do not establish a failed download.",
            "Numeric candidate comparisons describe this native connection only and do not prove FakeTCP receive-window capacity or ACK-policy safety.",
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", type=Path, required=True, help="absolute path to the pcap/pcapng capture")
    parser.add_argument("--server-port", type=int, default=18086)
    parser.add_argument("--vantage", choices=("local", "server", "remote_client"), default="local",
                        help="capture location; server is the download sender, remote_client is the receiver")
    parser.add_argument("--tshark", type=Path, default=Path(r"C:\Program Files\Wireshark\tshark.exe"))
    parser.add_argument("--results", type=Path, required=True, help="absolute output JSON path")
    args = parser.parse_args()
    if not args.capture.is_absolute() or not args.results.is_absolute():
        parser.error("--capture and --results must be absolute paths")
    if not args.capture.is_file() or not args.tshark.is_file():
        parser.error("capture and tshark must be existing files")
    if not 1 <= args.server_port <= 65535:
        parser.error("--server-port must be in 1..65535")
    command = [str(args.tshark), "-n", "-r", str(args.capture), "-Y", f"tcp.port == {args.server_port}",
               "-o", "tcp.desegment_tcp_streams:FALSE", "-o", "tcp.analyze_sequence_numbers:TRUE",
               "-T", "fields", "-E", "separator=/t", "-E", "occurrence=f", "-E", "quote=n"]
    for field in FIELDS:
        command.extend(("-e", field))
    with tempfile.TemporaryFile(mode="w+", encoding="utf-8") as errors:
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=errors, text=True, encoding="utf-8")
        try:
            result = analyze(process.stdout, args.server_port, args.vantage)
        except BaseException:
            process.kill()
            process.wait()
            errors.seek(0)
            error_text = errors.read(16_384).strip()
            if error_text:
                print(error_text)
            raise
        finally:
            process.stdout.close()
        if process.wait():
            errors.seek(0)
            raise RuntimeError(f"tshark failed: {errors.read(16_384).strip()}")
        errors.seek(0)
        diagnostics = errors.read(16_384).strip()
    result.update(capture=str(args.capture), tshark=str(args.tshark), extracted_fields=list(FIELDS))
    if diagnostics:
        result["tshark_diagnostics"] = diagnostics
    args.results.parent.mkdir(parents=True, exist_ok=True)
    args.results.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    selected = result["selected_stream"]
    print(json.dumps({"results": str(args.results), "tcp_stream": selected["tcp_stream"],
                      "server_payload_bytes_including_retransmissions":
                      selected["server_to_client"]["sum_tcp_payload_bytes_including_retransmissions"],
                      "candidate_numeric_comparison": selected["candidate_numeric_comparison"]}, indent=2))


if __name__ == "__main__":
    main()
