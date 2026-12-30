"""Packet inspection and bi-directional network flow aggregation using Scapy."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

import numpy as np

try:
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.l2 import ARP
    SCAPY_AVAILABLE = True
except ImportError:  # pragma: no cover
    IP = TCP = UDP = ICMP = ARP = None  # type: ignore[assignment]
    SCAPY_AVAILABLE = False


def inspect_scapy_packet(pkt: Any) -> dict[str, Any] | None:
    """Extract metadata from a single Scapy packet into a normalized dictionary."""
    if not SCAPY_AVAILABLE:
        return None

    timestamp = float(getattr(pkt, "time", 0.0) or 0.0)
    pkt_len = int(len(pkt))

    if IP is not None and pkt.haslayer(IP):
        ip_layer = pkt[IP]
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
        proto = "OTHER"
        src_port = 0
        dst_port = 0
        flags_str = ""
        syn = ack = rst = fin = 0

        if TCP is not None and pkt.haslayer(TCP):
            tcp = pkt[TCP]
            src_port = int(tcp.sport)
            dst_port = int(tcp.dport)
            proto = "HTTPS" if 443 in (src_port, dst_port) else ("HTTP" if 80 in (src_port, dst_port) else ("SSH" if 22 in (src_port, dst_port) else "TCP"))
            flags_str = str(tcp.flags)
            syn = 1 if "S" in flags_str else 0
            ack = 1 if "A" in flags_str else 0
            rst = 1 if "R" in flags_str else 0
            fin = 1 if "F" in flags_str else 0
        elif UDP is not None and pkt.haslayer(UDP):
            udp = pkt[UDP]
            src_port = int(udp.sport)
            dst_port = int(udp.dport)
            proto = "DNS" if 53 in (src_port, dst_port) else "UDP"
        elif ICMP is not None and pkt.haslayer(ICMP):
            proto = "ICMP"

        return {
            "time": timestamp,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": proto,
            "length": pkt_len,
            "flags": flags_str,
            "syn": syn,
            "ack": ack,
            "rst": rst,
            "fin": fin,
        }

    if ARP is not None and pkt.haslayer(ARP):
        arp = pkt[ARP]
        return {
            "time": timestamp,
            "src_ip": str(arp.psrc),
            "dst_ip": str(arp.pdst),
            "src_port": 0,
            "dst_port": 0,
            "protocol": "ARP",
            "length": pkt_len,
            "flags": f"op={arp.op}",
            "syn": 0,
            "ack": 0,
            "rst": 0,
            "fin": 0,
        }

    return None


def aggregate_packets_to_flows(packets: list[Any], traffic_source: str = "pcap") -> list[dict[str, Any]]:
    """Aggregate raw Scapy packets into flow records with directional counts and timing statistics."""
    grouped: dict[tuple[str, str, int, int, str], list[dict[str, Any]]] = defaultdict(list)
    endpoint_map: dict[tuple[str, str, int, int, str], tuple[str, str, int, int, str]] = {}

    for pkt in packets:
        info = inspect_scapy_packet(pkt)
        if not info:
            continue
        fwd = (info["src_ip"], info["dst_ip"], info["src_port"], info["dst_port"], info["protocol"])
        rev = (info["dst_ip"], info["src_ip"], info["dst_port"], info["src_port"], info["protocol"])
        if fwd in grouped:
            key = fwd
            info["direction"] = "fwd"
        elif rev in grouped:
            key = rev
            info["direction"] = "bwd"
        else:
            key = fwd
            endpoint_map[key] = fwd
            info["direction"] = "fwd"
        grouped[key].append(info)

    flows: list[dict[str, Any]] = []
    for key, pkt_list in grouped.items():
        src_ip, dst_ip, src_port, dst_port, proto = endpoint_map[key]
        times = [p["time"] for p in pkt_list if p["time"] > 0]
        duration = (max(times) - min(times)) if len(times) >= 2 else 0.01
        duration = max(float(duration), 0.001)

        fwd_pkts = [p for p in pkt_list if p["direction"] == "fwd"]
        bwd_pkts = [p for p in pkt_list if p["direction"] == "bwd"]
        lengths = [p["length"] for p in pkt_list]

        flags_set = sorted({p["flags"] for p in pkt_list if p["flags"]})
        first_ts = min(times) if times else 0.0
        iso_time = (
            datetime.fromtimestamp(first_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            if first_ts > 0
            else datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        )

        flows.append(
            {
                "timestamp": iso_time,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "protocol": proto,
                "packet_count": len(pkt_list),
                "byte_count": int(sum(lengths)),
                "duration": round(duration, 4),
                "tcp_flags": ",".join(flags_set)[:32],
                "traffic_source": traffic_source,
                "total_fwd_packets": len(fwd_pkts),
                "total_bwd_packets": len(bwd_pkts),
                "total_fwd_bytes": int(sum(p["length"] for p in fwd_pkts)),
                "total_bwd_bytes": int(sum(p["length"] for p in bwd_pkts)),
                "pkt_len_mean": round(float(np.mean(lengths)), 2),
                "pkt_len_std": round(float(np.std(lengths)), 2),
                "syn_flag_count": sum(p["syn"] for p in pkt_list),
                "ack_flag_count": sum(p["ack"] for p in pkt_list),
                "rst_flag_count": sum(p["rst"] for p in pkt_list),
                "fin_flag_count": sum(p["fin"] for p in pkt_list),
                "raw_summary": f"{proto} {src_ip}:{src_port} -> {dst_ip}:{dst_port} ({len(pkt_list)} pkts)",
            }
        )

    return flows
