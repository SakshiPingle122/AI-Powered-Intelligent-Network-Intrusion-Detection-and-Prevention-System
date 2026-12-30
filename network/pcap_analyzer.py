"""Offline PCAP file analysis and sample PCAP generation using Scapy."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from config import Config
from network.packet_analyzer import SCAPY_AVAILABLE, aggregate_packets_to_flows

try:
    from scapy.all import IP, TCP, UDP, ICMP, Raw, rdpcap, wrpcap  # type: ignore
except ImportError:  # pragma: no cover
    rdpcap = wrpcap = None  # type: ignore


def analyze_pcap_file(pcap_path: Path | str, max_packets: int = 2000) -> dict[str, Any]:
    """Read an offline PCAP/PCAPNG file with Scapy and return extracted flows and summary stats."""
    if not SCAPY_AVAILABLE or rdpcap is None:
        raise RuntimeError("Scapy is not available in this Python environment.")

    path = Path(pcap_path)
    if not path.exists():
        raise FileNotFoundError(f"PCAP file not found: {path}")

    packets = rdpcap(str(path), count=max_packets)
    flows = aggregate_packets_to_flows(list(packets), traffic_source="pcap")

    protocol_counts: dict[str, int] = {}
    for flow in flows:
        proto = flow["protocol"]
        protocol_counts[proto] = protocol_counts.get(proto, 0) + 1

    return {
        "filename": path.name,
        "packets_inspected": len(packets),
        "flows_extracted": len(flows),
        "protocol_distribution": protocol_counts,
        "flows": flows,
    }


def generate_sample_pcap(output_path: Path | str | None = None) -> Path:
    """Create a realistic sample .pcap file for offline inspection and Wireshark demonstration."""
    if not SCAPY_AVAILABLE or wrpcap is None:
        raise RuntimeError("Scapy is required to generate sample PCAP files.")

    target = Path(output_path) if output_path else (Config.SAMPLES_DIR / "demo_traffic.pcap")
    target.parent.mkdir(parents=True, exist_ok=True)

    packets: list[Any] = []
    base_time = 1765710000.0

    # Normal HTTPS session (192.168.1.50 -> 192.168.1.10:443)
    for idx in range(6):
        flags = "S" if idx == 0 else ("FA" if idx == 5 else "PA")
        pkt = IP(src="192.168.1.50", dst="192.168.1.10") / TCP(sport=51420, dport=443, flags=flags) / Raw(load=b"TLS_APP_DATA" * 18)
        pkt.time = base_time + idx * 0.12
        packets.append(pkt)
        resp = IP(src="192.168.1.10", dst="192.168.1.50") / TCP(sport=443, dport=51420, flags="PA" if idx < 5 else "A") / Raw(load=b"TLS_SERVER_OK" * 24)
        resp.time = base_time + idx * 0.12 + 0.03
        packets.append(resp)

    # Normal DNS query/response
    q = IP(src="192.168.1.55", dst="192.168.1.1") / UDP(sport=58112, dport=53) / Raw(load=b"DNS_QUERY_INTERNAL")
    q.time = base_time + 1.1
    a = IP(src="192.168.1.1", dst="192.168.1.55") / UDP(sport=53, dport=58112) / Raw(load=b"DNS_ANS_192_168_1_10" * 3)
    a.time = base_time + 1.12
    packets.extend([q, a])

    # Simulated PortScan burst from 10.0.2.99 -> 192.168.1.10 across multiple ports
    for offset, port in enumerate([21, 22, 23, 25, 80, 135, 139, 445, 3389, 8080]):
        syn_pkt = IP(src="10.0.2.99", dst="192.168.1.10") / TCP(sport=42000 + offset, dport=port, flags="S")
        syn_pkt.time = base_time + 2.0 + offset * 0.004
        packets.append(syn_pkt)

    # Simulated SYN Flood burst from 172.16.8.77 -> 192.168.1.10:80
    for idx in range(60):
        flood_pkt = IP(src="172.16.8.77", dst="192.168.1.10") / TCP(sport=31000, dport=80, flags="S") / Raw(load=b"X" * 640)
        flood_pkt.time = base_time + 3.0 + idx * 0.002
        packets.append(flood_pkt)

    # Simulated ICMP ping sweep
    for host in range(10, 16):
        ping = IP(src="10.0.2.99", dst=f"192.168.1.{host}") / ICMP(type=8, code=0) / Raw(load=b"PING")
        ping.time = base_time + 4.0 + (host - 10) * 0.05
        packets.append(ping)

    wrpcap(str(target), packets)
    return target
