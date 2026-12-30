"""Authorized live network traffic capture (Scapy) and labeled traffic simulation."""

from __future__ import annotations

import ipaddress
import random
from datetime import datetime, timezone
from typing import Any

import psutil

from config import Config
from network.packet_analyzer import SCAPY_AVAILABLE, aggregate_packets_to_flows

try:
    from scapy.all import get_if_list, sniff  # type: ignore
except ImportError:  # pragma: no cover
    get_if_list = None  # type: ignore
    sniff = None  # type: ignore


def list_network_interfaces() -> list[dict[str, str]]:
    """Return available host network interfaces with primary IPv4 addresses."""
    interfaces: list[dict[str, str]] = []
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    for name, addr_list in addrs.items():
        ipv4 = ""
        for addr in addr_list:
            if getattr(addr.family, "name", "") == "AF_INET" or str(addr.family) == "AddressFamily.AF_INET":
                ipv4 = addr.address
                break
        is_up = bool(stats[name].isup) if name in stats else False
        interfaces.append(
            {
                "name": name,
                "ipv4": ipv4 or "N/A",
                "status": "UP" if is_up else "DOWN",
            }
        )
    if not interfaces and get_if_list is not None:
        for iface in get_if_list():
            interfaces.append({"name": str(iface), "ipv4": "N/A", "status": "UNKNOWN"})
    return interfaces


def is_ip_in_authorized_cidrs(ip_str: str, authorized_cidrs: list[str]) -> bool:
    """Verify whether an IPv4/IPv6 address belongs to an authorized lab CIDR range."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    for cidr in authorized_cidrs:
        cidr_clean = cidr.strip()
        if not cidr_clean:
            continue
        try:
            net = ipaddress.ip_network(cidr_clean, strict=False)
            if ip_obj in net:
                return True
        except ValueError:
            continue
    return False


def capture_live_traffic(
    interface: str,
    packet_count: int = 50,
    duration_sec: int = 5,
    authorized_cidrs: list[str] | None = None,
    live_capture_enabled: bool = False,
) -> dict[str, Any]:
    """Capture bounded live packets on an explicitly authorized interface using Scapy."""
    if not live_capture_enabled:
        raise PermissionError(
            "Live capture is disabled by policy. Enable 'live_capture_enabled' in Settings "
            "only for an explicitly authorized lab environment."
        )
    if not SCAPY_AVAILABLE or sniff is None:
        raise RuntimeError("Scapy is not installed or packet sniffing is unavailable.")

    available_names = {iface["name"] for iface in list_network_interfaces()}
    if interface and available_names and interface not in available_names:
        raise ValueError(f"Unknown network interface: {interface}")

    bounded_count = min(max(1, int(packet_count)), Config.MAX_CAPTURE_PACKETS)
    bounded_timeout = min(max(1, int(duration_sec)), Config.MAX_CAPTURE_DURATION_SEC)
    cidrs = authorized_cidrs or Config.DEFAULT_AUTHORIZED_CIDRS

    try:
        packets = sniff(iface=interface or None, count=bounded_count, timeout=bounded_timeout)
    except Exception as exc:
        raise RuntimeError(
            f"Live capture failed on interface '{interface}': {exc}. "
            "Ensure administrator/root privileges and Npcap (Windows) or libpcap (Linux) are installed."
        ) from exc

    all_flows = aggregate_packets_to_flows(list(packets), traffic_source="live")
    # Keep only flows touching authorized CIDRs
    authorized_flows = [
        f
        for f in all_flows
        if is_ip_in_authorized_cidrs(f["src_ip"], cidrs) or is_ip_in_authorized_cidrs(f["dst_ip"], cidrs)
    ]

    return {
        "interface": interface or "default",
        "traffic_source": "live",
        "packets_captured": len(packets),
        "flows_extracted": len(authorized_flows),
        "filtered_out_flows": len(all_flows) - len(authorized_flows),
        "flows": authorized_flows,
    }


def generate_simulated_traffic_batch(count: int = 12, profile: str = "mixed") -> list[dict[str, Any]]:
    """Generate explicitly labeled SIMULATED network flows for safe lab demonstrations."""
    bounded = min(max(1, int(count)), 100)
    rng = random.Random()
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    flows: list[dict[str, Any]] = []

    normal_templates = [
        ("HTTPS", 443, 0.85, 14, 12, 480.0, 120.0, 1, 10, 0, 1),
        ("HTTP", 80, 0.45, 8, 7, 360.0, 95.0, 1, 6, 0, 1),
        ("DNS", 53, 0.04, 1, 1, 88.0, 22.0, 0, 0, 0, 0),
        ("SSH", 22, 1.40, 18, 16, 210.0, 75.0, 1, 14, 0, 1),
    ]

    attack_templates = [
        ("TCP", 80, 0.12, 180, 1, 820.0, 45.0, 65, 1, 2, 0, "Simulated SYN/DoS Flood"),
        ("TCP", 445, 0.015, 2, 0, 58.0, 6.0, 1, 0, 1, 0, "Simulated PortScan Probe"),
        ("SSH", 22, 0.95, 24, 20, 130.0, 32.0, 1, 18, 2, 1, "Simulated SSH Brute-Force"),
        ("TCP", 6667, 2.20, 28, 26, 235.0, 65.0, 1, 20, 0, 1, "Simulated Botnet C2 Beacon"),
    ]

    for idx in range(bounded):
        if profile == "normal":
            is_attack = False
        elif profile == "attack":
            is_attack = True
        else:
            is_attack = rng.random() < 0.38

        src_ip = f"192.168.1.{rng.randint(20, 95)}" if not is_attack else f"10.0.2.{rng.randint(10, 199)}"
        dst_ip = f"192.168.1.{rng.randint(2, 15)}"

        if not is_attack:
            proto, dport, dur, fp, bp, pmean, pstd, syn, ack, rst, fin = rng.choice(normal_templates)
            dur = round(dur * rng.uniform(0.7, 1.4), 4)
            fwd_bytes = int(fp * pmean * rng.uniform(0.85, 1.15))
            bwd_bytes = int(bp * pmean * rng.uniform(0.8, 1.1))
            summary = f"[SIMULATED] Normal {proto} session {src_ip} -> {dst_ip}:{dport}"
        else:
            proto, dport, dur, fp, bp, pmean, pstd, syn, ack, rst, fin, label_hint = rng.choice(attack_templates)
            if "PortScan" in label_hint:
                dport = rng.choice([21, 23, 135, 139, 445, 3389, 8080, 5900])
            dur = round(dur * rng.uniform(0.8, 1.3), 4)
            fwd_bytes = int(max(40, fp * pmean * rng.uniform(0.85, 1.15)))
            bwd_bytes = int(max(0, bp * pmean * rng.uniform(0.5, 1.0)))
            summary = f"[SIMULATED] {label_hint} {src_ip} -> {dst_ip}:{dport}"

        flows.append(
            {
                "timestamp": now_iso,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": rng.randint(1024, 65000),
                "dst_port": dport,
                "protocol": proto,
                "packet_count": fp + bp,
                "byte_count": fwd_bytes + bwd_bytes,
                "duration": dur,
                "tcp_flags": "S" if syn > 5 else ("SA" if ack > 0 else ""),
                "traffic_source": "simulated",
                "total_fwd_packets": fp,
                "total_bwd_packets": bp,
                "total_fwd_bytes": fwd_bytes,
                "total_bwd_bytes": bwd_bytes,
                "pkt_len_mean": round(pmean, 2),
                "pkt_len_std": round(pstd, 2),
                "syn_flag_count": syn,
                "ack_flag_count": ack,
                "rst_flag_count": rst,
                "fin_flag_count": fin,
                "raw_summary": summary,
            }
        )

    return flows
