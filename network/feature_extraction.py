"""Extract canonical ML feature vectors from aggregated network flows."""

from __future__ import annotations

from typing import Any

import numpy as np

from config import Config

PROTOCOL_NUMBER_MAP: dict[str, int] = {
    "TCP": 6,
    "HTTP": 6,
    "HTTPS": 6,
    "SSH": 6,
    "FTP": 6,
    "UDP": 17,
    "DNS": 17,
    "ICMP": 1,
    "ARP": 0,
}


def flow_to_feature_dict(flow: dict[str, Any]) -> dict[str, float]:
    """Map a flow summary dictionary into the 16 canonical numeric ML features."""
    duration = max(float(flow.get("duration", 0.0)), 0.001)
    proto_str = str(flow.get("protocol", "TCP")).upper()
    proto_num = float(PROTOCOL_NUMBER_MAP.get(proto_str, flow.get("protocol_num", 6)))

    fwd_pkts = max(float(flow.get("total_fwd_packets", flow.get("packet_count", 1))), 1.0)
    bwd_pkts = max(float(flow.get("total_bwd_packets", 0)), 0.0)
    fwd_bytes = max(float(flow.get("total_fwd_bytes", flow.get("byte_count", 64))), 0.0)
    bwd_bytes = max(float(flow.get("total_bwd_bytes", 0)), 0.0)

    total_pkts = fwd_pkts + bwd_pkts
    total_bytes = fwd_bytes + bwd_bytes

    pkt_len_mean = float(flow.get("pkt_len_mean", total_bytes / max(total_pkts, 1.0)))
    pkt_len_std = float(flow.get("pkt_len_std", pkt_len_mean * 0.2))

    return {
        "duration": round(duration, 6),
        "protocol_num": proto_num,
        "src_port": float(flow.get("src_port", 0)),
        "dst_port": float(flow.get("dst_port", 0)),
        "total_fwd_packets": fwd_pkts,
        "total_bwd_packets": bwd_pkts,
        "total_fwd_bytes": fwd_bytes,
        "total_bwd_bytes": bwd_bytes,
        "flow_bytes_per_sec": round(total_bytes / duration, 2),
        "flow_packets_per_sec": round(total_pkts / duration, 2),
        "pkt_len_mean": round(pkt_len_mean, 2),
        "pkt_len_std": round(pkt_len_std, 2),
        "syn_flag_count": float(flow.get("syn_flag_count", 0)),
        "ack_flag_count": float(flow.get("ack_flag_count", 0)),
        "rst_flag_count": float(flow.get("rst_flag_count", 0)),
        "fin_flag_count": float(flow.get("fin_flag_count", 0)),
    }


def flow_to_feature_vector(flow: dict[str, Any]) -> np.ndarray:
    """Return a 1D numpy vector ordered identically to Config.CANONICAL_FEATURES."""
    fdict = flow_to_feature_dict(flow)
    return np.array([fdict[name] for name in Config.CANONICAL_FEATURES], dtype=float)
