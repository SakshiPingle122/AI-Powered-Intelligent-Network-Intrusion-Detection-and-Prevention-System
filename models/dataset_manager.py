"""Dataset integration, schema mapping (CICIDS2017 & UNSW-NB15), cleaning, and normalization."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.preprocessing import LabelEncoder, StandardScaler

from config import Config

PROTOCOL_MAP: dict[str, int] = {
    "TCP": 6,
    "UDP": 17,
    "ICMP": 1,
    "ARP": 0,
    "DNS": 17,
    "HTTP": 6,
    "HTTPS": 6,
    "SSH": 6,
    "FTP": 6,
}

# Normalize raw dataset labels into unified cybersecurity categories
LABEL_NORMALIZATION_MAP: dict[str, str] = {
    "benign": "Normal",
    "normal": "Normal",
    "0": "Normal",
    "dos hulk": "DoS/DDoS",
    "dos goldeneye": "DoS/DDoS",
    "dos slowloris": "DoS/DDoS",
    "dos slowhttptest": "DoS/DDoS",
    "ddos": "DoS/DDoS",
    "dos": "DoS/DDoS",
    "dos/ddos": "DoS/DDoS",
    "portscan": "PortScan",
    "port scan": "PortScan",
    "reconnaissance": "Reconnaissance",
    "analysis": "Reconnaissance",
    "ftp-patator": "BruteForce",
    "ssh-patator": "BruteForce",
    "bruteforce": "BruteForce",
    "brute force": "BruteForce",
    "bot": "Botnet",
    "botnet": "Botnet",
    "web attack - brute force": "WebAttack",
    "web attack - xss": "WebAttack",
    "web attack - sql injection": "WebAttack",
    "webattack": "WebAttack",
    "exploits": "Exploits",
    "backdoor": "Backdoor",
    "fuzzers": "Fuzzers",
    "generic": "Exploits",
    "worms": "Malware",
    "shellcode": "Exploits",
    "infiltration": "Infiltration",
    "heartbleed": "Exploits",
}


@dataclass
class PreparedDataset:
    """Container holding cleaned, scaled features and labels ready for ML training."""

    dataset_name: str
    schema_detected: str
    X_raw: pd.DataFrame
    X_scaled: np.ndarray
    y_binary: np.ndarray
    y_multiclass: np.ndarray
    class_names: list[str]
    scaler: StandardScaler
    label_encoder: LabelEncoder
    stats: dict[str, Any]


def _normalize_label(raw_val: Any) -> str:
    """Map dataset-specific attack names to canonical threat categories."""
    text = str(raw_val).strip()
    if not text or text.lower() == "nan":
        return "Normal"
    lowered = text.lower()
    if lowered in LABEL_NORMALIZATION_MAP:
        return LABEL_NORMALIZATION_MAP[lowered]
    for key, mapped in LABEL_NORMALIZATION_MAP.items():
        if key in lowered:
            return mapped
    return text.title()


def _map_protocol_column(series: pd.Series) -> pd.Series:
    """Convert string/numeric protocol values into numeric IANA numbers."""
    def _conv(val: Any) -> float:
        if pd.isna(val):
            return 6.0
        s = str(val).strip().upper()
        if s in PROTOCOL_MAP:
            return float(PROTOCOL_MAP[s])
        try:
            return float(s)
        except ValueError:
            return 6.0

    return series.apply(_conv)


def detect_schema(columns: list[str]) -> str:
    """Identify whether a CSV follows CICIDS2017, UNSW-NB15, or Canonical format."""
    lowered = {c.strip().lower() for c in columns}
    if {"flow duration", "total fwd packets", "destination port"}.issubset(lowered):
        return "CICIDS2017"
    if {"dur", "spkts", "dpkts", "sbytes", "dbytes"}.issubset(lowered):
        return "UNSW-NB15"
    if set(Config.CANONICAL_FEATURES).issubset(lowered):
        return "Canonical"
    return "Generic"


def _extract_canonical_dataframe(df: pd.DataFrame) -> tuple[pd.DataFrame, pd.Series, str]:
    """Map raw DataFrame columns from CICIDS2017 / UNSW-NB15 / Canonical into 16 canonical features + label."""
    df = df.copy()
    df.columns = [str(c).strip() for c in df.columns]
    schema = detect_schema(list(df.columns))
    col_lookup = {c.lower(): c for c in df.columns}

    def get_col(candidates: list[str], default: float = 0.0) -> pd.Series:
        for cand in candidates:
            if cand.lower() in col_lookup:
                return pd.to_numeric(df[col_lookup[cand.lower()]], errors="coerce")
        return pd.Series(np.full(len(df), default, dtype=float), index=df.index)

    out = pd.DataFrame(index=df.index)

    if schema == "CICIDS2017":
        # CICIDS2017 stores Flow Duration in microseconds
        out["duration"] = get_col(["Flow Duration"]) / 1_000_000.0
        if "protocol" in col_lookup:
            out["protocol_num"] = _map_protocol_column(df[col_lookup["protocol"]])
        else:
            out["protocol_num"] = 6.0
        out["src_port"] = get_col(["Source Port", "Src Port"], 0.0)
        out["dst_port"] = get_col(["Destination Port", "Dst Port"], 0.0)
        out["total_fwd_packets"] = get_col(["Total Fwd Packets"], 1.0)
        out["total_bwd_packets"] = get_col(["Total Backward Packets"], 0.0)
        out["total_fwd_bytes"] = get_col(["Total Length of Fwd Packets"], 0.0)
        out["total_bwd_bytes"] = get_col(["Total Length of Bwd Packets"], 0.0)
        out["flow_bytes_per_sec"] = get_col(["Flow Bytes/s"], 0.0)
        out["flow_packets_per_sec"] = get_col(["Flow Packets/s"], 0.0)
        out["pkt_len_mean"] = get_col(["Packet Length Mean"], 0.0)
        out["pkt_len_std"] = get_col(["Packet Length Std"], 0.0)
        out["syn_flag_count"] = get_col(["SYN Flag Count"], 0.0)
        out["ack_flag_count"] = get_col(["ACK Flag Count"], 0.0)
        out["rst_flag_count"] = get_col(["RST Flag Count"], 0.0)
        out["fin_flag_count"] = get_col(["FIN Flag Count"], 0.0)
        label_col = col_lookup.get("label")
    elif schema == "UNSW-NB15":
        dur = get_col(["dur"], 0.0).clip(lower=0.0)
        out["duration"] = dur
        if "proto" in col_lookup:
            out["protocol_num"] = _map_protocol_column(df[col_lookup["proto"]])
        else:
            out["protocol_num"] = 6.0
        out["src_port"] = get_col(["sport"], 0.0)
        out["dst_port"] = get_col(["dsport"], 0.0)
        spkts = get_col(["spkts"], 1.0)
        dpkts = get_col(["dpkts"], 0.0)
        sbytes = get_col(["sbytes"], 0.0)
        dbytes = get_col(["dbytes"], 0.0)
        out["total_fwd_packets"] = spkts
        out["total_bwd_packets"] = dpkts
        out["total_fwd_bytes"] = sbytes
        out["total_bwd_bytes"] = dbytes
        safe_dur = dur.replace(0.0, 0.001)
        out["flow_bytes_per_sec"] = (sbytes + dbytes) / safe_dur
        out["flow_packets_per_sec"] = get_col(["rate"], 0.0).fillna((spkts + dpkts) / safe_dur)
        smean = get_col(["smean"], 0.0)
        dmean = get_col(["dmean"], 0.0)
        out["pkt_len_mean"] = (smean + dmean) / 2.0
        out["pkt_len_std"] = (smean - dmean).abs() * 0.5
        out["syn_flag_count"] = get_col(["synack", "syn_flag_count"], 0.0)
        out["ack_flag_count"] = get_col(["ackdat", "ack_flag_count"], 0.0)
        out["rst_flag_count"] = get_col(["rst_flag_count"], 0.0)
        out["fin_flag_count"] = get_col(["fin_flag_count"], 0.0)
        label_col = col_lookup.get("attack_cat") or col_lookup.get("label")
    else:
        for feat in Config.CANONICAL_FEATURES:
            if feat == "protocol_num" and feat not in col_lookup and "protocol" in col_lookup:
                out[feat] = _map_protocol_column(df[col_lookup["protocol"]])
            else:
                out[feat] = get_col([feat], 0.0)
        label_col = col_lookup.get("label") or col_lookup.get("attack_cat") or col_lookup.get("attack_label")

    if label_col and label_col in df.columns:
        raw_labels = df[label_col].apply(_normalize_label)
    else:
        raw_labels = pd.Series(["Normal"] * len(df), index=df.index)

    return out, raw_labels, schema


def load_and_preprocess_csv(csv_path: Path | str, max_rows: int = 25000) -> PreparedDataset:
    """Load a CSV dataset, clean duplicates/missing/infinite values, and normalize features."""
    path = Path(csv_path)
    if not path.exists():
        raise FileNotFoundError(f"Dataset file not found: {path}")

    raw_df = pd.read_csv(path, nrows=max_rows, low_memory=False)
    raw_row_count = int(len(raw_df))
    if raw_row_count == 0:
        raise ValueError("Uploaded CSV dataset is empty.")

    features_df, labels_series, schema = _extract_canonical_dataframe(raw_df)

    # Combine temporarily to deduplicate consistently
    combined = features_df.copy()
    combined["__label__"] = labels_series

    # Replace inf/-inf with NaN and count missing values before imputation
    combined = combined.replace([np.inf, -np.inf], np.nan)
    missing_before = int(combined[Config.CANONICAL_FEATURES].isna().sum().sum())

    before_dedup = len(combined)
    combined = combined.drop_duplicates()
    duplicates_removed = int(before_dedup - len(combined))

    # Median imputation per numeric feature
    for feat in Config.CANONICAL_FEATURES:
        median_val = combined[feat].median()
        if pd.isna(median_val):
            median_val = 0.0
        combined[feat] = combined[feat].fillna(float(median_val)).clip(lower=0.0, upper=1e9)

    X_clean = combined[Config.CANONICAL_FEATURES].reset_index(drop=True)
    y_text = combined["__label__"].reset_index(drop=True)

    y_binary = (y_text != "Normal").astype(int).to_numpy()
    label_encoder = LabelEncoder()
    y_multiclass = label_encoder.fit_transform(y_text)
    class_names = [str(c) for c in label_encoder.classes_]

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X_clean.to_numpy(dtype=float))

    label_counts = {str(k): int(v) for k, v in y_text.value_counts().to_dict().items()}

    stats = {
        "dataset_name": path.name,
        "schema_detected": schema,
        "raw_rows": raw_row_count,
        "duplicates_removed": duplicates_removed,
        "missing_values_imputed": missing_before,
        "clean_rows": int(len(X_clean)),
        "feature_count": len(Config.CANONICAL_FEATURES),
        "label_distribution": label_counts,
        "attack_ratio": round(float(y_binary.mean()), 4),
    }

    return PreparedDataset(
        dataset_name=path.name,
        schema_detected=schema,
        X_raw=X_clean,
        X_scaled=X_scaled,
        y_binary=y_binary,
        y_multiclass=y_multiclass,
        class_names=class_names,
        scaler=scaler,
        label_encoder=label_encoder,
        stats=stats,
    )


def generate_sample_datasets(samples_dir: Path | None = None, seed: int = 42) -> tuple[Path, Path]:
    """Generate realistic CICIDS2017 and UNSW-NB15 formatted demonstration CSV datasets."""
    target_dir = samples_dir or Config.SAMPLES_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(seed)

    cic_path = target_dir / "cicids2017_sample.csv"
    unsw_path = target_dir / "unsw_nb15_sample.csv"

    # 1. Generate CICIDS2017-schema sample (1,500 rows with realistic overlapping regions + minor noise/NaNs/dups)
    cic_rows: list[dict[str, Any]] = []
    cic_specs = [
        ("BENIGN", 750),
        ("DDoS", 250),
        ("PortScan", 200),
        ("FTP-Patator", 150),
        ("Bot", 150),
    ]
    for label, count in cic_specs:
        for _ in range(count):
            if label == "BENIGN":
                dur_us = float(rng.integers(50_000, 3_500_000))
                dport = int(rng.choice([80, 443, 53, 22, 8080, 123]))
                proto = 17 if dport in (53, 123) else 6
                fwd_pkts = int(rng.integers(3, 28))
                bwd_pkts = int(rng.integers(2, 26))
                pkt_mean = float(rng.normal(420, 180))
                pkt_mean = max(48.0, pkt_mean)
                pkt_std = float(rng.uniform(20, 210))
                syn, ack, rst, fin = int(rng.integers(0, 2)), int(rng.integers(1, 15)), 0, int(rng.integers(0, 2))
            elif label == "DDoS":
                dur_us = float(rng.integers(5_000, 450_000))
                dport = int(rng.choice([80, 443, 8080]))
                proto = 6
                fwd_pkts = int(rng.integers(45, 320))
                bwd_pkts = int(rng.integers(0, 5))
                pkt_mean = float(rng.normal(860, 240))
                pkt_mean = max(60.0, pkt_mean)
                pkt_std = float(rng.uniform(10, 120))
                syn, ack, rst, fin = int(rng.integers(12, 95)), int(rng.integers(0, 4)), int(rng.integers(0, 6)), 0
            elif label == "PortScan":
                dur_us = float(rng.integers(1_000, 40_000))
                dport = int(rng.integers(1, 65000))
                proto = 6
                fwd_pkts = int(rng.integers(1, 4))
                bwd_pkts = int(rng.integers(0, 2))
                pkt_mean = float(rng.uniform(44, 78))
                pkt_std = float(rng.uniform(0, 14))
                syn, ack, rst, fin = 1, 0, int(rng.integers(0, 2)), 0
            elif label == "FTP-Patator":
                dur_us = float(rng.integers(150_000, 2_000_000))
                dport = int(rng.choice([21, 22]))
                proto = 6
                fwd_pkts = int(rng.integers(12, 35))
                bwd_pkts = int(rng.integers(10, 30))
                pkt_mean = float(rng.normal(135, 45))
                pkt_mean = max(52.0, pkt_mean)
                pkt_std = float(rng.uniform(15, 70))
                syn, ack, rst, fin = 1, int(rng.integers(8, 25)), int(rng.integers(1, 4)), 1
            else:  # Bot
                dur_us = float(rng.integers(400_000, 6_000_000))
                dport = int(rng.choice([6667, 8080, 443, 8443]))
                proto = 6
                fwd_pkts = int(rng.integers(8, 45))
                bwd_pkts = int(rng.integers(8, 42))
                pkt_mean = float(rng.normal(240, 95))
                pkt_mean = max(50.0, pkt_mean)
                pkt_std = float(rng.uniform(25, 110))
                syn, ack, rst, fin = 1, int(rng.integers(6, 30)), 0, int(rng.integers(0, 2))

            fwd_bytes = int(max(40, fwd_pkts * pkt_mean * rng.uniform(0.85, 1.15)))
            bwd_bytes = int(max(0, bwd_pkts * pkt_mean * rng.uniform(0.65, 1.1)))
            dur_sec = max(dur_us / 1_000_000.0, 0.001)
            cic_rows.append(
                {
                    "Source Port": int(rng.integers(1024, 65535)),
                    "Destination Port": dport,
                    "Protocol": proto,
                    "Flow Duration": round(dur_us, 2),
                    "Total Fwd Packets": fwd_pkts,
                    "Total Backward Packets": bwd_pkts,
                    "Total Length of Fwd Packets": fwd_bytes,
                    "Total Length of Bwd Packets": bwd_bytes,
                    "Flow Bytes/s": round((fwd_bytes + bwd_bytes) / dur_sec, 2),
                    "Flow Packets/s": round((fwd_pkts + bwd_pkts) / dur_sec, 2),
                    "Packet Length Mean": round(pkt_mean, 2),
                    "Packet Length Std": round(pkt_std, 2),
                    "SYN Flag Count": syn,
                    "ACK Flag Count": ack,
                    "RST Flag Count": rst,
                    "FIN Flag Count": fin,
                    "Label": label,
                }
            )

    cic_df = pd.DataFrame(cic_rows)
    # Inject small realistic imperfections (5 missing values and 10 duplicate rows) so cleaning pipeline demonstrates real work
    for idx in (12, 47, 215, 610, 980):
        cic_df.loc[idx, "Flow Bytes/s"] = np.nan
    cic_df = pd.concat([cic_df, cic_df.iloc[:10]], ignore_index=True)
    cic_df = cic_df.sample(frac=1.0, random_state=seed).reset_index(drop=True)
    cic_df.to_csv(cic_path, index=False)

    # 2. Generate UNSW-NB15-schema sample (1,200 rows)
    unsw_rows: list[dict[str, Any]] = []
    unsw_specs = [
        ("Normal", 0, 620),
        ("DoS", 1, 180),
        ("Exploits", 1, 160),
        ("Reconnaissance", 1, 140),
        ("Fuzzers", 1, 100),
    ]
    for attack_cat, bin_label, count in unsw_specs:
        for _ in range(count):
            if attack_cat == "Normal":
                dur = float(rng.uniform(0.05, 3.0))
                proto = str(rng.choice(["tcp", "udp"]))
                dsport = int(rng.choice([80, 443, 53, 22]))
                spkts = int(rng.integers(4, 30))
                dpkts = int(rng.integers(3, 28))
                smean = float(rng.normal(380, 140))
                dmean = float(rng.normal(460, 180))
            elif attack_cat == "DoS":
                dur = float(rng.uniform(0.005, 0.35))
                proto = "tcp"
                dsport = int(rng.choice([80, 443]))
                spkts = int(rng.integers(50, 260))
                dpkts = int(rng.integers(0, 4))
                smean = float(rng.normal(780, 210))
                dmean = float(rng.uniform(0, 90))
            elif attack_cat == "Exploits":
                dur = float(rng.uniform(0.2, 2.5))
                proto = "tcp"
                dsport = int(rng.choice([445, 139, 80, 21, 8080]))
                spkts = int(rng.integers(14, 65))
                dpkts = int(rng.integers(8, 45))
                smean = float(rng.normal(640, 190))
                dmean = float(rng.normal(280, 130))
            elif attack_cat == "Reconnaissance":
                dur = float(rng.uniform(0.001, 0.05))
                proto = str(rng.choice(["tcp", "udp", "icmp"]))
                dsport = int(rng.integers(1, 65000))
                spkts = int(rng.integers(1, 5))
                dpkts = int(rng.integers(0, 2))
                smean = float(rng.uniform(42, 95))
                dmean = float(rng.uniform(0, 64))
            else:  # Fuzzers
                dur = float(rng.uniform(0.1, 1.8))
                proto = str(rng.choice(["tcp", "udp"]))
                dsport = int(rng.choice([80, 25, 21, 8000]))
                spkts = int(rng.integers(18, 90))
                dpkts = int(rng.integers(4, 25))
                smean = float(rng.normal(520, 260))
                dmean = float(rng.normal(140, 90))

            smean = max(40.0, smean)
            dmean = max(0.0, dmean)
            sbytes = int(max(40, spkts * smean))
            dbytes = int(max(0, dpkts * dmean))
            unsw_rows.append(
                {
                    "dur": round(dur, 4),
                    "proto": proto,
                    "sport": int(rng.integers(1024, 65535)),
                    "dsport": dsport,
                    "spkts": spkts,
                    "dpkts": dpkts,
                    "sbytes": sbytes,
                    "dbytes": dbytes,
                    "rate": round((spkts + dpkts) / max(dur, 0.001), 2),
                    "smean": round(smean, 2),
                    "dmean": round(dmean, 2),
                    "synack": 1 if proto == "tcp" else 0,
                    "ackdat": int(min(dpkts, 10)) if proto == "tcp" else 0,
                    "attack_cat": attack_cat,
                    "label": bin_label,
                }
            )

    unsw_df = pd.DataFrame(unsw_rows).sample(frac=1.0, random_state=seed).reset_index(drop=True)
    unsw_df.to_csv(unsw_path, index=False)
    return cic_path, unsw_path
