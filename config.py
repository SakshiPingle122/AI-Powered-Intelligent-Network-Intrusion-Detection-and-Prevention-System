"""Central configuration for AI-Powered Intelligent Network Intrusion Detection and Prevention System."""

from __future__ import annotations

import os
import secrets
from datetime import timedelta
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def _load_or_create_secret_key() -> str:
    """Return a stable secret key from environment or a local non-committed key file."""
    env_key = os.environ.get("AI_IDS_SECRET_KEY")
    if env_key:
        return env_key
    key_file = BASE_DIR / ".secret_key"
    if key_file.exists():
        stored = key_file.read_text(encoding="utf-8").strip()
        if stored:
            return stored
    generated = secrets.token_hex(32)
    try:
        key_file.write_text(generated, encoding="utf-8")
    except OSError:
        pass
    return generated


class Config:
    """Application-wide settings for Flask, SQLite, ML models, and authorized network monitoring."""

    BASE_DIR = BASE_DIR
    APP_NAME = "AI-Powered Intelligent Network Intrusion Detection & Prevention System"
    APP_SHORT_NAME = "AEGIS AI-IDS/IPS"
    VERSION = "1.0.0"

    SECRET_KEY = _load_or_create_secret_key()
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("AI_IDS_COOKIE_SECURE", "0") == "1"
    PERMANENT_SESSION_LIFETIME = timedelta(hours=4)

    # Paths
    DATABASE_DIR = BASE_DIR / "database"
    DATABASE_PATH = Path(os.environ.get("AI_IDS_DB_PATH", str(DATABASE_DIR / "ai_ids_ips.db")))
    SCHEMA_PATH = DATABASE_DIR / "schema.sql"

    DATASETS_DIR = BASE_DIR / "datasets"
    SAMPLES_DIR = DATASETS_DIR / "samples"
    UPLOAD_FOLDER = DATASETS_DIR / "uploads"
    PCAP_UPLOAD_FOLDER = DATASETS_DIR / "pcaps"

    MODELS_DIR = BASE_DIR / "models"
    SAVED_MODELS_DIR = MODELS_DIR / "saved"

    REPORTS_DIR = BASE_DIR / "reports"
    GENERATED_REPORTS_DIR = REPORTS_DIR / "generated"

    STATIC_DIR = BASE_DIR / "static"
    IMAGES_DIR = STATIC_DIR / "images"

    MAX_CONTENT_LENGTH = 64 * 1024 * 1024  # 64 MB max upload
    ALLOWED_CSV_EXTENSIONS = {".csv"}
    ALLOWED_PCAP_EXTENSIONS = {".pcap", ".pcapng", ".cap"}

    # Authorized Network Monitoring Safeguards
    # Live capture is strictly disabled unless explicitly authorized in settings / environment
    DEFAULT_AUTHORIZED_CIDRS = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
    MAX_CAPTURE_PACKETS = 500
    MAX_CAPTURE_DURATION_SEC = 30

    # Default Admin bootstrap credentials (password can be overridden via env; forced clean hash in DB)
    DEFAULT_ADMIN_USERNAME = os.environ.get("AI_IDS_ADMIN_USER", "admin")
    DEFAULT_ADMIN_PASSWORD = os.environ.get("AI_IDS_ADMIN_PASS", "Admin@IDS2026!")

    # Severity levels
    SEVERITY_LEVELS = ("Low", "Medium", "High", "Critical")

    # Canonical normalized flow features shared across CICIDS2017, UNSW-NB15, and PCAP/Scapy flows
    CANONICAL_FEATURES = [
        "duration",
        "protocol_num",
        "src_port",
        "dst_port",
        "total_fwd_packets",
        "total_bwd_packets",
        "total_fwd_bytes",
        "total_bwd_bytes",
        "flow_bytes_per_sec",
        "flow_packets_per_sec",
        "pkt_len_mean",
        "pkt_len_std",
        "syn_flag_count",
        "ack_flag_count",
        "rst_flag_count",
        "fin_flag_count",
    ]

    @classmethod
    def ensure_directories(cls) -> None:
        """Create required runtime directories if they do not exist."""
        for folder in (
            cls.DATABASE_DIR,
            cls.DATASETS_DIR,
            cls.SAMPLES_DIR,
            cls.UPLOAD_FOLDER,
            cls.PCAP_UPLOAD_FOLDER,
            cls.SAVED_MODELS_DIR,
            cls.REPORTS_DIR,
            cls.GENERATED_REPORTS_DIR,
            cls.IMAGES_DIR,
        ):
            folder.mkdir(parents=True, exist_ok=True)
