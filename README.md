# AI-Powered Intelligent Network Intrusion Detection and Prevention System (AI-IDS/IPS)

**AEGIS AI-IDS/IPS** is a modular, full-stack cybersecurity prototype built for final-year BE Computer Engineering demonstration. It combines packet/flow analysis (**Scapy** & **Wireshark** PCAP compatibility), **7 Machine Learning algorithms** (**Random Forest, Decision Tree, SVM, XGBoost, Isolation Forest, K-Means, PCA**), **SQLite** forensic persistence, **reversible prevention simulations**, **PDF reporting**, and a dark SOC-style **Flask + Plotly** web dashboard.

---

## Project Structure

```text
AI_IDS_IPS/
├── app.py                     # Flask application factory & demo bootstrapper
├── config.py                  # Security, path, CIDR, and canonical feature configuration
├── requirements.txt           # Python dependencies
├── database/
│   ├── schema.sql             # 7-table SQLite schema with FKs, constraints, and indexes
│   └── database.py            # Parameterized SQL helpers, initialization, and audit logging
├── models/
│   ├── dataset_manager.py     # CICIDS2017 & UNSW-NB15 schema mapping, cleaning, normalization
│   ├── random_forest.py       # Random Forest classifier & feature importance
│   ├── decision_tree.py       # Decision Tree classifier
│   ├── svm_model.py           # RBF SVM with probability calibration
│   ├── xgboost_model.py       # XGBoost multi-class classifier
│   ├── isolation_forest.py    # Unsupervised anomaly detector
│   ├── kmeans_pca.py          # K-Means clustering & PCA dimensionality reduction
│   ├── evaluate_models.py     # Accuracy, Precision, Recall, F1, Confusion Matrix, ROC-AUC, Matplotlib PNGs
│   └── train_model.py         # Leakage-free training pipeline & SQLite persistence
├── network/
│   ├── feature_extraction.py  # 16 canonical flow features
│   ├── packet_analyzer.py     # Scapy packet inspection & bi-directional flow aggregation
│   ├── pcap_analyzer.py       # Offline PCAP reader & sample PCAP generator
│   └── traffic_capture.py     # Authorized live capture & labeled traffic simulation
├── detection/
│   ├── intrusion_detector.py  # Supervised + Isolation Forest fusion engine
│   ├── threat_classifier.py   # Severity mapping & SOC response playbooks
│   └── alert_manager.py       # Alert lifecycle management & audit trail
├── prevention/
│   └── response_simulator.py  # Safe, reversible prevention simulations (never edits firewall)
├── reports/
│   └── pdf_generator.py       # ReportLab PDF security report builder
├── routes/
│   ├── auth.py                # Login, logout, PBKDF2/scrypt password hashing, CSRF protection
│   ├── dashboard.py           # Dashboard, Intrusion Detection, Threat Analysis, Models, Alerts, Settings
│   ├── monitoring.py          # Simulated, PCAP, and authorized live capture endpoints
│   └── reports.py             # Filtered log queries & PDF export
├── templates/                 # 9+ SOC HTML pages
├── static/                    # Dark SOC CSS, Plotly JS, generated Matplotlib charts
├── datasets/samples/          # Reproducible CICIDS2017 & UNSW-NB15 sample CSVs + demo_traffic.pcap
├── docs/PROJECT_REPORT.md     # Abstract, Architecture, DFD, ER Diagram, Report & Viva Q&A
└── tests/test_ai_ids_ips.py   # Automated pytest verification suite
```

---

## Installation & Execution Guide

### Windows (PowerShell)
```powershell
cd AI_IDS_IPS
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

> **Note on Live Packet Capture (Windows):** Offline PCAP analysis and Simulated Traffic work out of the box. For live interface sniffing with Scapy, install **Npcap** (with WinPcap API-compatible mode) and run your terminal as Administrator.

### Kali Linux / Ubuntu
```bash
cd AI_IDS_IPS
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 app.py
```

> **Note on Live Packet Capture (Linux):** Offline PCAP and Simulated Traffic run as a standard user. For live `sniff()` capture on an authorized lab interface (e.g., `eth0` or `lo`), run with `sudo .venv/bin/python3 app.py` or grant `cap_net_raw,cap_net_admin` capabilities.

### Accessing the Dashboard
1. Open `http://127.0.0.1:5000` in your browser.
2. Default bootstrap administrator credentials (override via environment variables `AI_IDS_ADMIN_USER` / `AI_IDS_ADMIN_PASS`):
   - **Username:** `admin`
   - **Password:** `Admin@IDS2026!`
3. Change the default password immediately in **Settings & Audit**.

---

## Running Automated Tests
```powershell
# Windows
$env:PYTHONPATH="."; .\.venv\Scripts\pytest.exe -v tests\test_ai_ids_ips.py
```
```bash
# Kali Linux / Ubuntu
PYTHONPATH=. .venv/bin/pytest -v tests/test_ai_ids_ips.py
```

---

## Ethical & Security Safeguards
- **Authorized Monitoring Only:** Live capture is disabled by default (`live_capture_enabled = false`) and restricted to configured private/lab CIDRs (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`).
- **Clear Origin Labeling:** Every logged flow is explicitly tagged `SIMULATED`, `PCAP`, `LIVE`, or `DATASET`—simulated flows are never misrepresented as live traffic.
- **Reversible Prevention Only:** All IPS controls are safe, reversible simulations logged to `audit_logs`; no system firewall rules (`iptables`, `nftables`, `netsh`) are ever altered.
