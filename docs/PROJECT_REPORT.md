# Final-Year BE Computer Engineering Project Report
## AI-Powered Intelligent Network Intrusion Detection and Prevention System (AI-IDS/IPS)

---

## 1. Project Abstract
Modern enterprise and campus networks face increasingly sophisticated cyber threats—including volumetric Denial-of-Service (DoS/DDoS) floods, automated port scanning, credential brute-forcing, and botnet Command-and-Control (C2) communication—that frequently evade static signature-based firewalls. **AEGIS AI-IDS/IPS** is an intelligent, full-stack Network Intrusion Detection and Prevention prototype designed to monitor authorized network traffic, extract statistical flow features, classify cyber threats using an ensemble of supervised and unsupervised Machine Learning algorithms, and assist Security Operations Center (SOC) administrators through real-time alerting and safe, reversible response simulations.

The system integrates **Scapy** for packet inspection and offline **Wireshark** PCAP analysis, **Pandas/NumPy/Scikit-learn/XGBoost** for data preprocessing (CICIDS2017 & UNSW-NB15 schemas) and multi-model threat classification (**Random Forest, Decision Tree, SVM, XGBoost, Isolation Forest, K-Means, PCA**), **SQLite** for persistent forensic logging and administrative audit trails, **ReportLab/Matplotlib** for automated PDF reporting, and a dark-themed **Flask + Plotly** interactive SOC dashboard.

---

## 2. Project Objectives
1. **Unified Traffic Visibility:** Support authorized bounded live packet capture, offline PCAP/PCAPNG forensic replay, and explicitly labeled simulated traffic generation.
2. **Dataset Standardization & Preprocessing:** Map CICIDS2017 and UNSW-NB15 datasets into a canonical 16-feature flow representation while automatically removing duplicates, imputing missing/infinite values, and normalizing numerical features.
3. **Multi-Algorithm AI Evaluation:** Implement, train, and objectively compare 7 machine learning algorithms on real held-out test splits using Accuracy, Precision, Recall, F1-Score, Confusion Matrix, ROC-AUC, Silhouette Score, and Explained Variance.
4. **Hybrid Intrusion Detection:** Combine supervised multi-class classification with unsupervised Isolation Forest anomaly scoring to flag both known attack categories and novel traffic deviations.
5. **SOC Alerting & Safe Prevention Simulation:** Deliver severity-scored security alerts with actionable playbooks and reversible administrator-controlled mitigation simulations backed by a tamper-evident SQLite audit log.
6. **Forensic Reporting:** Provide filterable event logs and one-click downloadable PDF security assessment reports.

---

## 3. System Architecture Diagram

```mermaid
flowchart TB
    subgraph Sources["1. Traffic & Dataset Sources"]
        LIVE["Authorized Live NIC<br/>(Scapy sniff + CIDR Policy)"]
        PCAP["Offline PCAP / Wireshark<br/>(.pcap / .pcapng)"]
        SIM["Labeled Traffic Simulator<br/>(SIMULATED tag)"]
        CSV["CICIDS2017 / UNSW-NB15<br/>CSV Datasets"]
    end

    subgraph Processing["2. Preprocessing & Feature Engineering"]
        PA["Packet Analyzer &<br/>5-Tuple Flow Aggregator"]
        FE["16 Canonical Flow<br/>Feature Extractor"]
        DM["Dataset Cleaner &<br/>StandardScaler"]
    end

    subgraph AI["3. AI / ML Detection Engine"]
        SUP["Supervised Classifiers<br/>(RF, DT, SVM, XGBoost)"]
        ISO["Isolation Forest<br/>(Anomaly Detection)"]
        CLUS["K-Means & PCA<br/>(Clustering & Dim. Reduction)"]
    end

    subgraph Core["4. Backend, Persistence & Response"]
        DET["Intrusion Detector &<br/>Threat Severity Classifier"]
        DB[("SQLite Database<br/>7 Normalized Tables")]
        PREV["Reversible Prevention<br/>Simulator + Audit Log"]
        PDF["ReportLab PDF &<br/>Matplotlib Engine"]
    end

    subgraph UI["5. Flask Web SOC Dashboard"]
        AUTH["PBKDF2/Scrypt Auth &<br/>CSRF Session Guard"]
        DASH["9 SOC Pages<br/>(Plotly Charts & Tables)"]
    end

    LIVE --> PA
    PCAP --> PA
    SIM --> FE
    PA --> FE
    CSV --> DM
    DM --> SUP & ISO & CLUS
    FE --> DET
    SUP & ISO --> DET
    DET --> DB
    DB --> PREV
    DB --> PDF
    DB --> DASH
    AUTH --> DASH
    PREV --> DB
```

---

## 4. Data Flow Diagram (DFD)

### Level 0 (Context Diagram)
```mermaid
flowchart LR
    Admin(["SOC Administrator"]) -- "Login, Filters, ML Training,<br/>Alert Triage & Sim Commands" --> System["AEGIS AI-IDS/IPS<br/>System"]
    Net(["Authorized Network /<br/>PCAP / CSV Datasets"]) -- "Packets, Flows &<br/>Training Records" --> System
    System -- "Real-time Alerts, Charts,<br/>Audit Logs & PDF Reports" --> Admin
```

### Level 1 (Detailed Data Flow)
```mermaid
flowchart TD
    U(["Administrator"]) -->|1. Credentials| P1["1.0 Auth &<br/>Session Guard"]
    P1 -->|Verify Hash| D1[("users / audit_logs")]

    SRC(["PCAP / Live NIC / Sim"]) -->|2. Raw Packets/Flows| P2["2.0 Packet & Flow<br/>Feature Extractor"]
    P2 -->|16 Canonical Features| P3["3.0 AI Intrusion<br/>Detector"]
    D2[("Saved ML Models<br/>& Scaler")] -->|Load Artifacts| P3

    P3 -->|All Flows| D3[("network_logs")]
    P3 -->|Suspicious / Malicious| P4["4.0 Threat Classifier<br/>& Alert Manager"]
    P4 --> D4[("detected_threats &<br/>security_alerts")]

    U -->|5. Triage / Simulate| P5["5.0 Reversible<br/>Prevention Simulator"]
    P5 -->|Update Status + Audit| D4
    P5 -->|Log Action| D1

    D3 & D4 --> P6["6.0 SOC Dashboard &<br/>PDF Report Generator"]
    P6 -->|Charts & PDF| U
```

---

## 5. Entity-Relationship (ER) Diagram

```mermaid
erDiagram
    USERS ||--o{ SECURITY_ALERTS : "acknowledges / resolves"
    USERS ||--o{ AUDIT_LOGS : "performs"
    USERS ||--o{ SYSTEM_SETTINGS : "updates"
    NETWORK_LOGS ||--o{ DETECTED_THREATS : "triggers"
    DETECTED_THREATS ||--o{ SECURITY_ALERTS : "generates"

    USERS {
        int id PK
        text username UK
        text email UK
        text password_hash
        text role
        int is_active
        text last_login_at
    }

    NETWORK_LOGS {
        int id PK
        text timestamp
        text src_ip
        text dst_ip
        int src_port
        int dst_port
        text protocol
        int packet_count
        int byte_count
        real duration
        text traffic_source
        text status
    }

    DETECTED_THREATS {
        int id PK
        int log_id FK
        text detected_at
        text threat_category
        text attack_label
        text model_used
        real confidence_score
        real anomaly_score
        text severity
        text src_ip
        text dst_ip
    }

    SECURITY_ALERTS {
        int id PK
        int threat_id FK
        text title
        text severity
        text status
        text recommended_action
        text simulation_applied
        int acknowledged_by FK
        int resolved_by FK
    }

    MODEL_PERFORMANCE {
        int id PK
        text model_name
        text model_type
        text dataset_name
        int sample_count
        real accuracy
        real precision_score
        real recall_score
        real f1_score
        real roc_auc
        real silhouette_score
        real explained_variance
    }

    SYSTEM_SETTINGS {
        text setting_key PK
        text setting_value
        int updated_by FK
    }

    AUDIT_LOGS {
        int id PK
        int user_id FK
        text username
        text action
        text target_type
        text target_id
        text details
        text ip_address
    }
```

---

## 6. Testing Documentation

| Test Case ID | Module | Test Scenario | Expected Outcome | Verification Method |
|---|---|---|---|---|
| TC-01 | Database & Schema | Initialize SQLite DB and verify all 7 tables + foreign keys | All 7 tables created with constraints | `pytest` (`test_database_schema_and_auth_protection`) |
| TC-02 | Authentication | Unauthenticated access to `/dashboard` & `/api/dashboard/metrics` | Redirect to `/login` (302) / API returns 401 | `pytest` Flask test client |
| TC-03 | Authentication | Login with invalid vs valid admin password | Invalid returns 401 + audit entry; valid logs in | `pytest` Flask test client |
| TC-04 | Dataset Manager | Load CICIDS2017 & UNSW-NB15 CSVs with NaNs & duplicates | Duplicates dropped, NaNs imputed, features scaled | `pytest` (`test_dataset_cleaning_and_ml_models`) |
| TC-05 | ML Pipeline | Train all 7 algorithms on train split, evaluate on test split | Non-invented real metrics saved to SQLite & `.joblib` | `pytest` + CLI `train_model.py` |
| TC-06 | Network Safeguards | Attempt live capture while `live_capture_enabled=False` | Raises `PermissionError` policy block | `pytest` (`test_network_monitoring_pcap_and_safeguards`) |
| TC-07 | Scapy PCAP | Generate & parse `.pcap` packets into directional flows | Extracts flows tagged `pcap` with flags & byte stats | `pytest` (`analyze_pcap_file`) |
| TC-08 | Detection & Alerts | Classify attack + normal flows and persist alerts | Creates `network_logs`, `detected_threats`, `security_alerts` | `pytest` (`test_intrusion_detection_prevention_and_pdf_report`) |
| TC-09 | Prevention Sim | Apply IP quarantine simulation, then revert & resolve | Status transitions cleanly and logs to `audit_logs` | `pytest` (`apply_prevention_simulation`) |
| TC-10 | PDF Reporting | Generate PDF report and download via `/reports/download-pdf` | Returns HTTP 200 valid `%PDF-` binary document | `pytest` (`test_all_dashboard_pages_and_api_routes`) |

---

## 7. Viva Questions & Answers (BE Computer Engineering Evaluation)

**Q1: Why does this system combine supervised classifiers (Random Forest / XGBoost) with Isolation Forest?**  
**A:** Supervised classifiers excel at categorizing *known* attack signatures present in training datasets (like DDoS, PortScan, or BruteForce), whereas Isolation Forest is an *unsupervised* anomaly detector that isolates statistical outliers without needing prior attack labels—allowing the hybrid engine to flag zero-day or unusual traffic deviations.

**Q2: How did you prevent data leakage during Machine Learning training?**  
**A:** We split the cleaned dataset into stratified training (75%) and held-out test (25%) partitions *before* fitting `StandardScaler`, PCA, or K-Means. The scaler's mean and standard deviation are computed solely from `X_train` and applied to `X_test`, ensuring genuine evaluation metrics.

**Q3: How do you integrate both CICIDS2017 and UNSW-NB15 when their CSV column names differ?**  
**A:** `models/dataset_manager.py` inspects the CSV header to automatically detect the dataset schema (`CICIDS2017`, `UNSW-NB15`, or `Canonical`) and maps dataset-specific columns (e.g., `Flow Duration` in microseconds vs `dur` in seconds, `Label` vs `attack_cat`) into a unified 16-feature flow vector.

**Q4: Why does the Prevention module use reversible simulations instead of automatically running `iptables` or Windows Firewall commands?**  
**A:** In real SOC environments, fully autonomous firewall blocking risks self-inflicted Denial of Service (blocking a gateway, DNS server, or legitimate user on a false positive). Human-in-the-loop reversible simulations allow administrators to evaluate containment impact safely while recording a complete forensic audit trail.

**Q5: How do you protect the Flask web dashboard against common web vulnerabilities?**  
**A:** Passwords are stored using salted cryptographic hashes (`werkzeug.security.generate_password_hash`), all SQL queries use `?` placeholders to prevent SQL injection, session cookies use `HttpOnly` and `SameSite=Lax`, login clears old sessions to prevent fixation, POST/JSON state changes validate per-session CSRF tokens, and open-redirect checks guard `next` URLs.

**Q6: How does Scapy complement Wireshark in this project?**  
**A:** Wireshark is ideal for interactive deep packet inspection via GUI, while Scapy enables programmatic packet parsing (`rdpcap`), header extraction (IP/TCP/UDP/ICMP/ARP flags), and automated bi-directional 5-tuple flow aggregation directly inside Python for AI inference.

**Q7: What happens if a CSV contains `Infinity` or `NaN` values (common in CICIDS2017 `Flow Bytes/s`)?**  
**A:** `load_and_preprocess_csv()` replaces `+inf` and `-inf` with `NaN`, removes exact duplicate rows, and imputes missing numeric values using each column's median before scaling—tracking exact counts of removed duplicates and imputed values for user transparency.

**Q8: How do you evaluate unsupervised models like K-Means and PCA since they don't predict attack labels directly?**  
**A:** PCA is evaluated using **cumulative explained variance ratio** across principal components and visualized via a 2D scatter plot (`PC1` vs `PC2`), while K-Means is evaluated using the **Silhouette Score** and per-cluster attack concentration.
