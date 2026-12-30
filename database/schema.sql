-- SQLite Schema for AI-Powered Intelligent Network Intrusion Detection and Prevention System (AI-IDS/IPS)
PRAGMA foreign_keys = ON;

-- 1. Users table for Administrator Authentication
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    email TEXT UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'admin' CHECK (role IN ('admin', 'analyst')),
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    last_login_at TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- 2. Network Logs table storing captured/imported flow & packet summaries
CREATE TABLE IF NOT EXISTS network_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    src_port INTEGER DEFAULT 0 CHECK (src_port >= 0 AND src_port <= 65535),
    dst_port INTEGER DEFAULT 0 CHECK (dst_port >= 0 AND dst_port <= 65535),
    protocol TEXT NOT NULL,
    packet_count INTEGER NOT NULL DEFAULT 1 CHECK (packet_count >= 0),
    byte_count INTEGER NOT NULL DEFAULT 0 CHECK (byte_count >= 0),
    duration REAL NOT NULL DEFAULT 0.0 CHECK (duration >= 0.0),
    tcp_flags TEXT DEFAULT '',
    traffic_source TEXT NOT NULL DEFAULT 'simulated' CHECK (traffic_source IN ('simulated', 'pcap', 'live', 'dataset')),
    status TEXT NOT NULL DEFAULT 'Normal' CHECK (status IN ('Normal', 'Suspicious', 'Malicious')),
    features_json TEXT DEFAULT '{}',
    raw_summary TEXT DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- 3. Detected Threats table linked to network_logs
CREATE TABLE IF NOT EXISTS detected_threats (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    log_id INTEGER NOT NULL,
    detected_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    threat_category TEXT NOT NULL,
    attack_label TEXT NOT NULL,
    model_used TEXT NOT NULL,
    confidence_score REAL NOT NULL CHECK (confidence_score >= 0.0 AND confidence_score <= 1.0),
    anomaly_score REAL DEFAULT 0.0,
    severity TEXT NOT NULL CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    protocol TEXT NOT NULL,
    traffic_source TEXT NOT NULL DEFAULT 'simulated' CHECK (traffic_source IN ('simulated', 'pcap', 'live', 'dataset')),
    details TEXT DEFAULT '',
    FOREIGN KEY (log_id) REFERENCES network_logs(id) ON DELETE CASCADE
);

-- 4. Security Alerts table linked to detected_threats and users
CREATE TABLE IF NOT EXISTS security_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    threat_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    threat_category TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Open' CHECK (status IN ('Open', 'Acknowledged', 'Mitigated (Simulated)', 'Resolved', 'False Positive')),
    recommended_action TEXT NOT NULL,
    simulation_applied TEXT DEFAULT '',
    acknowledged_by INTEGER,
    acknowledged_at TEXT,
    resolved_by INTEGER,
    resolved_at TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    FOREIGN KEY (threat_id) REFERENCES detected_threats(id) ON DELETE CASCADE,
    FOREIGN KEY (acknowledged_by) REFERENCES users(id) ON DELETE SET NULL,
    FOREIGN KEY (resolved_by) REFERENCES users(id) ON DELETE SET NULL
);

-- 5. Machine Learning Model Performance Metrics table
CREATE TABLE IF NOT EXISTS model_performance (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    model_name TEXT NOT NULL,
    model_type TEXT NOT NULL CHECK (model_type IN ('supervised', 'unsupervised', 'dimensionality_reduction')),
    dataset_name TEXT NOT NULL,
    sample_count INTEGER NOT NULL CHECK (sample_count > 0),
    accuracy REAL,
    precision_score REAL,
    recall_score REAL,
    f1_score REAL,
    roc_auc REAL,
    silhouette_score REAL,
    explained_variance REAL,
    confusion_matrix_json TEXT DEFAULT '[]',
    extra_metrics_json TEXT DEFAULT '{}',
    training_time_sec REAL DEFAULT 0.0,
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    trained_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- 6. System Settings table
CREATE TABLE IF NOT EXISTS system_settings (
    setting_key TEXT PRIMARY KEY,
    setting_value TEXT NOT NULL,
    description TEXT DEFAULT '',
    updated_by INTEGER,
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    FOREIGN KEY (updated_by) REFERENCES users(id) ON DELETE SET NULL
);

-- 7. Audit Logs table for administrative and prevention-simulation actions
CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    username TEXT NOT NULL,
    action TEXT NOT NULL,
    target_type TEXT DEFAULT '',
    target_id TEXT DEFAULT '',
    details TEXT DEFAULT '',
    ip_address TEXT DEFAULT '127.0.0.1',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);

-- Indexes for fast dashboard queries and report filtering
CREATE INDEX IF NOT EXISTS idx_network_logs_timestamp ON network_logs(timestamp);
CREATE INDEX IF NOT EXISTS idx_network_logs_ips ON network_logs(src_ip, dst_ip);
CREATE INDEX IF NOT EXISTS idx_network_logs_protocol ON network_logs(protocol);
CREATE INDEX IF NOT EXISTS idx_network_logs_status ON network_logs(status);

CREATE INDEX IF NOT EXISTS idx_detected_threats_category ON detected_threats(threat_category);
CREATE INDEX IF NOT EXISTS idx_detected_threats_severity ON detected_threats(severity);
CREATE INDEX IF NOT EXISTS idx_detected_threats_detected_at ON detected_threats(detected_at);

CREATE INDEX IF NOT EXISTS idx_security_alerts_status ON security_alerts(status);
CREATE INDEX IF NOT EXISTS idx_security_alerts_severity ON security_alerts(severity);
CREATE INDEX IF NOT EXISTS idx_security_alerts_created_at ON security_alerts(created_at);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at);
