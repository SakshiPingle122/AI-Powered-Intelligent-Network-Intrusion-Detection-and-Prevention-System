/* AEGIS AI-IDS/IPS — Frontend Interactive Charts & Real-Time Polling */

function getChartLayoutBase() {
    return {
        paper_bgcolor: "rgba(0,0,0,0)",
        plot_bgcolor: "rgba(15,23,42,0.45)",
        font: { color: "#cbd5e1", size: 12 },
        margin: { t: 20, r: 16, b: 48, l: 46 },
        xaxis: { gridcolor: "rgba(148,163,184,0.12)" },
        yaxis: { gridcolor: "rgba(148,163,184,0.12)" },
    };
}

function toggleSidebar() {
    const sidebar = document.getElementById("socSidebar");
    if (sidebar) {
        sidebar.classList.toggle("open");
    }
}

function renderDashboardCharts(snapshot) {
    if (typeof Plotly === "undefined" || !snapshot) return;

    // 1. Traffic Timeline Chart
    const timelineEl = document.getElementById("trafficTimelineChart");
    if (timelineEl) {
        const tl = snapshot.timeline || [];
        const xVals = tl.map((r) => r.bucket);
        const normalY = tl.map((r) => r.normal_cnt);
        const threatY = tl.map((r) => r.threat_cnt);
        const layout = getChartLayoutBase();
        layout.barmode = "stack";
        layout.legend = { orientation: "h", y: 1.15 };
        layout.xaxis.type = "category";

        Plotly.newPlot(
            timelineEl,
            [
                { x: xVals, y: normalY, name: "Normal", type: "bar", marker: { color: "#22c55e" } },
                { x: xVals, y: threatY, name: "Suspicious/Malicious", type: "bar", marker: { color: "#ef4444" } },
            ],
            layout,
            { responsive: true, displayModeBar: false }
        );
    }

    // 2. Protocol Distribution Donut Chart
    const protoEl = document.getElementById("protocolDistChart");
    if (protoEl) {
        const protos = snapshot.protocols || [];
        const layout = getChartLayoutBase();
        layout.margin = { t: 10, r: 10, b: 10, l: 10 };
        layout.showlegend = true;

        Plotly.newPlot(
            protoEl,
            [
                {
                    labels: protos.map((p) => p.protocol),
                    values: protos.map((p) => p.cnt),
                    type: "pie",
                    hole: 0.52,
                    marker: {
                        colors: ["#38bdf8", "#22c55e", "#a855f7", "#f59e0b", "#ef4444", "#14b8a6"],
                    },
                },
            ],
            layout,
            { responsive: true, displayModeBar: false }
        );
    }

    // 3. Attack Category Distribution
    const catEl = document.getElementById("attackCategoryChart");
    if (catEl) {
        const cats = snapshot.categories || [];
        const layout = getChartLayoutBase();
        layout.xaxis.type = "category";

        Plotly.newPlot(
            catEl,
            [
                {
                    x: cats.map((c) => c.threat_category),
                    y: cats.map((c) => c.cnt),
                    type: "bar",
                    marker: { color: "#f59e0b" },
                },
            ],
            layout,
            { responsive: true, displayModeBar: false }
        );
    }

    // 4. ML Model Performance Comparison
    const modelEl = document.getElementById("modelPerfChart");
    if (modelEl) {
        const models = (snapshot.model_perf || []).filter((m) => m.accuracy !== null);
        const layout = getChartLayoutBase();
        layout.barmode = "group";
        layout.xaxis.type = "category";
        layout.yaxis.range = [0, 105];
        layout.legend = { orientation: "h", y: 1.15 };

        Plotly.newPlot(
            modelEl,
            [
                {
                    x: models.map((m) => m.model_name),
                    y: models.map((m) => Number((m.accuracy * 100).toFixed(2))),
                    name: "Accuracy (%)",
                    type: "bar",
                    marker: { color: "#38bdf8" },
                },
                {
                    x: models.map((m) => m.model_name),
                    y: models.map((m) => Number(((m.f1_score || 0) * 100).toFixed(2))),
                    name: "F1-Score (%)",
                    type: "bar",
                    marker: { color: "#22c55e" },
                },
            ],
            layout,
            { responsive: true, displayModeBar: false }
        );
    }
}

function startDashboardAutoRefresh(intervalMs = 15000) {
    const refreshToggle = document.getElementById("autoRefreshToggle");
    setInterval(async () => {
        if (refreshToggle && !refreshToggle.checked) return;
        try {
            const resp = await fetch("/api/dashboard/metrics");
            if (!resp.ok) return;
            const data = await resp.json();
            const c = data.counts || {};
            const tc = data.threat_counts || {};
            const ac = data.alert_counts || {};

            const setText = (id, val) => {
                const el = document.getElementById(id);
                if (el) el.textContent = val;
            };
            setText("kpiTotalEvents", c.total_events ?? 0);
            setText("kpiNormalTraffic", c.normal_count ?? 0);
            setText("kpiSuspiciousTraffic", c.suspicious_count ?? 0);
            setText("kpiDetectedThreats", tc.total_threats ?? 0);
            setText("kpiUrgentAlerts", ac.urgent_open_alerts ?? 0);
            renderDashboardCharts(data);
        } catch (err) {
            console.warn("Dashboard refresh skipped:", err);
        }
    }, intervalMs);
}

function filterTableRows(inputId, tableId) {
    const input = document.getElementById(inputId);
    const table = document.getElementById(tableId);
    if (!input || !table) return;
    const term = input.value.toLowerCase();
    const rows = table.querySelectorAll("tbody tr");
    rows.forEach((row) => {
        row.style.display = row.textContent.toLowerCase().includes(term) ? "" : "none";
    });
}
