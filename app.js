/* ==========================================================================
   Autonomous SOC Dashboard — Client Application Logic
   ========================================================================== */

const API = "http://127.0.0.1:8000";

const incidentStatuses = {};
let selectedEventId = null;
let threatChart = null;
let categoryChart = null;
let currentAlertFilter = "ALL";
let latestEvents = [];
let lastFetchedStats = null;

let currentPage = 1;
let pageSize = 25;
let totalEventsCount = 0;
let totalPagesCount = 1;
let currentSearchTerm = "";
let currentTableEvents = [];
let searchDebounceTimer = null;

/* =========================================================
   SAFE VALUE HELPERS
========================================================= */

function safeVal(value, fallback) {
    if (value === null || value === undefined) return fallback;
    return value;
}

function safeNum(value, fallback) {
    if (value === null || value === undefined) return fallback;
    const n = Number(value);
    return isNaN(n) ? fallback : n;
}

/* =========================================================
   INCIDENT COUNTERS
========================================================= */

function updateIncidentCounters(stats) {
    const openEl = document.getElementById("openCount");
    const openSummaryEl = document.getElementById("openCountSummary");
    const invEl = document.getElementById("investigatingCount");
    const resEl = document.getElementById("resolvedCount");

    if (stats) {
        const openVal = safeNum(stats.open, 0);
        if (openEl) openEl.textContent = openVal;
        if (openSummaryEl) openSummaryEl.textContent = openVal;
        if (invEl) invEl.textContent = safeNum(stats.investigating, 0);
        if (resEl) resEl.textContent = safeNum(stats.resolved, 0);
        return;
    }

    // Fallback: count from local memory
    let open = 0;
    let investigating = 0;
    let resolved = 0;

    Object.values(incidentStatuses).forEach(status => {
        if (status === "OPEN" || status === "NEW") open++;
        if (status === "INVESTIGATING") investigating++;
        if (status === "RESOLVED") resolved++;
    });

    if (openEl) openEl.textContent = open;
    if (openSummaryEl) openSummaryEl.textContent = open;
    if (invEl) invEl.textContent = investigating;
    if (resEl) resEl.textContent = resolved;
}

/* =========================================================
   THREAT ACTIVITY LINE CHART
========================================================= */

function updateThreatChart(events) {
    const canvas = document.getElementById("threatChart");
    if (!canvas) return;

    const chartEvents = events.slice(0, 30).reverse();

    const labels = chartEvents.map(event =>
        new Date(event.timestamp).toLocaleTimeString([], {
            hour: "2-digit",
            minute: "2-digit",
            second: "2-digit"
        })
    );

    const riskData = chartEvents.map(event => Number(event.risk_score || 0));
    const highThreshold = chartEvents.map(() => 60);
    const criticalThreshold = chartEvents.map(() => 80);

    const ctx = canvas.getContext("2d");

    if (threatChart) {
        threatChart.destroy();
    }

    const gradient = ctx.createLinearGradient(0, 0, 0, 240);
    gradient.addColorStop(0, "rgba(56, 189, 248, 0.35)");
    gradient.addColorStop(1, "rgba(56, 189, 248, 0.0)");

    threatChart = new Chart(ctx, {
        type: "line",
        data: {
            labels: labels,
            datasets: [
                {
                    label: "Risk Score",
                    data: riskData,
                    borderColor: "#38bdf8",
                    backgroundColor: gradient,
                    borderWidth: 2,
                    fill: true,
                    tension: 0.35,
                    pointRadius: 2,
                    pointHoverRadius: 6,
                    pointBackgroundColor: "#38bdf8",
                    pointHoverBackgroundColor: "#ffffff",
                    pointHoverBorderColor: "#38bdf8",
                    pointHoverBorderWidth: 2
                },
                {
                    label: "High Threshold (60)",
                    data: highThreshold,
                    borderColor: "rgba(249, 115, 22, 0.6)",
                    borderWidth: 1.5,
                    borderDash: [5, 5],
                    pointRadius: 0,
                    fill: false
                },
                {
                    label: "Critical Threshold (80)",
                    data: criticalThreshold,
                    borderColor: "rgba(239, 68, 68, 0.7)",
                    borderWidth: 1.5,
                    borderDash: [5, 5],
                    pointRadius: 0,
                    fill: false
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            interaction: {
                intersect: false,
                mode: "index"
            },
            scales: {
                x: {
                    grid: {
                        color: "rgba(30, 58, 95, 0.2)",
                        drawBorder: false
                    },
                    ticks: {
                        color: "#64748b",
                        maxTicksLimit: 7,
                        font: { size: 10 }
                    }
                },
                y: {
                    min: 0,
                    max: 100,
                    ticks: {
                        color: "#64748b",
                        stepSize: 20,
                        font: { size: 10 }
                    },
                    grid: {
                        color: "rgba(30, 58, 95, 0.2)",
                        drawBorder: false
                    }
                }
            },
            plugins: {
                legend: {
                    display: false
                },
                tooltip: {
                    backgroundColor: "#0a1122",
                    borderColor: "rgba(56, 189, 248, 0.4)",
                    borderWidth: 1,
                    titleColor: "#f8fafc",
                    bodyColor: "#cbd5e1",
                    padding: 10,
                    cornerRadius: 6,
                    callbacks: {
                        label: function (context) {
                            if (context.dataset.label.startsWith("High") || context.dataset.label.startsWith("Critical")) {
                                return context.dataset.label;
                            }
                            return "Risk Score: " + context.raw + " / 100";
                        }
                    }
                }
            }
        }
    });
}

/* =========================================================
   THREAT CATEGORY DISTRIBUTION CHART (Doughnut)
========================================================= */

function updateCategoryChart(events) {
    const canvas = document.getElementById("categoryChart");
    if (!canvas) return;

    // Count real event types from API data
    const counts = {};
    events.forEach(e => {
        const type = e.event_type || "other";
        counts[type] = (counts[type] || 0) + 1;
    });

    const labels = Object.keys(counts).map(t => t.replace(/_/g, " ").toUpperCase());
    const data = Object.values(counts);

    const colorMap = {
        BRUTE_FORCE: "#ef4444",
        MALWARE: "#f97316",
        PORT_SCAN: "#eab308",
        FAILED_LOGIN: "#a855f7",
        WEB_REQUEST: "#38bdf8",
        LOGIN: "#10b981"
    };

    const backgroundColors = Object.keys(counts).map(t => {
        const key = t.toUpperCase();
        return colorMap[key] || "#64748b";
    });

    const ctx = canvas.getContext("2d");

    if (categoryChart) {
        categoryChart.destroy();
    }

    categoryChart = new Chart(ctx, {
        type: "doughnut",
        data: {
            labels: labels,
            datasets: [{
                data: data,
                backgroundColor: backgroundColors,
                borderWidth: 2,
                borderColor: "#0b162a",
                hoverOffset: 4
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: "68%",
            plugins: {
                legend: {
                    position: "bottom",
                    labels: {
                        color: "#94a3b8",
                        boxWidth: 10,
                        padding: 12,
                        font: { size: 10 }
                    }
                },
                tooltip: {
                    backgroundColor: "#0a1122",
                    borderColor: "rgba(56, 189, 248, 0.4)",
                    borderWidth: 1,
                    titleColor: "#f8fafc",
                    bodyColor: "#cbd5e1",
                    callbacks: {
                        label: function (context) {
                            const val = context.raw;
                            const total = data.reduce((a, b) => a + b, 0);
                            const pct = total ? Math.round((val / total) * 100) : 0;
                            return ` ${context.label}: ${val} (${pct}%)`;
                        }
                    }
                }
            }
        }
    });
}

/* =========================================================
   SYSTEM TELEMETRY PANEL
========================================================= */

function updateTelemetry(stats, events) {
    const apiStatusEl = document.getElementById("telemetryApiStatus");
    const dbStatusEl = document.getElementById("telemetryDbStatus");
    const aiStatusEl = document.getElementById("telemetryAiStatus");
    const lastSyncEl = document.getElementById("telemetryLastSync");

    if (apiStatusEl) apiStatusEl.textContent = "ONLINE (PORT 8000)";
    if (dbStatusEl && stats) {
        dbStatusEl.textContent = `CONNECTED (${stats.total_events} ROWS)`;
    }
    if (aiStatusEl) {
        aiStatusEl.textContent = "ISOLATION FOREST (ACTIVE)";
    }
    if (lastSyncEl) {
        lastSyncEl.textContent = new Date().toLocaleTimeString();
    }
}

/* =========================================================
   LOAD DASHBOARD
========================================================= */

async function loadDashboard() {
    try {
        const statsResponse = await fetch(API + "/api/stats");
        if (!statsResponse.ok) {
            throw new Error("Failed to load statistics");
        }
        const stats = await statsResponse.json();
        lastFetchedStats = stats;

        // KPI values
        const totalEl = document.getElementById("totalEvents");
        const critEl = document.getElementById("critical");
        const highEl = document.getElementById("high");
        const medEl = document.getElementById("medium");
        const avgEl = document.getElementById("averageRisk");
        const anomaliesEl = document.getElementById("anomaliesCount");

        if (totalEl) totalEl.textContent = stats.total_events;
        if (critEl) critEl.textContent = stats.critical;
        if (highEl) highEl.textContent = stats.high;
        if (medEl) medEl.textContent = stats.medium;
        if (avgEl) avgEl.textContent = stats.average_risk;
        if (anomaliesEl) anomaliesEl.textContent = safeNum(stats.anomalies, 0);

        updateIncidentCounters(stats);

        // Fetch recent events for charts & alerts feed (30 events instead of 1000)
        const recentResponse = await fetch(API + "/api/events?limit=30&format=list");
        if (recentResponse.ok) {
            const recentEvents = await recentResponse.json();
            const eventsList = Array.isArray(recentEvents) ? recentEvents : (recentEvents.events || []);
            latestEvents = eventsList;

            // Cache incident statuses from recent events
            eventsList.forEach(event => {
                if (
                    event.severity === "CRITICAL" ||
                    event.severity === "HIGH" ||
                    event.severity === "MEDIUM"
                ) {
                    let savedStatus = event.status || "OPEN";
                    if (savedStatus === "NEW") {
                        savedStatus = "OPEN";
                    }
                    if (!incidentStatuses[event.id]) {
                        incidentStatuses[event.id] = savedStatus;
                    }
                }
            });

            updateThreatChart(eventsList);
            updateCategoryChart(eventsList);
            updateAlerts(eventsList);
            updateTelemetry(stats, eventsList);
        }

        // Fetch server-paginated events for the table
        await loadPaginatedEvents();

        // Keep admin pending approval count fresh (and auto-open if a brand-new request arrives)
        if (currentAuthenticatedUser && currentAuthenticatedUser.is_admin) {
            checkPendingRegistrationRequests({ autoOpen: false });
        }

    } catch (error) {
        console.error("Dashboard refresh error:", error);
        const apiStatusEl = document.getElementById("telemetryApiStatus");
        if (apiStatusEl) {
            apiStatusEl.textContent = "OFFLINE";
            apiStatusEl.className = "telemetry-status-tag tag-warning";
        }
    }
}

/* =========================================================
   SERVER-SIDE PAGINATED EVENTS TABLE
========================================================= */

function escapeHtml(str) {
    if (!str) return "";
    return String(str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}

async function loadPaginatedEvents() {
    try {
        const searchInput = document.getElementById("eventSearch");
        const queryTerm = searchInput ? searchInput.value.trim() : currentSearchTerm;
        currentSearchTerm = queryTerm;

        const params = new URLSearchParams();
        params.set("page", String(currentPage));
        params.set("limit", String(pageSize));
        if (currentAlertFilter && currentAlertFilter !== "ALL") {
            params.set("severity", currentAlertFilter);
        }
        if (queryTerm) {
            params.set("search", queryTerm);
        }

        const resp = await fetch(`${API}/api/events?${params.toString()}`);
        if (!resp.ok) {
            throw new Error(`Failed to fetch paginated events: ${resp.status}`);
        }

        const data = await resp.json();
        const events = data.events || [];
        totalEventsCount = safeNum(data.total, 0);
        currentPage = safeNum(data.page, 1);
        pageSize = safeNum(data.limit, pageSize);
        totalPagesCount = safeNum(data.total_pages, 1);
        currentTableEvents = events;

        // Cache incident statuses from this page
        events.forEach(event => {
            if (!incidentStatuses[event.id]) {
                incidentStatuses[event.id] = event.status || "OPEN";
            }
        });

        renderEventsTable(events);
        renderPaginationControls();
    } catch (err) {
        console.error("Error loading paginated events:", err);
    }
}

function renderEventsTable(events) {
    const table = document.getElementById("eventsTable");
    if (!table) return;

    table.innerHTML = "";

    const searchInput = document.getElementById("eventSearch");
    const searchTerm = searchInput ? searchInput.value.trim() : "";

    if (!events || events.length === 0) {
        let emptyMsg = "No security events match your criteria.";
        if (searchTerm && currentAlertFilter !== "ALL") {
            emptyMsg = `No security events match "${escapeHtml(searchTerm)}" with severity "${currentAlertFilter}".`;
        } else if (searchTerm) {
            emptyMsg = `No security events match "${escapeHtml(searchTerm)}".`;
        } else if (currentAlertFilter !== "ALL") {
            emptyMsg = `No security events found with severity "${currentAlertFilter}".`;
        }
        table.innerHTML = `
            <tr>
                <td colspan="8" style="text-align: center; color: var(--text-muted); padding: 32px 20px;">
                    <div style="font-size: 1.2rem; margin-bottom: 6px;">🔍</div>
                    <div style="font-weight: 600; color: #cbd5e1;">${emptyMsg}</div>
                    <div style="font-size: 0.75rem; color: var(--text-dim); margin-top: 4px;">
                        Try adjusting your search query or switching to "All" severity.
                    </div>
                </td>
            </tr>
        `;
        return;
    }

    events.forEach(event => {
        const row = document.createElement("tr");

        let badgeClass = "badge-low";
        let riskColor = "var(--low)";
        if (event.severity === "CRITICAL") {
            badgeClass = "badge-critical";
            riskColor = "var(--critical)";
        } else if (event.severity === "HIGH") {
            badgeClass = "badge-high";
            riskColor = "var(--high)";
        } else if (event.severity === "MEDIUM") {
            badgeClass = "badge-medium";
            riskColor = "var(--medium)";
        }

        const formattedTime = new Date(event.timestamp).toLocaleTimeString([], {
            hour: "2-digit",
            minute: "2-digit",
            second: "2-digit"
        });

        const port = safeNum(event.port, 443);

        row.innerHTML = `
            <td style="font-weight: 600; color: #cbd5e1;">#${event.id}</td>
            <td style="color: var(--text-secondary);">${formattedTime}</td>
            <td><span class="ip-pill">${safeVal(event.source_ip, "—")}</span></td>
            <td style="color: var(--text-secondary); font-family: monospace;">:${port}</td>
            <td style="font-weight: 500;">${safeVal(event.event_type, "unknown")}</td>
            <td>
                <div class="risk-bar-container">
                    <span style="font-weight: 700; width: 28px;">${event.risk_score}</span>
                    <div class="risk-bar">
                        <div class="risk-bar-fill" style="width: ${event.risk_score}%; background-color: ${riskColor};"></div>
                    </div>
                </div>
            </td>
            <td><span class="badge ${badgeClass}">${event.severity}</span></td>
            <td>
                <button class="table-btn-investigate" onclick="event.stopPropagation(); openInvestigationById(${event.id})">
                    Investigate
                </button>
            </td>
        `;

        row.addEventListener("click", () => {
            openInvestigation(event);
        });

        table.appendChild(row);
    });
}

function updateEventsTable(events) {
    if (Array.isArray(events)) {
        renderEventsTable(events);
    } else {
        loadPaginatedEvents();
    }
}

function getPaginationPageList(current, total) {
    if (total <= 7) {
        const pages = [];
        for (let i = 1; i <= total; i++) pages.push(i);
        return pages;
    }

    if (current <= 4) {
        return [1, 2, 3, 4, 5, "...", total];
    }

    if (current >= total - 3) {
        return [1, "...", total - 4, total - 3, total - 2, total - 1, total];
    }

    return [1, "...", current - 1, current, current + 1, "...", total];
}

function renderPaginationControls() {
    const infoEl = document.getElementById("paginationInfo");
    const prevBtn = document.getElementById("btnPrevPage");
    const nextBtn = document.getElementById("btnNextPage");
    const pagesContainer = document.getElementById("paginationPages");
    const sizeSelect = document.getElementById("pageSizeSelect");

    if (sizeSelect) {
        sizeSelect.value = String(pageSize);
    }

    if (infoEl) {
        if (totalEventsCount === 0) {
            infoEl.textContent = "Showing 0 events";
        } else {
            const start = (currentPage - 1) * pageSize + 1;
            const end = Math.min(currentPage * pageSize, totalEventsCount);
            infoEl.textContent = `Showing ${start}–${end} of ${totalEventsCount} events`;
        }
    }

    if (prevBtn) {
        prevBtn.disabled = (currentPage <= 1 || totalEventsCount === 0);
    }

    if (nextBtn) {
        nextBtn.disabled = (currentPage >= totalPagesCount || totalEventsCount === 0);
    }

    if (!pagesContainer) return;
    pagesContainer.innerHTML = "";

    if (totalPagesCount <= 1) {
        const pageBtn = document.createElement("button");
        pageBtn.className = "page-number-btn active";
        pageBtn.textContent = "1";
        pageBtn.setAttribute("aria-current", "page");
        pagesContainer.appendChild(pageBtn);
        return;
    }

    const pagesToShow = getPaginationPageList(currentPage, totalPagesCount);

    pagesToShow.forEach(item => {
        if (item === "...") {
            const ellipsis = document.createElement("span");
            ellipsis.className = "page-ellipsis";
            ellipsis.textContent = "…";
            pagesContainer.appendChild(ellipsis);
        } else {
            const pageNum = Number(item);
            const pageBtn = document.createElement("button");
            pageBtn.className = `page-number-btn ${pageNum === currentPage ? "active" : ""}`;
            pageBtn.textContent = String(pageNum);
            if (pageNum === currentPage) {
                pageBtn.setAttribute("aria-current", "page");
            }
            pageBtn.addEventListener("click", () => goToPage(pageNum));
            pagesContainer.appendChild(pageBtn);
        }
    });
}

function goToPage(page) {
    const target = Number(page);
    if (isNaN(target)) return;
    if (target < 1 || target > totalPagesCount) return;
    if (target === currentPage) return;
    currentPage = target;
    loadPaginatedEvents();
}

function changePageSize(newSize) {
    const size = Number(newSize);
    if (isNaN(size) || size <= 0) return;
    pageSize = size;
    currentPage = 1;
    loadPaginatedEvents();
}

async function openInvestigationById(id) {
    const numId = Number(id);
    let ev = (currentTableEvents || []).find(e => e.id === numId);
    if (!ev) {
        ev = (latestEvents || []).find(e => e.id === numId);
    }
    if (!ev) {
        try {
            const resp = await fetch(`${API}/api/events/${numId}`);
            if (resp.ok) {
                const data = await resp.json();
                if (data && !data.error) {
                    ev = data;
                }
            }
        } catch (err) {
            console.error("Failed to fetch event by id:", err);
        }
    }
    if (ev) {
        openInvestigation(ev);
    }
}

/* =========================================================
   LIVE ALERTS FEED
========================================================= */

function updateAlerts(events) {
    latestEvents = events;
    const alertsList = document.getElementById("alertsList");
    if (!alertsList) return;

    const alerts = events.filter(e =>
        e.severity === "CRITICAL" || e.severity === "HIGH" || e.severity === "MEDIUM"
    );

    if (alerts.length === 0) {
        alertsList.innerHTML = `<div class="no-alerts" style="padding: 12px; color: var(--text-muted); font-size: 0.85rem;">No active high or critical threats.</div>`;
        return;
    }

    alertsList.innerHTML = "";
    alerts.slice(0, 5).forEach(event => {
        const item = document.createElement("div");
        const severityLower = String(event.severity).toLowerCase();
        item.className = `alert alert-${severityLower}`;
        item.style.cursor = "pointer";
        item.style.display = "flex";
        item.style.justifyContent = "space-between";
        item.style.alignItems = "center";
        item.style.padding = "10px 12px";
        item.style.borderRadius = "8px";
        item.style.background = "var(--bg-card)";
        item.style.border = "1px solid var(--border-subtle)";
        item.style.borderLeft = `4px solid var(--${severityLower})`;
        item.style.marginBottom = "8px";

        item.addEventListener("click", () => openInvestigation(event));

        item.innerHTML = `
            <div class="alert-info">
                <div class="alert-title" style="font-weight: 600; font-size: 0.84rem;">
                    ${event.severity} — ${event.event_type}
                </div>
                <div class="alert-details" style="font-size: 0.72rem; color: var(--text-muted);">
                    ${event.source_ip} &bull; ${new Date(event.timestamp).toLocaleTimeString()}
                </div>
            </div>
            <div class="alert-risk" style="font-weight: 700; font-size: 0.95rem; color: var(--${severityLower});">
                ${event.risk_score}
            </div>
        `;
        alertsList.appendChild(item);
    });
}

/* =========================================================
   SEARCH & FILTER LOGIC
========================================================= */

function filterAlerts(filter) {
    currentAlertFilter = filter;
    currentPage = 1;

    document.querySelectorAll(".filter-pill").forEach(pill => {
        if (pill.getAttribute("data-filter") === filter) {
            pill.classList.add("active");
        } else {
            pill.classList.remove("active");
        }
    });

    loadPaginatedEvents();
}

function searchEvents() {
    if (searchDebounceTimer) {
        clearTimeout(searchDebounceTimer);
    }
    searchDebounceTimer = setTimeout(() => {
        currentPage = 1;
        loadPaginatedEvents();
    }, 200);
}

/* =========================================================
   HEURISTICS & THREAT CLASSIFICATION
========================================================= */

function getRecommendedAction(eventType) {
    const actions = {
        login: "Review authentication activity.",
        brute_force: "Investigate repeated login attempts and consider blocking the source IP.",
        port_scan: "Inspect network traffic and scan activity from the source IP.",
        malware: "Isolate the affected host and investigate for malicious activity.",
        web_request: "Review web requests and application logs.",
        failed_login: "Review authentication logs and monitor the source IP."
    };
    return actions[eventType] || "Investigate the event and review relevant security logs.";
}

function getAIThreatAnalysis(event) {
    if (event.risk_score >= 80) {
        return "High-confidence threat detected. The event shows strong indicators of malicious activity and should be investigated immediately.";
    }
    if (event.risk_score >= 60) {
        return "Suspicious activity detected. The event contains indicators that may represent an active security threat.";
    }
    if (event.risk_score >= 30) {
        return "Moderate-risk activity detected. Additional investigation is recommended to determine whether the behavior is malicious.";
    }
    return "Low-risk activity detected. No strong indicators of malicious behavior were identified.";
}

function getAIRecommendedResponse(event) {
    if (event.event_type === "brute_force") {
        return "Block the source IP, review authentication logs, and consider temporarily locking the targeted account.";
    }
    if (event.event_type === "malware") {
        return "Isolate the affected host, investigate the malware activity, and perform a security scan.";
    }
    if (event.event_type === "port_scan") {
        return "Investigate the source IP, review network traffic, and consider blocking the scanning host.";
    }
    if (event.event_type === "failed_login") {
        return "Review authentication logs and monitor the source IP for repeated failed attempts.";
    }
    if (event.risk_score >= 80) {
        return "Escalate immediately and investigate the affected system for potential compromise.";
    }
    if (event.risk_score >= 60) {
        return "Investigate the event and review related security logs for additional suspicious activity.";
    }
    return "Continue monitoring the activity and review relevant security logs if suspicious behavior increases.";
}

function getThreatClassification(event) {
    if (event.event_type === "brute_force" || event.event_type === "failed_login") {
        return "🔐 Authentication Attack";
    }
    if (event.event_type === "port_scan") {
        return "🌐 Network Reconnaissance";
    }
    if (event.event_type === "malware") {
        return "🦠 Malware";
    }
    if (event.event_type === "web_request") {
        return "🌍 Web Activity";
    }
    if (event.event_type === "login") {
        return "👤 Authentication Activity";
    }
    return "📋 General Security Event";
}

function getAttackPattern(event) {
    if (event.event_type === "brute_force" && event.failed_attempts >= 8) {
        return "🔨 Brute-Force Attack Pattern";
    }
    if (event.event_type === "port_scan" && event.request_count >= 100) {
        return "🔍 Network Reconnaissance Pattern";
    }
    if (event.event_type === "malware") {
        return "🦠 Malware Activity Pattern";
    }
    if (event.event_type === "failed_login" && event.failed_attempts >= 3) {
        return "🔐 Repeated Authentication Failure Pattern";
    }
    if (event.event_type === "web_request" && event.request_count >= 100) {
        return "🌐 High-Volume Web Activity Pattern";
    }
    return "📋 No Significant Attack Pattern";
}

function getIncidentTimeline(event) {
    return `
        <div class="timeline-list">
            <div class="timeline-step">
                <div class="timeline-step-icon" style="background: rgba(16, 185, 129, 0.2); color: var(--low);">✓</div>
                <div>
                    <span style="font-weight: 600;">Detected:</span> ${new Date(event.timestamp).toLocaleString()}
                </div>
            </div>
            <div class="timeline-step">
                <div class="timeline-step-icon" style="background: rgba(234, 179, 8, 0.2); color: var(--medium);">⚙</div>
                <div>
                    <span style="font-weight: 600;">ML Model:</span> Isolation Forest scored feature vector (${event.anomaly_score})
                </div>
            </div>
            <div class="timeline-step">
                <div class="timeline-step-icon" style="background: rgba(56, 189, 248, 0.2); color: var(--cyan-400);">🤖</div>
                <div>
                    <span style="font-weight: 600;">AI Analysis:</span> Response guidelines and risk scoring (${event.risk_score}/100)
                </div>
            </div>
            <div class="timeline-step">
                <div class="timeline-step-icon" style="background: rgba(99, 102, 241, 0.2); color: var(--indigo-500);">⏳</div>
                <div>
                    <span style="font-weight: 600;">Current State:</span> ${incidentStatuses[event.id] || event.status || "OPEN"}
                </div>
            </div>
        </div>
    `;
}

function getPriority(score) {
    if (score >= 80) return "🔴 CRITICAL";
    if (score >= 60) return "🟠 HIGH";
    if (score >= 30) return "🟡 MEDIUM";
    return "🟢 LOW";
}

function getStatusText(status) {
    if (status === "OPEN") return "🔴 OPEN";
    if (status === "INVESTIGATING") return "🟡 INVESTIGATING";
    if (status === "RESOLVED") return "🟢 RESOLVED";
    return "🔴 OPEN";
}

/* =========================================================
   INVESTIGATION DRAWER
========================================================= */

function openInvestigation(event) {
    selectedEventId = event.id;

    if (!incidentStatuses[event.id]) {
        incidentStatuses[event.id] = event.status || "OPEN";
    }

    const drawer = document.getElementById("investigationDrawer");
    const backdrop = document.getElementById("drawerBackdrop");
    const content = document.getElementById("investigationContent");
    const panelLegacy = document.getElementById("investigationPanel");

    if (panelLegacy) panelLegacy.style.display = "block";
    if (drawer) drawer.classList.add("active");
    if (backdrop) backdrop.classList.add("active");

    const savedStatus = incidentStatuses[event.id] || "OPEN";
    const displayIncidentId = safeVal(event.incident_id, null)
        || (safeNum(event.risk_score, 0) >= 60 ? "INC-" + event.id : "No Incident");

    const displayPriority = safeVal(event.priority, null) || getPriority(safeNum(event.risk_score, 0));

    const analystOptions = [
        "SOC Analyst",
        "Senior Analyst",
        "Incident Responder",
        "Security Manager"
    ];

    const savedAnalyst = safeVal(event.assigned_analyst, "");
    const analystSelect = analystOptions.map(a =>
        `<option${a === savedAnalyst ? ' selected' : ''}>${a}</option>`
    ).join("");

    if (!content) return;

    content.innerHTML = `
        <!-- Forensic Metrics Grid -->
        <div class="forensic-card">
            <div class="forensic-card-title">
                <span>🛡️</span> Incident & Telemetry Properties
            </div>
            <div class="forensic-grid">
                <div class="forensic-item">
                    <span class="forensic-label">Event ID</span>
                    <span class="forensic-value">#${event.id}</span>
                </div>
                <div class="forensic-item">
                    <span class="forensic-label">Incident ID</span>
                    <span class="forensic-value" style="color: var(--cyan-400);">${displayIncidentId}</span>
                </div>
                <div class="forensic-item">
                    <span class="forensic-label">Event Type</span>
                    <span class="forensic-value">${safeVal(event.event_type, "Unknown")}</span>
                </div>
                <div class="forensic-item">
                    <span class="forensic-label">Target Port</span>
                    <span class="forensic-value" style="font-family: monospace;">${safeNum(event.port, "—")}</span>
                </div>
                <div class="forensic-item">
                    <span class="forensic-label">Source IP</span>
                    <span class="forensic-value" style="font-family: monospace;">${safeVal(event.source_ip, "Unknown")}</span>
                </div>
                <div class="forensic-item">
                    <span class="forensic-label">Target Username</span>
                    <span class="forensic-value">${safeVal(event.username, "unknown")}</span>
                </div>
                <div class="forensic-item">
                    <span class="forensic-label">Failed Attempts</span>
                    <span class="forensic-value">${safeNum(event.failed_attempts, "—")}</span>
                </div>
                <div class="forensic-item">
                    <span class="forensic-label">Request Count</span>
                    <span class="forensic-value">${safeNum(event.request_count, "—")}</span>
                </div>
                <div class="forensic-item">
                    <span class="forensic-label">Severity</span>
                    <span class="forensic-value"><span class="badge badge-${String(event.severity || 'low').toLowerCase()}">${safeVal(event.severity, 'LOW')}</span></span>
                </div>
                <div class="forensic-item">
                    <span class="forensic-label">Priority</span>
                    <span class="forensic-value">${displayPriority}</span>
                </div>
                <div class="forensic-item" style="grid-column: span 2;">
                    <span class="forensic-label">Description</span>
                    <span class="forensic-value">${safeVal(event.description, "No description available.")}</span>
                </div>
                <div class="forensic-item" style="grid-column: span 2;">
                    <span class="forensic-label">Timestamp</span>
                    <span class="forensic-value">${new Date(event.timestamp).toLocaleString()} (Hour: ${safeNum(event.login_hour, "12")}:00)</span>
                </div>
            </div>
        </div>

        <!-- ML Model & Threat Analysis -->
        <div class="forensic-card">
            <div class="forensic-card-title">
                <span>⚡</span> Detection & Classification
            </div>
            <div class="forensic-grid">
                <div class="forensic-item">
                    <span class="forensic-label">Isolation Forest Anomaly Score</span>
                    <span class="forensic-value">${safeNum(event.anomaly_score, "N/A")} <span style="font-size:0.7em; color:var(--text-muted);">(0-100)</span></span>
                </div>
                <div class="forensic-item">
                    <span class="forensic-label">Composite Risk Score</span>
                    <span class="forensic-value" style="color: var(--critical); font-size: 1.1em;">${safeNum(event.risk_score, "N/A")} / 100</span>
                </div>
                <div class="forensic-item">
                    <span class="forensic-label">Threat Classification</span>
                    <span class="forensic-value">${getThreatClassification(event)}</span>
                </div>
                <div class="forensic-item">
                    <span class="forensic-label">Attack Pattern</span>
                    <span class="forensic-value">${getAttackPattern(event)}</span>
                </div>
            </div>
        </div>

        <!-- AI Insights Callout -->
        <div class="ai-insight-box">
            <div class="ai-insight-header">
                <div class="ai-insight-title">
                    <span>🤖</span> AI Threat Intelligence & Analysis
                </div>
                <span class="ai-badge">Simulated AI</span>
            </div>
            <div class="ai-insight-content">
                <strong>Analysis:</strong> ${getAIThreatAnalysis(event)}
            </div>
            <div class="ai-insight-content">
                <strong>Recommended Response:</strong> ${getAIRecommendedResponse(event)}
            </div>
            <div class="ai-insight-content" style="border-top: 1px dashed rgba(56,189,248,0.25); padding-top: 8px; font-size: 0.8rem;">
                <strong>Playbook Action:</strong> ${getRecommendedAction(event.event_type)}
            </div>
        </div>

        <!-- Incident Timeline -->
        <div class="forensic-card">
            <div class="forensic-card-title">
                <span>🕒</span> Incident Timeline
            </div>
            ${getIncidentTimeline(event)}
        </div>

        <!-- Incident Status Controls & Analyst Assignment -->
        <div class="forensic-card">
            <div class="forensic-card-title">
                <span>👤</span> Assignment & Status Controls
            </div>
            <div class="status-controls-row">
                <div class="analyst-selector">
                    <span class="forensic-label" style="font-weight: 600;">Assignee:</span>
                    <select id="assignedAnalyst" onchange="saveAnalystAssignment()">
                        ${analystSelect}
                    </select>
                </div>
                <div class="status-buttons-group">
                    <button class="btn-status btn-status-open ${savedStatus === 'OPEN' ? 'active' : ''}" onclick="setInvestigationStatus('OPEN')">
                        Open
                    </button>
                    <button class="btn-status btn-status-investigating ${savedStatus === 'INVESTIGATING' ? 'active' : ''}" onclick="setInvestigationStatus('INVESTIGATING')">
                        Investigating
                    </button>
                    <button class="btn-status btn-status-resolved ${savedStatus === 'RESOLVED' ? 'active' : ''}" onclick="setInvestigationStatus('RESOLVED')">
                        Resolved
                    </button>
                </div>
            </div>
            <div style="margin-top: 10px; font-size: 0.75rem; color: var(--text-muted);">
                Current Status: <span id="currentStatus" style="font-weight: 700; color: #ffffff;">${getStatusText(savedStatus)}</span>
            </div>
        </div>
    `;
}

function closeInvestigation() {
    selectedEventId = null;
    const drawer = document.getElementById("investigationDrawer");
    const backdrop = document.getElementById("drawerBackdrop");
    const panelLegacy = document.getElementById("investigationPanel");
    const searchDropdown = document.getElementById("investigationSearchResults");
    const searchInput = document.getElementById("investigationSearch");
    const clearBtn = document.getElementById("investigationSearchClear");

    if (drawer) drawer.classList.remove("active");
    if (backdrop) backdrop.classList.remove("active");
    if (panelLegacy) panelLegacy.style.display = "none";
    if (searchDropdown) searchDropdown.style.display = "none";
    if (searchInput) searchInput.value = "";
    if (clearBtn) clearBtn.style.display = "none";
    cancelPendingInvestigationSearch();
}

/* =========================================================
   INVESTIGATION HEADER SEARCH & SELECTION
========================================================= */

let investigationSearchQueryId = 0;
let investigationSearchDebounceTimer = null;
let investigationSearchAbortController = null;
const INVESTIGATION_SEARCH_LIMIT = 8;
const INVESTIGATION_SEARCH_DEBOUNCE_MS = 300;

function cancelPendingInvestigationSearch() {
    if (investigationSearchDebounceTimer) {
        clearTimeout(investigationSearchDebounceTimer);
        investigationSearchDebounceTimer = null;
    }
    if (investigationSearchAbortController) {
        investigationSearchAbortController.abort();
        investigationSearchAbortController = null;
    }
    investigationSearchQueryId++;
}

function handleInvestigationSearch(query) {
    const clearBtn = document.getElementById("investigationSearchClear");
    const dropdown = document.getElementById("investigationSearchResults");

    if (!dropdown) return;

    const trimmed = (query || "").trim();

    cancelPendingInvestigationSearch();

    if (!trimmed) {
        if (clearBtn) clearBtn.style.display = "none";
        dropdown.style.display = "none";
        dropdown.innerHTML = "";
        return;
    }

    if (clearBtn) clearBtn.style.display = "block";
    dropdown.style.display = "block";

    // Show loading state immediately while debouncing/querying backend
    dropdown.innerHTML = `
        <div class="inv-dropdown-status">
            <span>Searching database for "<strong>${escapeHtml(trimmed)}</strong>"...</span>
        </div>
    `;

    const currentQueryId = investigationSearchQueryId;

    investigationSearchDebounceTimer = setTimeout(() => {
        executeInvestigationSearch(trimmed, currentQueryId);
    }, INVESTIGATION_SEARCH_DEBOUNCE_MS);
}

async function executeInvestigationSearch(trimmed, currentQueryId) {
    const dropdown = document.getElementById("investigationSearchResults");
    if (!dropdown || currentQueryId !== investigationSearchQueryId) return;

    const controller = new AbortController();
    investigationSearchAbortController = controller;

    try {
        const params = new URLSearchParams();
        params.set("page", "1");
        params.set("limit", String(INVESTIGATION_SEARCH_LIMIT));
        params.set("search", trimmed);

        const resp = await fetch(`${API}/api/events?${params.toString()}`, {
            signal: controller.signal
        });

        // Prevent stale async response from overwriting newer query
        if (currentQueryId !== investigationSearchQueryId) return;

        if (!resp.ok) {
            throw new Error(`HTTP ${resp.status}`);
        }

        const data = await resp.json();

        if (currentQueryId !== investigationSearchQueryId) return;

        const matches = Array.isArray(data) ? data : (Array.isArray(data.events) ? data.events : []);
        const totalMatches = Array.isArray(data) ? matches.length : safeNum(data.total, matches.length);

        if (matches.length === 0) {
            dropdown.innerHTML = `
                <div class="inv-dropdown-status">
                    <span>No matching events found for "<strong>${escapeHtml(trimmed)}</strong>"</span>
                </div>
            `;
            return;
        }

        const itemsHtml = matches.slice(0, INVESTIGATION_SEARCH_LIMIT).map(event => {
            const incidentLabel = event.incident_id || (safeNum(event.risk_score, 0) >= 60 ? "INC-" + event.id : "");
            const incidentBadge = incidentLabel ? `<span style="font-size: 0.68rem; color: var(--cyan-400); background: rgba(56,189,248,0.15); padding: 1px 5px; border-radius: 4px;">${escapeHtml(incidentLabel)}</span>` : "";

            let badgeClass = "badge-low";
            let riskColor = "var(--low)";
            if (event.severity === "CRITICAL") {
                badgeClass = "badge-critical";
                riskColor = "var(--critical)";
            } else if (event.severity === "HIGH") {
                badgeClass = "badge-high";
                riskColor = "var(--high)";
            } else if (event.severity === "MEDIUM") {
                badgeClass = "badge-medium";
                riskColor = "var(--medium)";
            }

            return `
                <div class="inv-dropdown-item" onclick="selectInvestigationResult(${event.id})">
                    <div class="inv-item-main">
                        <div class="inv-item-top">
                            <span class="inv-item-id">#${event.id}</span>
                            ${incidentBadge}
                            <span class="inv-item-type">${escapeHtml(safeVal(event.event_type, "unknown"))}</span>
                        </div>
                        <div class="inv-item-sub">
                            <span>IP: ${escapeHtml(safeVal(event.source_ip, "—"))}</span>
                            <span>&bull;</span>
                            <span>User: ${escapeHtml(safeVal(event.username, "unknown"))}</span>
                            <span>&bull;</span>
                            <span>Port: ${escapeHtml(String(safeVal(event.port, "—")))}</span>
                        </div>
                    </div>
                    <div style="display: flex; align-items: center; gap: 8px;">
                        <span class="badge ${badgeClass}">${escapeHtml(event.severity || "LOW")}</span>
                        <span style="font-weight: 700; font-size: 0.82rem; color: ${riskColor}; width: 26px; text-align: right;">${safeNum(event.risk_score, 0)}</span>
                    </div>
                </div>
            `;
        }).join("");

        const footerHtml = totalMatches > INVESTIGATION_SEARCH_LIMIT
            ? `<div class="inv-dropdown-status" style="padding: 8px 14px; font-size: 0.72rem; border-top: 1px solid rgba(30, 58, 95, 0.3);">Showing ${matches.length} of ${totalMatches} matching records. Refine your query for narrower results.</div>`
            : "";

        dropdown.innerHTML = itemsHtml + footerHtml;

    } catch (err) {
        if (err && err.name === "AbortError") return;
        if (currentQueryId !== investigationSearchQueryId) return;
        console.error("Investigation search error:", err);
        dropdown.innerHTML = `
            <div class="inv-dropdown-status error">
                <span>Unable to search backend records. Verify the API server is running on port 8000.</span>
            </div>
        `;
    } finally {
        if (investigationSearchAbortController === controller) {
            investigationSearchAbortController = null;
        }
    }
}

async function selectInvestigationResult(eventId) {
    const dropdown = document.getElementById("investigationSearchResults");
    if (dropdown) dropdown.style.display = "none";

    cancelPendingInvestigationSearch();

    try {
        const resp = await fetch(`${API}/api/events/${encodeURIComponent(eventId)}`);
        if (!resp.ok) {
            throw new Error(`HTTP ${resp.status}`);
        }
        const targetEvent = await resp.json();
        if (!targetEvent || targetEvent.error) {
            console.error("Event not found:", targetEvent);
            if (dropdown) {
                dropdown.style.display = "block";
                dropdown.innerHTML = `
                    <div class="inv-dropdown-status error">
                        <span>Event #${escapeHtml(String(eventId))} could not be found in the database.</span>
                    </div>
                `;
            }
            return;
        }

        openInvestigation(targetEvent);
        const searchInput = document.getElementById("investigationSearch");
        if (searchInput) {
            searchInput.value = `#${targetEvent.id}`;
            const clearBtn = document.getElementById("investigationSearchClear");
            if (clearBtn) clearBtn.style.display = "block";
        }
    } catch (err) {
        console.error("Failed to load selected event:", err);
        if (dropdown) {
            dropdown.style.display = "block";
            dropdown.innerHTML = `
                <div class="inv-dropdown-status error">
                    <span>Unable to load Event #${escapeHtml(String(eventId))} from the backend API.</span>
                </div>
            `;
        }
    }
}

function clearInvestigationSearch() {
    cancelPendingInvestigationSearch();

    const searchInput = document.getElementById("investigationSearch");
    const clearBtn = document.getElementById("investigationSearchClear");
    const dropdown = document.getElementById("investigationSearchResults");

    if (searchInput) {
        searchInput.value = "";
        searchInput.focus();
    }
    if (clearBtn) clearBtn.style.display = "none";
    if (dropdown) {
        dropdown.style.display = "none";
        dropdown.innerHTML = "";
    }
}

/* =========================================================
   STATUS UPDATE & ANALYST SYNC
========================================================= */

async function setInvestigationStatus(status) {
    if (selectedEventId === null) return;

    incidentStatuses[selectedEventId] = status;
    updateIncidentCounters(lastFetchedStats);

    const statusElement = document.getElementById("currentStatus");
    if (statusElement) {
        statusElement.textContent = getStatusText(status);
    }

    // Update active button state
    document.querySelectorAll(".btn-status").forEach(btn => {
        btn.classList.remove("active");
    });
    const targetBtn = document.querySelector(`.btn-status-${status.toLowerCase()}`);
    if (targetBtn) targetBtn.classList.add("active");

    try {
        const response = await fetch(`${API}/api/events/${selectedEventId}/status`, {
            method: "PUT",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ status: status })
        });
        if (!response.ok) throw new Error("Failed to update status");
        await response.json();
        await loadPaginatedEvents();
    } catch (error) {
        console.error("Status update failed:", error);
    }
}

async function saveAnalystAssignment() {
    if (selectedEventId === null) return;
    const select = document.getElementById("assignedAnalyst");
    if (!select) return;

    const analyst = select.value;
    try {
        await fetch(`${API}/api/events/${selectedEventId}/analyst`, {
            method: "PUT",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ analyst: analyst })
        });
        console.log("Analyst assignment saved:", analyst);
    } catch (error) {
        console.error("Failed to save analyst:", error);
    }
}

/* =========================================================
   GENERATE DEMO EVENT
========================================================= */

async function generateEvent() {
    try {
        const response = await fetch(API + "/api/demo-events", { method: "POST" });
        if (!response.ok) throw new Error("Failed to generate event");
        await response.json();
        currentPage = 1;
        await loadDashboard();
    } catch (error) {
        console.error("Generate event error:", error);
        alert("Backend is not running. Start the FastAPI server first.");
    }
}

/* =========================================================
   EXPORT CSV
========================================================= */

function exportCSV() {
    window.open(API + "/api/export/events", "_blank");
}

/* =========================================================
   SESSION & AUTHENTICATION GUARD
========================================================= */

function getStoredToken() {
    return localStorage.getItem("soc_session_token") || sessionStorage.getItem("soc_session_token");
}

function clearStoredSession() {
    localStorage.removeItem("soc_session_token");
    localStorage.removeItem("soc_user_data");
    sessionStorage.removeItem("soc_session_token");
    sessionStorage.removeItem("soc_user_data");
}

async function verifyAuthOrRedirect() {
    const token = getStoredToken();
    if (!token) {
        window.location.replace("login.html");
        return false;
    }

    try {
        const resp = await fetch(`${API}/api/auth/verify`, {
            headers: {
                "Authorization": `Bearer ${token}`
            }
        });

        if (!resp.ok) {
            clearStoredSession();
            window.location.replace("login.html");
            return false;
        }

        const data = await resp.json();
        if (data.user) {
            applyUserDataToDOM(data.user);
        }
        return true;
    } catch (err) {
        console.warn("Auth check network notice:", err);
        return true;
    }
}

let currentAuthenticatedUser = null;
let pendingApprovalRequests = [];
let pendingApprovalInitialCheckDone = false;
let lastObservedPendingCount = 0;
let pendingModalAutoCloseTimer = null;

function applyUserDataToDOM(user) {
    if (!user) return;
    currentAuthenticatedUser = user;
    document.querySelectorAll(".user-name").forEach(el => el.textContent = user.username || "admin");
    document.querySelectorAll(".user-role").forEach(el => el.textContent = user.role || "Senior SOC Analyst");
    document.querySelectorAll(".user-email").forEach(el => el.textContent = user.email || "admin@autonomous-soc.local");
    const initials = (user.username || "AD").substring(0, 2).toUpperCase();
    document.querySelectorAll(".user-avatar").forEach(el => el.textContent = initials);

    const idEl = document.getElementById("profileUserId");
    if (idEl && user.id) idEl.textContent = user.id;

    // Show Administrator Account Management nav item & approval check only to administrators
    const accountsLink = document.getElementById("navAccountsLink");
    const headerPendingBtn = document.getElementById("pendingApprovalsHeaderBtn");
    if (user.is_admin) {
        if (accountsLink) accountsLink.style.display = "flex";
        if (!pendingApprovalInitialCheckDone) {
            pendingApprovalInitialCheckDone = true;
            checkPendingRegistrationRequests({ autoOpen: true });
        }
    } else {
        if (accountsLink) accountsLink.style.display = "none";
        if (headerPendingBtn) headerPendingBtn.style.display = "none";
        closePendingApprovalsModal();
    }

    const createdEl = document.getElementById("fieldCreatedAt");
    if (createdEl && user.created_at) {
        try {
            createdEl.textContent = new Date(user.created_at).toLocaleString();
        } catch (e) {
            createdEl.textContent = user.created_at;
        }
    }

    const expEl = document.getElementById("fieldSessionExpires");
    if (expEl && user.expires_at) {
        try {
            expEl.textContent = new Date(user.expires_at).toLocaleString();
        } catch (e) {
            expEl.textContent = user.expires_at;
        }
    }

    const issuedEl = document.getElementById("fieldSessionIssued");
    if (issuedEl && user.session_created_at) {
        try {
            issuedEl.textContent = new Date(user.session_created_at).toLocaleString();
        } catch (e) {
            issuedEl.textContent = user.session_created_at;
        }
    }
}

async function loadProfileModalData() {
    const token = getStoredToken();
    if (!token) return;
    try {
        const res = await fetch(`${API}/api/auth/me`, {
            headers: { "Authorization": `Bearer ${token}` }
        });
        if (res.ok) {
            const data = await res.json();
            if (data.user) {
                applyUserDataToDOM(data.user);
                if (data.user.session && data.user.session.token_prefix) {
                    const tokenEl = document.getElementById("fieldTokenPrefix");
                    if (tokenEl) tokenEl.textContent = `Bearer ${data.user.session.token_prefix}`;
                }
                if (data.user.stats) {
                    const assignedEl = document.getElementById("fieldAssignedCount");
                    if (assignedEl) assignedEl.textContent = `${data.user.stats.assigned_events || 0} events`;
                    const resEl = document.getElementById("fieldResolvedCount");
                    if (resEl) resEl.textContent = `${data.user.stats.resolved_events || 0} events`;
                }
            }
        }
    } catch (err) {
        console.warn("Could not load full profile data:", err);
    }
}

function openProfileModal(initialTab = "tabProfile") {
    closeProfileDropdown();
    const modal = document.getElementById("profileModal");
    if (!modal) return;
    modal.classList.add("active");
    modal.setAttribute("aria-hidden", "false");

    switchProfileTab(initialTab);
    loadProfileModalData();
}

function closeProfileModal() {
    const modal = document.getElementById("profileModal");
    if (!modal) return;
    modal.classList.remove("active");
    modal.setAttribute("aria-hidden", "true");
}

function switchProfileTab(tabId) {
    document.querySelectorAll(".modal-tab").forEach(tab => {
        tab.classList.toggle("active", tab.dataset.tab === tabId);
    });
    document.querySelectorAll(".modal-tab-content").forEach(content => {
        content.classList.toggle("active", content.id === tabId);
    });
}

function toggleProfileDropdown() {
    const card = document.getElementById("sidebarProfileCard");
    const dropdown = document.getElementById("sidebarProfileDropdown");
    if (!dropdown) return;
    const isExpanded = dropdown.classList.contains("active");
    if (isExpanded) {
        closeProfileDropdown();
    } else {
        dropdown.classList.add("active");
        if (card) card.setAttribute("aria-expanded", "true");
    }
}

function closeProfileDropdown() {
    const card = document.getElementById("sidebarProfileCard");
    const dropdown = document.getElementById("sidebarProfileDropdown");
    if (dropdown) dropdown.classList.remove("active");
    if (card) card.setAttribute("aria-expanded", "false");
}

function initProfileControls() {
    const card = document.getElementById("sidebarProfileCard");
    const dropdown = document.getElementById("sidebarProfileDropdown");
    const headerProfile = document.getElementById("userProfileMenu");

    if (card) {
        card.addEventListener("click", (e) => {
            e.stopPropagation();
            toggleProfileDropdown();
        });
        card.addEventListener("keydown", (e) => {
            if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                toggleProfileDropdown();
            }
        });
    }

    if (headerProfile) {
        headerProfile.addEventListener("click", (e) => {
            e.stopPropagation();
            openProfileModal("tabProfile");
        });
    }

    // Close on outside click
    document.addEventListener("click", (e) => {
        const container = document.getElementById("sidebarProfileContainer");
        if (container && !container.contains(e.target)) {
            closeProfileDropdown();
        }
    });

    // Close on escape
    document.addEventListener("keydown", (e) => {
        if (e.key === "Escape") {
            closeProfileDropdown();
            closeProfileModal();
        }
    });

    // Dropdown Items
    const btnProfile = document.getElementById("menuMyProfile");
    if (btnProfile) btnProfile.addEventListener("click", () => openProfileModal("tabProfile"));

    const btnAccount = document.getElementById("menuAccountSettings");
    if (btnAccount) btnAccount.addEventListener("click", () => openProfileModal("tabAccount"));

    const btnSecurity = document.getElementById("menuSecuritySettings");
    if (btnSecurity) btnSecurity.addEventListener("click", () => openProfileModal("tabSecurity"));

    const btnLogout = document.getElementById("menuLogout");
    if (btnLogout) btnLogout.addEventListener("click", () => logoutUser());

    // Modal Tabs
    document.querySelectorAll(".modal-tab").forEach(tab => {
        tab.addEventListener("click", () => {
            switchProfileTab(tab.dataset.tab);
        });
    });

    // Modal Close
    const closeBtn1 = document.getElementById("closeProfileModalBtn");
    if (closeBtn1) closeBtn1.addEventListener("click", closeProfileModal);
    const closeBtn2 = document.getElementById("closeProfileModalBtn2");
    if (closeBtn2) closeBtn2.addEventListener("click", closeProfileModal);

    const modal = document.getElementById("profileModal");
    if (modal) {
        modal.addEventListener("click", (e) => {
            if (e.target === modal) closeProfileModal();
        });
    }
}

let dashboardRefreshTimer = null;
function changeRefreshInterval(ms) {
    const val = Number(ms);
    if (dashboardRefreshTimer) {
        clearInterval(dashboardRefreshTimer);
        dashboardRefreshTimer = null;
    }
    if (val > 0) {
        dashboardRefreshTimer = setInterval(loadDashboard, val);
    }
}

function updatePendingCountBadges(count) {
    const safeCount = safeNum(count, 0);
    const sidebarBadge = document.getElementById("navAccountsPendingBadge");
    const headerBtn = document.getElementById("pendingApprovalsHeaderBtn");
    const headerBadge = document.getElementById("headerPendingBadge");
    const modalCount = document.getElementById("modalPendingCount");

    if (sidebarBadge) {
        sidebarBadge.textContent = String(safeCount);
        sidebarBadge.style.display = safeCount > 0 ? "inline-block" : "none";
    }
    if (headerBadge) {
        headerBadge.textContent = String(safeCount);
    }
    if (modalCount) {
        modalCount.textContent = String(safeCount);
    }
    if (headerBtn) {
        const showBtn = Boolean(currentAuthenticatedUser && currentAuthenticatedUser.is_admin && safeCount > 0);
        headerBtn.style.display = showBtn ? "inline-flex" : "none";
    }
}

function showApprovalModalNotice(message, type = "success") {
    const notice = document.getElementById("approvalModalNotice");
    if (!notice) return;
    if (!message) {
        notice.className = "approval-notice";
        notice.textContent = "";
        return;
    }
    notice.textContent = message;
    notice.className = `approval-notice ${type}`;
}

function formatRegistrationDate(ts) {
    if (!ts) return "—";
    try {
        return new Date(ts).toLocaleString();
    } catch (e) {
        return String(ts);
    }
}

function renderPendingApprovalsModal(requests) {
    const listEl = document.getElementById("pendingApprovalsList");
    if (!listEl) return;

    if (!requests || requests.length === 0) {
        listEl.innerHTML = `
            <div class="pending-empty-state">
                All registration requests have been reviewed. No pending approvals remain.
            </div>
        `;
        return;
    }

    listEl.innerHTML = requests.map(req => {
        const fullName = escapeHtml(req.full_name || req.username || "Unknown");
        const username = escapeHtml(req.username || "unknown");
        const email = escapeHtml(req.email || "—");
        const regDate = escapeHtml(formatRegistrationDate(req.created_at));
        const statusLabel = escapeHtml((req.status || "PENDING").toUpperCase());

        return `
            <div class="pending-request-card" id="pendingRequestCard_${req.id}">
                <div class="pending-request-info">
                    <div class="pending-request-top">
                        <span class="pending-request-name">${fullName}</span>
                        <span class="pending-request-username">@${username}</span>
                        <span class="pending-status-badge">${statusLabel}</span>
                    </div>
                    <div class="pending-request-meta">
                        <span>Email: ${email}</span>
                        <span>&bull;</span>
                        <span>Requested: ${regDate}</span>
                    </div>
                </div>
                <div class="pending-request-actions">
                    <button
                        type="button"
                        class="btn-approval-approve"
                        data-user-id="${req.id}"
                        onclick="handlePendingApprovalAction(${req.id}, 'approve')"
                    >APPROVE</button>
                    <button
                        type="button"
                        class="btn-approval-reject"
                        data-user-id="${req.id}"
                        onclick="handlePendingApprovalAction(${req.id}, 'reject')"
                    >REJECT</button>
                </div>
            </div>
        `;
    }).join("");
}

function openPendingApprovalsModal() {
    if (!currentAuthenticatedUser || !currentAuthenticatedUser.is_admin) return;
    if (pendingModalAutoCloseTimer) {
        clearTimeout(pendingModalAutoCloseTimer);
        pendingModalAutoCloseTimer = null;
    }
    const modal = document.getElementById("pendingApprovalsModal");
    if (!modal) return;
    renderPendingApprovalsModal(pendingApprovalRequests);
    modal.classList.add("active");
    modal.setAttribute("aria-hidden", "false");
}

function closePendingApprovalsModal() {
    if (pendingModalAutoCloseTimer) {
        clearTimeout(pendingModalAutoCloseTimer);
        pendingModalAutoCloseTimer = null;
    }
    const modal = document.getElementById("pendingApprovalsModal");
    if (!modal) return;
    modal.classList.remove("active");
    modal.setAttribute("aria-hidden", "true");
    showApprovalModalNotice("");
}

async function checkPendingRegistrationRequests({ autoOpen = false, forceRefreshModal = false } = {}) {
    if (!currentAuthenticatedUser || !currentAuthenticatedUser.is_admin) return;
    const token = getStoredToken();
    if (!token) return;

    try {
        const resp = await fetch(`${API}/api/admin/users?status_filter=PENDING`, {
            headers: { "Authorization": `Bearer ${token}` }
        });
        if (!resp.ok) return;

        const data = await resp.json();
        const pendingList = Array.isArray(data.users) ? data.users : [];
        const pendingCount = safeNum(data?.counts?.pending, pendingList.length);

        const hadIncrease = pendingCount > lastObservedPendingCount;
        lastObservedPendingCount = pendingCount;
        pendingApprovalRequests = pendingList;

        updatePendingCountBadges(pendingCount);

        const modal = document.getElementById("pendingApprovalsModal");
        const isModalOpen = Boolean(modal && modal.classList.contains("active"));

        if (isModalOpen || forceRefreshModal) {
            renderPendingApprovalsModal(pendingList);
        }

        // Automatically open when pending requests exist on login/dashboard load,
        // or when a brand-new pending request arrives while polling.
        if (pendingCount > 0 && (autoOpen || hadIncrease)) {
            openPendingApprovalsModal();
        } else if (pendingCount === 0 && !isModalOpen) {
            closePendingApprovalsModal();
        }
    } catch (err) {
        console.warn("Unable to check pending registration requests:", err);
    }
}

async function handlePendingApprovalAction(userId, action) {
    if (!currentAuthenticatedUser || !currentAuthenticatedUser.is_admin) return;
    const token = getStoredToken();
    if (!token) return;

    const card = document.getElementById(`pendingRequestCard_${userId}`);
    if (card) {
        card.querySelectorAll("button").forEach(btn => {
            btn.disabled = true;
        });
    }

    showApprovalModalNotice("");

    try {
        const isApprove = action === "approve";
        const endpoint = isApprove
            ? `${API}/api/admin/users/${encodeURIComponent(userId)}/approve`
            : `${API}/api/admin/users/${encodeURIComponent(userId)}/reject`;

        const options = {
            method: "POST",
            headers: { "Authorization": `Bearer ${token}` }
        };

        if (isApprove) {
            options.headers["Content-Type"] = "application/json";
            options.body = JSON.stringify({ role: "Security Analyst" });
        }

        const resp = await fetch(endpoint, options);
        const data = await resp.json().catch(() => ({}));

        if (!resp.ok) {
            showApprovalModalNotice(data.detail || `Failed to ${action} registration request.`, "error");
            if (card) {
                card.querySelectorAll("button").forEach(btn => {
                    btn.disabled = false;
                });
            }
            return;
        }

        showApprovalModalNotice(
            data.message || (isApprove ? "Account approved and activated." : "Registration request rejected."),
            "success"
        );

        await checkPendingRegistrationRequests({ autoOpen: false, forceRefreshModal: true });

        if (pendingApprovalRequests.length === 0) {
            pendingModalAutoCloseTimer = setTimeout(() => {
                closePendingApprovalsModal();
            }, 900);
        }
    } catch (err) {
        console.error(`Error during ${action} action:`, err);
        showApprovalModalNotice("Network error communicating with backend API.", "error");
        if (card) {
            card.querySelectorAll("button").forEach(btn => {
                btn.disabled = false;
            });
        }
    }
}

async function updateAdminPendingBadge() {
    await checkPendingRegistrationRequests({ autoOpen: false });
}

async function logoutUser() {
    const token = getStoredToken();
    if (token) {
        try {
            await fetch(`${API}/api/auth/logout`, {
                method: "POST",
                headers: { "Authorization": `Bearer ${token}` }
            });
        } catch (err) {
            console.error("Logout request error:", err);
        }
    }
    clearStoredSession();
    window.location.replace("login.html");
}

/* =========================================================
   INITIALIZATION & AUTO-REFRESH
========================================================= */

document.addEventListener("DOMContentLoaded", async () => {
    initProfileControls();
    const isAuthed = await verifyAuthOrRedirect();
    if (!isAuthed) return;

    loadDashboard();
    dashboardRefreshTimer = setInterval(loadDashboard, 5000);

    // Keyboard shortcut: Escape closes investigation drawer and approval modal
    document.addEventListener("keydown", (e) => {
        if (e.key === "Escape") {
            closeInvestigation();
            closePendingApprovalsModal();
        }
    });

    // Close approval modal when clicking outside dialog card
    const pendingModal = document.getElementById("pendingApprovalsModal");
    if (pendingModal) {
        pendingModal.addEventListener("click", (e) => {
            if (e.target === pendingModal) {
                closePendingApprovalsModal();
            }
        });
    }

    // Close investigation search dropdown when clicking outside
    document.addEventListener("click", (e) => {
        const container = document.querySelector(".investigation-search-container");
        const dropdown = document.getElementById("investigationSearchResults");
        if (dropdown && container && !container.contains(e.target)) {
            dropdown.style.display = "none";
        }
    });
});
