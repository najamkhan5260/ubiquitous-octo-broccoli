
// ==========================================
// CyberShield AI - SOC Dashboard Controller
// ==========================================

"use strict";

const REFRESH_INTERVAL = 5000;
const ANALYTICS_REFRESH_INTERVAL = 30000;
const ML_REFRESH_INTERVAL = 30000;

function setText(id, value) {
    const element = document.getElementById(id);

    if (element) {
        element.textContent = value;
    }
}


// ==========================================
// MACHINE LEARNING PREDICTION
// ==========================================

async function refreshMLPrediction() {
    try {
        const response = await fetch("/api/ml-prediction", {
            cache: "no-store"
        });

        const data = await response.json();

        if (!response.ok || data.status !== "success") {
            throw new Error(
                data.message || "ML prediction service unavailable."
            );
        }

        setText("ml-model-status", "Model Ready");
        setText(
            "ml-events-analyzed",
            Number(data.events_analyzed || 0)
        );

        setText(
            "ml-time-window",
            `${data.time_window_minutes || 5} minutes`
        );

        if (data.prediction === null || data.prediction === undefined) {
            setText("ml-prediction", "No recent activity");
            setText("ml-confidence", "--");
            setText(
                "ml-status-message",
                data.message || "No failed login activity detected in the analysis window."
            );
        } else {
            setText("ml-prediction", data.prediction);

            const confidence = Number(data.confidence);

            setText(
                "ml-confidence",
                Number.isFinite(confidence)
                    ? `${confidence.toFixed(2)}%`
                    : "--"
            );

            setText(
                "ml-status-message",
                data.notice || "ML analysis completed. Prediction is advisory only."
            );
        }

    } catch (error) {
        console.error("ML prediction error:", error);

        setText("ml-model-status", "Unavailable");
        setText("ml-prediction", "Analysis unavailable");
        setText("ml-confidence", "--");
        setText("ml-events-analyzed", "0");
        setText("ml-status-message", error.message || "Unable to connect to ML service.");
    }
}


// ==========================================
// PAGE NAVIGATION
// ==========================================

function initializeNavigation() {
    const links = document.querySelectorAll(".nav-link");
    const sections = document.querySelectorAll(".dashboard-section");

    function showSection(sectionId) {
        let found = false;

        sections.forEach(section => {
            const active = section.id === sectionId;

            section.classList.toggle("hidden", !active);

            if (active) {
                found = true;
            }
        });

        if (!found) return;

        links.forEach(link => {
            const active = link.getAttribute("href") === "#" + sectionId;

            link.classList.toggle("active", active);
        });

        const titles = {
            overview: [
                "Security Overview",
                "Your CyberShield AI command center."
            ],
            monitoring: [
                "Live Threat Monitoring",
                "Real-time Windows security monitoring."
            ],
            analytics: [
                "Security Analytics",
                "Historical security intelligence and insights."
            ],
            events: [
                "Security Events",
                "Windows events and detected security alerts."
            ]
        };

        const heading = document.querySelector(".topbar h1");
        const subtitle = document.querySelector(".topbar p");

        if (heading && titles[sectionId]) {
            heading.textContent = titles[sectionId][0];
        }

        if (subtitle && titles[sectionId]) {
            subtitle.textContent = titles[sectionId][1];
        }

        window.scrollTo({
            top: 0,
            behavior: "smooth"
        });

        if (sectionId === "analytics") {
            refreshAnalytics();
        }
    }

    links.forEach(link => {
        link.addEventListener("click", event => {
            event.preventDefault();

            const sectionId = link.getAttribute("href").slice(1);

            showSection(sectionId);

            history.replaceState(null, "", "#" + sectionId);
        });
    });

    const initialSection = window.location.hash.replace("#", "");

    showSection(
        ["overview", "monitoring", "analytics", "events"].includes(initialSection)
            ? initialSection
            : "overview"
    );
}


// ==========================================
// STATUS
// ==========================================

async function refreshStatus() {
    try {
        const response = await fetch("/api/status", {
            cache: "no-store"
        });

        if (!response.ok) {
            throw new Error("Status API unavailable");
        }

        const data = await response.json();

        setText("system-status", data.status || "Online");
        setText("system-time", data.time || "--");
        setText("alert-count", data.alerts ?? 0);
        setText("alert-counter", (data.alerts ?? 0) + " Alerts");

    } catch (error) {
        console.error("Status error:", error);
        setText("system-status", "Offline");
    }
}


// ==========================================
// WINDOWS EVENTS
// ==========================================

function displayWindowsEvents(events) {
    const table = document.getElementById("event-table");

    if (!table) return;

    table.replaceChildren();

    if (!events || events.length === 0) {
        const row = document.createElement("tr");
        const cell = document.createElement("td");

        cell.colSpan = 6;
        cell.className = "empty-state";
        cell.textContent = "No Windows events found.";

        row.appendChild(cell);
        table.appendChild(row);

        return;
    }

    events.forEach(event => {
        const row = document.createElement("tr");

        const values = [
            event.type || "Unknown Event",
            event.source_ip || "-",
            event.account || "-",
            event.event_id ?? "-",
            event.time
                ? new Date(event.time).toLocaleString()
                : "-",
            "Recorded"
        ];

        values.forEach((value, index) => {
            const cell = document.createElement("td");

            cell.textContent = String(value);

            if (index === 5) {
                cell.className = "event-status";
            }

            row.appendChild(cell);
        });

        table.appendChild(row);
    });
}


// ==========================================
// SECURITY ALERTS
// ==========================================

function createAlertCard(alert) {
    const article = document.createElement("article");

    const severity = String(
        alert.severity || "Medium"
    ).toLowerCase();

    article.className = "alert threat-event severity-" + severity;

    const indicator = document.createElement("div");
    indicator.className = "alert-indicator";

    const content = document.createElement("div");
    content.className = "alert-content";

    const heading = document.createElement("h4");
    heading.textContent = alert.type || "Security Alert";

    const paragraph = document.createElement("p");
    paragraph.textContent =
        (alert.message || "Suspicious login pattern detected") +
        " | Source: " + (alert.source || "-") +
        " | Account: " + (alert.account || "-") +
        " | Attempts: " + (alert.attempts ?? "-");

    const riskDetails = document.createElement("div");
    riskDetails.className = "risk-details";

    const severityText = document.createElement("span");
    severityText.textContent = "Severity: " + (alert.severity || "Medium");

    const scoreText = document.createElement("span");

    const hasScore =
        alert.risk_score !== null &&
        alert.risk_score !== undefined &&
        alert.risk_score !== "" &&
        Number.isFinite(Number(alert.risk_score));

    scoreText.textContent = hasScore
        ? "Risk Score: " + alert.risk_score + "/100"
        : "Risk Score: Not available";

    const levelText = document.createElement("span");
    levelText.textContent =
        "Risk Level: " + (alert.risk_level || "Not available");

    riskDetails.append(
        severityText,
        scoreText,
        levelText
    );

    const small = document.createElement("small");
    small.textContent = alert.created_at || alert.time || "-";

    content.append(
        heading,
        paragraph,
        riskDetails,
        small
    );

    article.append(indicator, content);

    return article;
}


function displayThreatAlerts(alerts) {
    const alertList = document.getElementById("alert-list");

    if (!alertList) return;

    alertList.replaceChildren();

    if (!Array.isArray(alerts) || alerts.length === 0) {
        const empty = document.createElement("p");
        empty.id = "empty-alerts";
        empty.className = "empty-state";
        empty.textContent = "No alerts yet.";

        alertList.appendChild(empty);
    } else {
        alerts.forEach(alert => {
            alertList.appendChild(createAlertCard(alert));
        });
    }

    setText("alert-counter", alerts.length + " Alerts");
}


async function refreshAlerts() {
    try {
        const response = await fetch("/api/alerts", {
            cache: "no-store"
        });

        if (!response.ok) {
            throw new Error("Alerts API unavailable");
        }

        const data = await response.json();

        if (data.status !== "success") {
            throw new Error("Unable to load alert history");
        }

        displayThreatAlerts(
            Array.isArray(data.alerts) ? data.alerts : []
        );

    } catch (error) {
        console.error("Alert history error:", error);
    }
}


// ==========================================
// WINDOWS MONITORING API
// ==========================================

async function refreshWindowsEvents() {
    try {
        const response = await fetch("/api/windows-events", {
            cache: "no-store"
        });

        const data = await response.json();

        if (!response.ok || data.status !== "success") {
            throw new Error(
                data.message || "Unable to read Windows events"
            );
        }

        const events = Array.isArray(data.events)
            ? data.events
            : [];


        setText("event-count", data.total ?? events.length);
        setText("monitor-status", "Monitoring Active");

        displayWindowsEvents(events);

        const oldError = document.getElementById("windows-error");

        if (oldError) {
            oldError.remove();
        }

    } catch (error) {
        console.error("Windows events error:", error);

        setText("monitor-status", "Monitoring Error");
        setText("event-count", "--");

        const table = document.getElementById("event-table");

        if (table) {
            const row = document.createElement("tr");
            const cell = document.createElement("td");

            cell.colSpan = 6;
            cell.className = "empty-state";
            cell.textContent = "Unable to retrieve Windows events.";

            row.appendChild(cell);
            table.replaceChildren(row);
        }

        const alertList = document.getElementById("alert-list");

        if (alertList) {
            let errorMessage = document.getElementById("windows-error");

            if (!errorMessage) {
                errorMessage = document.createElement("p");
                errorMessage.id = "windows-error";
                alertList.appendChild(errorMessage);
            }

            errorMessage.textContent =
                "Windows monitoring error: " + error.message;
        }
    }
}


// ==========================================
// ANALYTICS CHART RENDERING
// ==========================================

function renderBarChart(containerId, items, labelKey, valueKey) {
    const container = document.getElementById(containerId);

    if (!container) return;

    container.replaceChildren();

    if (!Array.isArray(items) || items.length === 0) {
        const empty = document.createElement("p");

        empty.className = "empty-state";
        empty.textContent = "No recorded data available.";

        container.appendChild(empty);

        return;
    }

    const maxValue = Math.max(
        1,
        ...items.map(item => Number(item[valueKey]) || 0)
    );

    items.forEach(item => {
        const value = Number(item[valueKey]) || 0;

        const row = document.createElement("div");
        row.className = "bar-row";

        const heading = document.createElement("div");
        heading.className = "bar-heading";

        const label = document.createElement("span");
        label.textContent = String(item[labelKey] ?? "Unknown");

        const count = document.createElement("strong");
        count.textContent = String(value);

        heading.appendChild(label);
        heading.appendChild(count);

        const track = document.createElement("div");
        track.className = "bar-track";

        const fill = document.createElement("div");
        fill.className = "bar-fill";

        fill.style.width = Math.max(
            value > 0 ? 2 : 0,
            (value / maxValue) * 100
        ) + "%";

        track.appendChild(fill);

        row.appendChild(heading);
        row.appendChild(track);

        container.appendChild(row);
    });
}


// ==========================================
// DAILY TREND CHART
// ==========================================

function renderTrendChart(items) {
    const container = document.getElementById("trends-chart");

    if (!container) return;

    container.replaceChildren();

    if (!Array.isArray(items) || items.length === 0) {
        const empty = document.createElement("p");

        empty.className = "empty-state";
        empty.textContent = "No daily trend data available.";

        container.appendChild(empty);

        return;
    }

    const recentItems = items.slice(-30);

    const maxValue = Math.max(
        1,
        ...recentItems.map(item => Number(item.count) || 0)
    );

    recentItems.forEach(item => {
        const value = Number(item.count) || 0;

        const column = document.createElement("div");
        column.className = "trend-column";

        const count = document.createElement("strong");
        count.textContent = String(value);

        const track = document.createElement("div");
        track.className = "trend-bar-track";

        const fill = document.createElement("div");
        fill.className = "trend-bar-fill";

        fill.style.height = Math.max(
            value > 0 ? 3 : 0,
            (value / maxValue) * 100
        ) + "%";

        track.appendChild(fill);

        const date = document.createElement("small");

        date.textContent = String(item.date || "").slice(5);

        column.appendChild(count);
        column.appendChild(track);
        column.appendChild(date);

        container.appendChild(column);
    });
}


// ==========================================
// ANALYTICS API
// ==========================================

async function refreshAnalytics() {
    try {
        const response = await fetch("/api/analytics", {
            cache: "no-store"
        });

        if (!response.ok) {
            throw new Error("Analytics API unavailable");
        }

        const data = await response.json();

        if (data.status !== "success") {
            throw new Error(
                data.message || "Unable to load analytics"
            );
        }

        const analytics = data.analytics || {};
        const severity = analytics.severity || {};
        const risk = analytics.risk_analytics || {};
        const distribution = risk.risk_distribution || {};

        const total = Number(analytics.total_alerts) || 0;

        const critical = Number(severity.Critical) || 0;
        const high = Number(severity.High) || 0;
        const medium = Number(severity.Medium) || 0;
        const low = Number(severity.Low) || 0;

        const sources = Array.isArray(analytics.top_sources)
            ? analytics.top_sources
            : [];

        const trends = Array.isArray(analytics.daily_trends)
            ? analytics.daily_trends
            : [];

        // Existing analytics cards
        setText("analytics-total", total);
        setText("analytics-critical", critical);
        setText("analytics-high", high);
        setText("analytics-sources", sources.length);

        // Dashboard severity counters
        setText("critical-count", critical);
        setText("high-count", high);
        setText("medium-count", medium);
        setText("low-count", low);

        // Risk score analytics
        const averageScore =
            Number(risk.average_risk_score) || 0;

        setText(
            "average-risk-score",
            averageScore.toFixed(1)
        );

        setText(
            "scored-alerts",
            Number(risk.scored_alerts) || 0
        );

        setText(
            "risk-critical-count",
            Number(distribution.Critical) || 0
        );

        setText(
            "risk-high-count",
            Number(distribution.High) || 0
        );

        setText(
            "risk-medium-count",
            Number(distribution.Medium) || 0
        );

        setText(
            "risk-low-count",
            Number(distribution.Low) || 0
        );

        // Severity chart
        renderBarChart(
            "severity-chart",
            [
                { severity: "Critical", count: critical },
                { severity: "High", count: high },
                { severity: "Medium", count: medium },
                { severity: "Low", count: low }
            ],
            "severity",
            "count"
        );

        // Sources chart
        renderBarChart(
            "sources-chart",
            sources,
            "source",
            "count"
        );

        // Historical trends
        renderTrendChart(trends);

        setText("analytics-status", "Analytics Updated");

    } catch (error) {
        console.error("Analytics error:", error);

        setText("analytics-status", "Analytics Unavailable");
    }
}


// ==========================================
// TEST ALERT
// ==========================================

async function sendTestAlert() {
    try {
        const response = await fetch("/api/test-alert", {
            method: "POST"
        });

        if (!response.ok) {
            throw new Error("Test alert request failed");
        }

        await response.json();

        await Promise.all([
            refreshStatus(),
            refreshAnalytics(),
            refreshAlerts()
        ]);

        alert("Test security alert generated successfully.");

    } catch (error) {
        console.error("Test alert error:", error);

        alert("Unable to generate test alert. Check the server.");
    }
}


// ==========================================
// DASHBOARD REFRESH
// ==========================================

async function refreshDashboard() {
    await Promise.all([
        refreshStatus(),
        refreshWindowsEvents(),
        refreshAnalytics(),
        refreshAlerts()
    ]);
}


// ==========================================
// INITIALIZATION
// ==========================================

document.addEventListener("DOMContentLoaded", () => {

    initializeNavigation();

    refreshDashboard();

    setInterval(refreshStatus, REFRESH_INTERVAL);

    setInterval(refreshWindowsEvents, REFRESH_INTERVAL);
    setInterval(refreshAlerts, REFRESH_INTERVAL);

    setInterval(refreshAnalytics, ANALYTICS_REFRESH_INTERVAL);

    refreshMLPrediction();
    setInterval(refreshMLPrediction, ML_REFRESH_INTERVAL);

});
