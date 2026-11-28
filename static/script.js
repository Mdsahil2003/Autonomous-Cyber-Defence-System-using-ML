const payloadInput = document.getElementById("payloadInput");
const responseOutput = document.getElementById("responseOutput");
const statusLabel = document.getElementById("status");
const loadSampleButton = document.getElementById("loadSample");
const loadLabelSampleButton = document.getElementById("loadLabelSample");
const labelSelect = document.getElementById("labelSelect");
const sendButton = document.getElementById("sendRequest");
const clearButton = document.getElementById("clearPayload");
const formatButton = document.getElementById("formatPayload");
const copyButton = document.getElementById("copyResponse");
const payloadFile = document.getElementById("payloadFile");
const predictionLabel = document.getElementById("predictionLabel");
const predictionSeverity = document.getElementById("predictionSeverity");
const predictionConfidence = document.getElementById("predictionConfidence");
const predictionResponse = document.getElementById("predictionResponse");
const predictionExplanation = document.getElementById("predictionExplanation");
const responseArea = document.getElementById("responseArea");
const certaintyLabel = document.getElementById("certaintyLabel");
const runnerUpPred = document.getElementById("runnerUpPred");
const modelVersion = document.getElementById("modelVersion");
const modelInfoPanel = document.getElementById("modelInfoPanel");
const modelInfoContent = document.getElementById("modelInfoContent");
const modelInfoStatus = document.getElementById("modelInfoStatus");
const retrainModelButton = document.getElementById("retrainModelButton");
const aiEngineCard = document.getElementById("aiEngineCard");
const probabilityBreakdown = document.getElementById("probabilityBreakdown");
const actionLog = document.getElementById("actionLog");
const threatFeed = document.getElementById("threatFeed");
const incidentsBody = document.getElementById("incidentsBody");
const alertStack = document.getElementById("alertStack");
const currentTime = document.getElementById("currentTime");
const lastSync = document.getElementById("lastSync");
const globalSensors = document.getElementById("globalSensors");
const activeCampaigns = document.getElementById("activeCampaigns");
const mlDetections = document.getElementById("mlDetections");
const meanResponse = document.getElementById("meanResponse");
const aiEngineStatus = document.getElementById("aiEngineStatus");
const firewallStatus = document.getElementById("firewallStatus");
const totalThreats = document.getElementById("totalThreats");
const criticalAlerts = document.getElementById("criticalAlerts");
const bytesMonitored = document.getElementById("bytesMonitored");
const activeConnections = document.getElementById("activeConnections");
const replayStart = document.getElementById("replayStart");
const replayStop = document.getElementById("replayStop");
const replayStatus = document.getElementById("replayStatus");
const incidentsPrev = document.getElementById("incidentsPrev");
const incidentsNext = document.getElementById("incidentsNext");

let lastEventId = null;
let incidentOffset = 0;
const incidentLimit = 100;
let currentCaseIndex = 0;

const chartConfig = {
  color: "#9db2c6",
  grid: "rgba(255,255,255,0.06)",
};

const ATTACK_TOOLTIPS = {
  DoS: "Denial of Service: floods server with requests",
  Probe: "Network Scan: probing for vulnerabilities",
  R2L: "Remote to Local: unauthorized remote access",
  U2R: "User to Root: privilege escalation attempt",
  normal: "Benign traffic: no threat detected",
};

const ATTACK_COLORS = {
  DoS: "#ff4444",
  Probe: "#ff8c00",
  R2L: "#ffd700",
  U2R: "#b44fff",
  normal: "#00e676",
};

const SEVERITY_COLORS = {
  Critical: "#ff4444",
  High: "#ff8c00",
  Medium: "#ffd700",
  Safe: "#00e676",
};

const CLASS_LIST = ["DoS", "Probe", "R2L", "U2R", "normal"];

const CONFIDENCE_LABELS = [
  [0.99, "Definitive"],
  [0.9, "High"],
  [0.75, "Moderate"],
  [0.6, "Low"],
];

const CERTAINTY_COLORS = {
  Definitive: "#00e676",
  High: "#00e5ff",
  Moderate: "#ffd700",
  Low: "#ff8c00",
};

const charts = {
  trend: null,
  attack: null,
  severity: null,
  traffic: null,
  incident: null,
};

const ALERT_ICONS = {
  Critical: "🚨",
  High: "⚠️",
  Medium: "🔔",
  Safe: "✅",
};

const ACTION_MAP = {
  DoS: "IP Blocked + Alert Sent",
  Probe: "Traffic Monitored",
  R2L: "Credentials Audited",
  U2R: "Host Isolated",
  normal: "No Action",
};

const STATUS_CYCLE = ["Open", "Investigating", "Resolved"];
const STATUS_COLORS = {
  Open: { bg: "rgba(255,68,68,0.15)", color: "#ff4444", border: "#ff4444" },
  Investigating: {
    bg: "rgba(255,215,0,0.15)",
    color: "#ffd700",
    border: "#ffd700",
  },
  Resolved: { bg: "rgba(0,230,118,0.15)", color: "#00e676", border: "#00e676" },
};

const MAX_ALERTS = 20;
const MAX_MONITORING_ROWS = 50;
const MAX_INCIDENTS = 100;

let monitoringRowCount = 0;
let incidentRowCount = 0;

const updateMonitoringCount = () => {
  monitoringRowCount += 1;
  const el = document.getElementById("monitoringCount");
  if (el) el.textContent = `${monitoringRowCount} events`;
};

const updateIncidentCount = () => {
  incidentRowCount += 1;
  const el = document.getElementById("incidentsCount");
  if (el) el.textContent = `${incidentRowCount} incidents`;
};

const FEATURE_ORDER = [
  "duration",
  "protocol_type",
  "service",
  "flag",
  "src_bytes",
  "dst_bytes",
  "land",
  "wrong_fragment",
  "urgent",
  "hot",
  "num_failed_logins",
  "logged_in",
  "num_compromised",
  "root_shell",
  "su_attempted",
  "num_root",
  "num_file_creations",
  "num_shells",
  "num_access_files",
  "num_outbound_cmds",
  "is_host_login",
  "is_guest_login",
  "count",
  "srv_count",
  "serror_rate",
  "srv_serror_rate",
  "rerror_rate",
  "srv_rerror_rate",
  "same_srv_rate",
  "diff_srv_rate",
  "srv_diff_host_rate",
  "dst_host_count",
  "dst_host_srv_count",
  "dst_host_same_srv_rate",
  "dst_host_diff_srv_rate",
  "dst_host_same_src_port_rate",
  "dst_host_srv_diff_host_rate",
  "dst_host_serror_rate",
  "dst_host_srv_serror_rate",
  "dst_host_rerror_rate",
  "dst_host_srv_rerror_rate",
];

const loadSample = async (label) => {
  const labelName = label || "normal";
  setStatus(`Loading verified ${labelName} sample...`, "info");
  try {
    const response = await fetchJson(`/api/testcases/${labelName}/${currentCaseIndex}`);
    const rawSample = response.sample || {};
    payloadInput.value = formatJson(rawSample);
    setStatus(
      `✓ ${labelName} case ${currentCaseIndex + 1}: verified @ ${
        response.verification?.confidence_pct ?? "--"
      }% | ${response.decoded?.protocol ?? "--"}/${response.decoded?.service ?? "--"}/${
        response.decoded?.flag ?? "--"}`,
      "success"
    );
    return;
  } catch (error) {
    setStatus(`Cannot reach testcases API: ${error.message}`, "error");
  }

  const fallback = await fetchJson(`/api/sample/${labelName}`);
  const rawSample = fallback.sample || {};
  payloadInput.value = formatJson(rawSample);
  setStatus(`Loaded ${labelName} (fallback).`, "success");
};

const nextSample = () => {
  currentCaseIndex = (currentCaseIndex + 1) % 3;
  const labelName = labelSelect?.value?.trim() || "normal";
  loadSample(labelName);
};

const setStatus = (message, tone = "") => {
  statusLabel.textContent = message;
  statusLabel.dataset.tone = tone;
};

const cleanPayload = (obj) =>
  Object.fromEntries(Object.entries(obj).filter(([key]) => !key.endsWith("_str")));

const orderPayload = (obj) => {
  const cleaned = cleanPayload(obj);
  const ordered = {};
  FEATURE_ORDER.forEach((key) => {
    if (key in cleaned) ordered[key] = cleaned[key];
  });
  return ordered;
};
const renderOutput = (content, tone = "") => {
  responseOutput.textContent = content;
  responseOutput.dataset.tone = tone;
};
  payloadInput.value = formatJson(orderPayload(rawSample));
const formatJson = (data) => JSON.stringify(data, null, 2);

const formatCompact = (value) => Number(value || 0).toLocaleString();

const formatBytes = (value) => {
  const bytes = Number(value || 0);
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
};

const formatTimestamp = (value) => {
  if (!value) return "--";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "--" : date.toLocaleTimeString();
};

const getConfidenceLabel = (confidence) => {
  for (const [threshold, label] of CONFIDENCE_LABELS) {
    if (confidence >= threshold) return label;
  }
  return "Uncertain — manual review recommended";
};

const getTop2 = (data) => {
  if (Array.isArray(data.top2_predictions) && data.top2_predictions.length) {
    return data.top2_predictions;
  }

  const proba = data.all_probabilities || buildProbabilities(data) || {};
  return Object.entries(proba)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 2)
    .map(([cls, confidence]) => ({ class: cls, confidence: Number(confidence) }));
};

const showModelInfo = async (event) => {
  if (event) {
    event.stopPropagation();
  }
  if (!modelInfoPanel || !modelInfoContent) return;

  const isVisible = modelInfoPanel.style.display === "block";
  modelInfoPanel.style.display = isVisible ? "none" : "block";
  if (isVisible) return;

  try {
    const response = await fetch("/api/model/info");
    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.error || "Unable to load model info");
    }

    const rows = Object.entries(data.sample_verification || {})
      .map(
        ([cls, row]) => `
          <div style="display:flex;justify-content:space-between;padding:4px 0;border-bottom:1px solid #1a2a3a;">
            <span style="color:${ATTACK_COLORS[cls] || '#00e5ff'}">${cls}</span>
            <span>${row.correct ? "✓" : "✗"} ${(Number(row.confidence || 0) * 100).toFixed(0)}%</span>
          </div>`
      )
      .join("");

    modelInfoContent.innerHTML = `
      <div style="font-size:12px;color:#8899aa;margin-bottom:8px;">
        ${data.model_type || "Ensemble"} | ${data.samples_correct || "--"} classes OK
      </div>
      ${rows}
      <div style="margin-top:8px;font-size:11px;color:${data.status === 'healthy' ? '#00e676' : '#ff4444'};">
        Status: ${(data.status || 'unknown').toUpperCase()}
      </div>`;
    if (modelInfoStatus) {
      modelInfoStatus.textContent = "Loaded model health.";
    }
  } catch (error) {
    modelInfoContent.textContent = error.message;
    if (modelInfoStatus) {
      modelInfoStatus.textContent = "Unable to fetch model health.";
    }
  }
};

const triggerModelRetrain = async (event) => {
  if (event) {
    event.stopPropagation();
  }
  if (!modelInfoStatus) return;
  try {
    const response = await fetch("/api/retrain", { method: "POST" });
    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.error || data.message || "Retrain request failed");
    }
    modelInfoStatus.textContent = "Retraining started in background.";
  } catch (error) {
    modelInfoStatus.textContent = error.message;
  }
};

if (aiEngineCard) {
  aiEngineCard.addEventListener("click", showModelInfo);
}

if (retrainModelButton) {
  retrainModelButton.addEventListener("click", triggerModelRetrain);
}

const fetchJson = async (url, options) => {
  const response = await fetch(url, options);
  const data = await response.json();
  if (!response.ok) {
    const message = data.error || "Request failed";
    throw new Error(message);
  }
  return data;
};

const updateClock = () => {
  const now = new Date();
  currentTime.textContent = now.toLocaleTimeString();
  lastSync.textContent = now.toLocaleTimeString();
};

setInterval(updateClock, 1000);
updateClock();

const updatePredictionPanel = (data) => {
  predictionLabel.textContent = data.prediction || data.attack_type || "Unknown";
  predictionSeverity.textContent = data.severity || "--";
  if (typeof data.confidence === "number") {
    predictionConfidence.textContent = `${(data.confidence * 100).toFixed(1)}%`;
  } else if (typeof data.confidence_pct === "number") {
    predictionConfidence.textContent = `${data.confidence_pct}%`;
  } else {
    predictionConfidence.textContent = "--";
  }
  predictionResponse.textContent = data.recommended_action || "--";
  predictionExplanation.textContent = data.explanation || "--";

  if (responseArea) {
    responseArea.innerHTML = "";
    const actions = data.auto_response_actions || [];
    actions.forEach((action, idx) => {
      setTimeout(() => {
        const line = document.createElement("div");
        const borderColor = action.includes("BLOCKED")
          ? "#ff4444"
          : action.includes("ALERT")
          ? "#ff8c00"
          : action.includes("CLEARED")
          ? "#00e676"
          : action.includes("ISOLATED")
          ? "#b44fff"
          : "#00e5ff";
        line.style.cssText = `
          padding: 6px 10px;
          margin: 4px 0;
          border-radius: 4px;
          font-size: 12px;
          font-family: Consolas, Courier New, monospace;
          animation: fadeIn 0.3s ease;
          border-left: 3px solid ${borderColor};
          background: rgba(0, 0, 0, 0.3);
          color: #ccd6e0;
        `;
        line.textContent = action;
        responseArea.appendChild(line);
        responseArea.scrollTop = responseArea.scrollHeight;
      }, idx * 300);
    });
  }

  if (certaintyLabel) {
    const confidenceLabel = data.confidence_label || getConfidenceLabel(Number(data.confidence || 0));
    certaintyLabel.textContent = `Certainty: ${confidenceLabel}`;
    certaintyLabel.style.color = CERTAINTY_COLORS[confidenceLabel] || "#aabbcc";
  }

  if (runnerUpPred) {
    const top2 = getTop2(data);
    const runnerUp = top2[1];
    if (runnerUp && Number(runnerUp.confidence) > 0.01) {
      runnerUpPred.textContent = `Runner-up: ${runnerUp.class} (${(Number(runnerUp.confidence) * 100).toFixed(1)}%)`;
      runnerUpPred.style.display = "block";
    } else {
      runnerUpPred.style.display = "none";
    }
  }

  if (modelVersion) {
    modelVersion.textContent = data.model_type || data.model_version || "AI Engine v5.0 (Ensemble)";
  }

  const probabilities = buildProbabilities(data);
  if (probabilities) {
    showProbabilities(probabilities);
  }

  predictionSeverity.className = "chip";
  if (data.severity === "Critical") predictionSeverity.classList.add("tag", "critical");
  if (data.severity === "High") predictionSeverity.classList.add("tag", "warning");
const cycleStatus = (badge, initialize = false) => {
  let idx = Number(badge.dataset.status || 0);
  if (!initialize) idx = (idx + 1) % STATUS_CYCLE.length;
  badge.dataset.status = idx;
  const status = STATUS_CYCLE[idx];
  const style = STATUS_COLORS[status];
  badge.textContent = status;
  badge.style.background = style.bg;
  badge.style.color = style.color;
  badge.style.borderColor = style.border;
};

const buildProbabilities = (data) => {
  if (data.all_probabilities) return data.all_probabilities;
  if (!data.prediction) return null;
  const probs = {};
  CLASS_LIST.forEach((cls) => {
    probs[cls] = cls === data.prediction ? Number(data.confidence || 1) : 0;
  });
  return probs;
};

const showProbabilities = (allProbs) => {
  if (!probabilityBreakdown) return;
  const entries = Object.entries(allProbs).sort((a, b) => b[1] - a[1]);
  probabilityBreakdown.innerHTML = entries
    .map(([cls, prob]) => {
      const pct = (prob * 100).toFixed(1);
      const color = ATTACK_COLORS[cls] || "#00e5ff";
      return `
        <div style="margin: 6px 0;">
          <div style="display: flex; justify-content: space-between; font-size: 12px; margin-bottom: 3px;">
            <span style="color: ${color}; font-weight: 600">${cls}</span>
            <span style="color: #aabbcc">${pct}%</span>
          </div>
          <div style="height: 6px; background: #1a2a3a; border-radius: 3px; overflow: hidden;">
            <div style="height: 100%; width: ${pct}%; background: ${color}; border-radius: 3px; transition: width 0.6s ease;"></div>
          </div>
        </div>`;
    })
    .join("");
};
  if (data.severity === "Medium") predictionSeverity.classList.add("tag", "monitoring");
  if (data.severity === "Safe") predictionSeverity.classList.add("tag", "safe");
};

const addMonitoringRow = (data, payload) => {
  const now = new Date().toLocaleTimeString();
  const protocols = ["icmp", "tcp", "udp"];
  const protocol = protocols[payload.protocol_type] || payload.protocol_type;
  const attackTooltip = ATTACK_TOOLTIPS[data.prediction] || "Unknown threat type";
  const row = document.createElement("div");
  row.className = "feed-row";
  const severityClass =
    data.severity === "Critical"
      ? "critical"
      : data.severity === "High"
      ? "warning"
      : data.severity === "Medium"
      ? "monitoring"
      : "safe";
  row.innerHTML = `
    <span>192.168.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}</span>
    <span>10.0.0.${Math.floor(Math.random() * 50)}</span>
    <span>${protocol}</span>
    <span title="${attackTooltip}" style="color: ${ATTACK_COLORS[data.prediction] || "#9db2c6"}">${data.prediction}</span>
    <span class="tag ${severityClass} severity-pill">${data.severity}</span>
    <span>${now}</span>
    <span>Investigating</span>
  `;
  threatFeed.prepend(row);
  updateMonitoringCount();

  const rows = threatFeed.querySelectorAll(".feed-row");
  if (rows.length > MAX_MONITORING_ROWS) {
    rows[rows.length - 1].remove();
  }

  const wrapper = document.querySelector(".monitoring-table-wrapper");
  if (wrapper) wrapper.scrollTop = 0;
  setTimeout(() => {
    const statusCell = row.querySelector("span:last-child");
    if (statusCell) statusCell.textContent = "Resolved";
  }, 10000);
};

const addIncident = (data) => {
  const now = new Date().toLocaleTimeString();
  const row = document.createElement("div");
  row.className = "table-row";
  const severityClass = data.severity === "Critical" ? "critical" : "warning";
  row.innerHTML = `
    <span style="color: ${ATTACK_COLORS[data.prediction] || "#9db2c6"}">${data.prediction} Attack</span>
    <span>${now}</span>
    <span class="tag ${severityClass}">${data.severity}</span>
    <span>Auto-logged</span>
    <span class="tag status-open">Open</span>
  `;
  const statusPill = row.querySelector(".tag.status-open");
  if (statusPill) {
    statusPill.addEventListener("click", () => {
      const next =
        statusPill.textContent === "Open"
          ? "Investigating"
          : statusPill.textContent === "Investigating"
          ? "Resolved"
          : "Open";
      statusPill.textContent = next;
      statusPill.classList.remove("status-open", "status-investigating", "status-resolved");
      if (next === "Open") statusPill.classList.add("status-open");
      if (next === "Investigating") statusPill.classList.add("status-investigating");
      if (next === "Resolved") statusPill.classList.add("status-resolved");
    });
  }
  incidentsBody.prepend(row);
  updateIncidentCount();
  const rows = incidentsBody.querySelectorAll(".table-row");
  if (rows.length > MAX_INCIDENTS) rows[rows.length - 1].remove();
};

const showLiveAlert = (data) => {
  const now = new Date().toLocaleTimeString();
  const alert = document.createElement("div");
  alert.className = `alert ${data.severity === "Critical" ? "critical" : "warning"}`;
  alert.innerHTML = `
    <strong>${data.severity} — ${data.prediction}</strong>
    <span>${now}</span>
    <span>${data.recommended_action}</span>
  `;
  alertStack.prepend(alert);
};

const chartData = {
  threatValues: Array(8).fill(0),
  attackCounts: {},
  severityCounts: {},
  protocolCounts: {},
  incidentValues: Array(8).fill(0),
};

const updateChartLegend = (chart, counts, colors) => {
  if (!chart) return;
  const entries = Object.entries(counts);
  chart.data.labels = entries.map(([label, count]) => `${label} (${count})`);
  chart.data.datasets[0].backgroundColor = entries.map(
    ([label]) => colors[label] || "#9db2c6"
  );
  chart.update("none");
};

const pushToCharts = (data, payload) => {
  chartData.threatValues.shift();
  chartData.threatValues.push(data.prediction === "normal" ? 0 : 1);
  if (charts.trend) {
    charts.trend.data.datasets[0].data = [...chartData.threatValues];
    charts.trend.update("none");
  }

  chartData.incidentValues.shift();
  chartData.incidentValues.push(data.prediction === "normal" ? 0 : 1);
  if (charts.incident) {
    charts.incident.data.datasets[0].data = [...chartData.incidentValues];
    charts.incident.update("none");
  }

  chartData.attackCounts[data.prediction] =
    (chartData.attackCounts[data.prediction] || 0) + 1;
  if (charts.attack) {
    charts.attack.data.datasets[0].data = Object.values(chartData.attackCounts);
    updateChartLegend(charts.attack, chartData.attackCounts, ATTACK_COLORS);
  }

  chartData.severityCounts[data.severity] =
    (chartData.severityCounts[data.severity] || 0) + 1;
  if (charts.severity) {
    charts.severity.data.datasets[0].data = Object.values(chartData.severityCounts);
    updateChartLegend(charts.severity, chartData.severityCounts, SEVERITY_COLORS);
  }

  const protocols = ["icmp", "tcp", "udp"];
  const protocol = protocols[payload.protocol_type] || payload.protocol_type;
  chartData.protocolCounts[protocol] = (chartData.protocolCounts[protocol] || 0) + 1;
  if (charts.traffic) {
    charts.traffic.data.labels = Object.keys(chartData.protocolCounts);
    charts.traffic.data.datasets[0].data = Object.values(chartData.protocolCounts);
    charts.traffic.update("none");
  }
};

const updateSummary = async () => {
  const summary = await fetchJson("/api/summary");
  totalThreats.textContent = summary.total_threats.toLocaleString();
  criticalAlerts.textContent = summary.critical_alerts.toLocaleString();
  bytesMonitored.textContent = formatBytes(summary.bytes_monitored || 0);
  activeConnections.textContent = summary.active_connections.toLocaleString();
};

const updateMetrics = async () => {
  try {
    const metrics = await fetchJson("/metrics");
    if (globalSensors) globalSensors.textContent = metrics.global_sensors ?? "--";
    if (activeCampaigns) {
      activeCampaigns.textContent = formatCompact(metrics.active_campaigns ?? "--");
      if (Number(metrics.active_campaigns) > 0) {
        activeCampaigns.classList.add("active-campaigns");
      } else {
        activeCampaigns.classList.remove("active-campaigns");
      }
    }
    if (mlDetections) mlDetections.textContent = metrics.ml_detections_hr ?? "--";
    if (meanResponse) meanResponse.textContent = metrics.mean_response_time ?? "--";
  } catch (error) {
    setStatus("Metrics unavailable.", "error");
  }
};

const updateHealth = async () => {
  try {
    const health = await fetchJson("/health");
    if (aiEngineStatus) aiEngineStatus.textContent = health.ai_engine || "--";
    if (firewallStatus) firewallStatus.textContent = health.firewall || "--";
  } catch (error) {
    setStatus("Health check failed.", "error");
  }
};

const renderEvents = async () => {
  const events = await fetchJson("/api/events?limit=12");
  threatFeed.innerHTML = "";
  if (!events.length) {
    threatFeed.innerHTML = "<div class='feed-row'>No events yet</div>";
    return;
  }
  lastEventId = events[0].id;
  events.forEach((event) => {
    const row = document.createElement("div");
    row.className = "feed-row";
    const attackColor = ATTACK_COLORS[event.attack_type] || "#9db2c6";
    row.innerHTML = `
      <span>${event.source_ip || "--"}</span>
      <span>${event.destination_ip || "--"}</span>
      <span>${event.protocol || "--"}</span>
      <span style="color: ${attackColor}">${event.attack_type}</span>
      <span class="tag ${event.severity === "Critical" ? "critical" : event.severity === "High" ? "warning" : event.severity === "Medium" ? "monitoring" : "safe"}">${event.severity}</span>
      <span>${formatTimestamp(event.timestamp)}</span>
      <span>${event.status}</span>
    `;
    threatFeed.appendChild(row);
  });
};

const renderIncidents = async () => {
  const incidents = await fetchJson(`/api/incidents?limit=${incidentLimit}&offset=${incidentOffset}`);
  incidentsBody.innerHTML = "";
  if (!incidents.length) {
    incidentsBody.innerHTML =
      "<div class='table-row'><span style='color:#334455'>🛡️ No incidents detected — system is secure</span></div>";
    return;
  }
  incidents.forEach((incident) => {
    const row = document.createElement("div");
    row.className = "table-row";
    const attackColor = ATTACK_COLORS[incident.attack_type] || "#9db2c6";
    const statusClass =
      incident.status === "Resolved"
        ? "status-resolved"
        : incident.status === "Investigating"
        ? "status-investigating"
        : "status-open";
    row.innerHTML = `
      <span style="color: ${attackColor}">${incident.attack_type}</span>
      <span>${formatTimestamp(incident.timestamp)}</span>
      <span class="tag ${incident.severity === "Critical" ? "critical" : incident.severity === "High" ? "warning" : "monitoring"}">${incident.severity}</span>
      <span>${incident.action_taken}</span>
      <span class="tag ${statusClass}">${incident.status}</span>
    `;
    incidentsBody.appendChild(row);
  });
};

const renderAlerts = async () => {
  const alerts = await fetchJson("/api/alerts?limit=8");
  alertStack.innerHTML = "";
  if (!alerts.length) {
    alertStack.innerHTML =
      "<div class='no-alerts' style='color:#334455;text-align:center;padding:24px'>✅ No active alerts — all clear</div>";
    return;
  }
  alerts.forEach((alert) => {
    if (alert.dismissed) return;
    const card = document.createElement("div");
    card.className = `alert ${alert.severity === "Critical" ? "critical" : alert.severity === "High" ? "warning" : "info"}`;
    card.innerHTML = `
      <strong>${alert.message}</strong>
      <span>${formatTimestamp(alert.timestamp)}</span>
      <button class="dismiss" data-id="${alert.id}">Dismiss</button>
    `;
    alertStack.appendChild(card);
  });

  alertStack.querySelectorAll(".dismiss").forEach((button) => {
    button.addEventListener("click", async () => {
      await fetchJson(`/api/alerts/${button.dataset.id}/dismiss`, { method: "POST" });
      renderAlerts();
      updateSummary();
    });
  });
};

const renderActions = async () => {
  const actions = await fetchJson("/api/actions?limit=5");
  if (!actions.length) {
    actionLog.textContent = "Automated responses will appear here.";
    return;
  }
  actionLog.textContent = actions
    .map((action) => `• ${formatTimestamp(action.timestamp)} — ${action.action}`)
    .join("\n");
};

const updateReplayStatus = async () => {
  const status = await fetchJson("/api/replay/status");
  replayStatus.textContent = status.running ? "Replay: On" : "Replay: Off";
};

const appendActionLog = (message) => {
  if (!actionLog) return;
  if (actionLog.textContent.includes("Automated responses")) {
    actionLog.textContent = "";
  }
  actionLog.textContent = `${message}\n${actionLog.textContent}`.trim();
};

const refreshAll = async () => {
  await Promise.all([
    updateSummary(),
    renderEvents(),
    renderIncidents(),
    renderAlerts(),
    renderActions(),
    updateReplayStatus(),
  ]);
};

const updateCharts = async () => {
  const analytics = await fetchJson("/api/analytics");
  const trend = analytics.threat_trend || [];
  const incidentTrend = analytics.incident_trend || [];

  const updateChart = (chart, data, labels) => {
    if (!chart) return;
    chart.data.labels = labels;
    chart.data.datasets[0].data = data;
    chart.update("none");
  };

  if (charts.trend) {
    updateChart(charts.trend, trend, trend.map((_, idx) => `T-${trend.length - idx}`));
  }

  if (charts.incident) {
    updateChart(charts.incident, incidentTrend, incidentTrend.map((_, idx) => `T-${incidentTrend.length - idx}`));
  }

  if (charts.attack) {
    const counts = analytics.attack_distribution || {};
    charts.attack.data.datasets[0].data = Object.values(counts);
    updateChartLegend(charts.attack, counts, ATTACK_COLORS);
  }

  if (charts.severity) {
    const counts = analytics.severity_distribution || {};
    charts.severity.data.datasets[0].data = Object.values(counts);
    updateChartLegend(charts.severity, counts, SEVERITY_COLORS);
  }

  if (charts.traffic) {
    charts.traffic.data.labels = Object.keys(analytics.protocol_distribution || {});
    charts.traffic.data.datasets[0].data = Object.values(analytics.protocol_distribution || {});
    charts.traffic.update("none");
  }
};

const createLineChart = (ctx, label) =>
  new Chart(ctx, {
    type: "line",
    data: {
      labels: [],
      datasets: [
        {
          label,
          data: [],
          borderColor: "#00f5ff",
          backgroundColor: "rgba(0,245,255,0.15)",
          fill: true,
          tension: 0.4,
        },
      ],
    },
    options: {
      plugins: { legend: { display: false } },
      scales: {
        x: { ticks: { color: chartConfig.color }, grid: { color: chartConfig.grid } },
        y: { ticks: { color: chartConfig.color }, grid: { color: chartConfig.grid } },
      },
    },
  });

const createDoughnutChart = (ctx, colors) =>
  new Chart(ctx, {
    type: "doughnut",
    data: {
      labels: [],
      datasets: [
        {
          data: [],
          backgroundColor: colors,
          borderWidth: 0,
        },
      ],
    },
    options: {
      plugins: { legend: { position: "bottom", labels: { color: chartConfig.color } } },
    },
  });

const createBarChart = (ctx) =>
  new Chart(ctx, {
    type: "bar",
    data: {
      labels: [],
      datasets: [
        {
          data: [],
          backgroundColor: "rgba(63,182,255,0.5)",
        },
      ],
    },
    options: {
      plugins: { legend: { display: false } },
      scales: {
        x: { ticks: { color: chartConfig.color }, grid: { color: chartConfig.grid } },
        y: { ticks: { color: chartConfig.color }, grid: { color: chartConfig.grid } },
      },
    },
  });

const trendChart = document.getElementById("trendChart");
const attackChart = document.getElementById("attackChart");
const trafficChart = document.getElementById("trafficChart");
const incidentChart = document.getElementById("incidentChart");
const severityChart = document.getElementById("severityChart");

charts.trend = trendChart ? createLineChart(trendChart, "Threats") : null;
charts.incident = incidentChart ? createLineChart(incidentChart, "Incidents") : null;
charts.attack = attackChart
  ? createDoughnutChart(attackChart, ["#ff4444", "#ff8c00", "#ffd700", "#b44fff", "#00e676"])
  : null;
charts.severity = severityChart
  ? createDoughnutChart(severityChart, ["#ff4444", "#ff8c00", "#ffd700", "#00e676"])
  : null;
charts.traffic = trafficChart ? createBarChart(trafficChart) : null;


loadSampleButton.addEventListener("click", async () => {
  setStatus("Loading sample payload...", "info");
  try {
    const label = labelSelect?.value?.trim() || "normal";
    await loadSample(label);
  } catch (error) {
    setStatus(error.message, "error");
  }
});

loadLabelSampleButton.addEventListener("click", async () => {
  if (!labelSelect || !labelSelect.value) {
    setStatus("Select a label first.", "error");
    return;
  }
  setStatus("Loading labeled sample...", "info");
  try {
    const label = labelSelect.value.trim();
    await loadSample(label);
  } catch (error) {
    setStatus(error.message, "error");
  }
});

if (labelSelect) {
  labelSelect.addEventListener("change", () => {
    currentCaseIndex = 0;
  });
}

formatButton.addEventListener("click", () => {
  try {
    const parsed = JSON.parse(payloadInput.value);
    payloadInput.value = formatJson(orderPayload(parsed));
    setStatus("Payload formatted.", "success");
  } catch (error) {
    setStatus("Invalid JSON. Cannot format.", "error");
  }
});

sendButton.addEventListener("click", async () => {
  setStatus("Sending request...", "info");
  renderOutput("Working...", "info");
  sendButton.classList.add("loading");

  try {
    if (!payloadInput.value || payloadInput.value.trim() === "") {
      throw new Error("Payload is empty. Load a sample or paste JSON.");
    }
    const payload = orderPayload(JSON.parse(payloadInput.value));
    const missing = FEATURE_ORDER.filter((feature) => !(feature in payload));
    if (missing.length > 0) {
      throw new Error(`Missing fields: ${missing.join(", ")}`);
    }
    const data = await fetchJson("/predict", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify(payload),
    });
    renderOutput(formatJson(data), "success");
    updatePredictionPanel(data);
    addMonitoringRow(data, payload);
    pushToCharts(data, payload);
    if (data.prediction && data.prediction !== "normal") {
      addIncident(data);
      showLiveAlert(data);
      flashPageTitle(data.prediction);
    }
    await refreshAll();
    await updateCharts();
    setStatus("Prediction complete.", "success");
  } catch (error) {
    renderOutput(error.message, "error");
    setStatus("Prediction failed.", "error");
  } finally {
    sendButton.classList.remove("loading");
  }
});

clearButton.addEventListener("click", () => {
  payloadInput.value = "";
  renderOutput("Awaiting request...");
  setStatus("Cleared.");
});

copyButton.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(responseOutput.textContent);
    setStatus("Response copied.", "success");
  } catch (error) {
    setStatus("Copy failed.", "error");
  }
});

payloadFile.addEventListener("change", (event) => {
  const file = event.target.files[0];
  if (!file) {
    return;
  }
  const reader = new FileReader();
  reader.onload = () => {
    payloadInput.value = reader.result;
    setStatus("File loaded.", "success");
  };
  reader.onerror = () => {
    setStatus("Unable to read file.", "error");
  };
  reader.readAsText(file);
});

replayStart.addEventListener("click", async () => {
  await fetchJson("/api/replay/start", { method: "POST" });
  updateReplayStatus();
});

replayStop.addEventListener("click", async () => {
  await fetchJson("/api/replay/stop", { method: "POST" });
  updateReplayStatus();
});

if (incidentsPrev) {
  incidentsPrev.addEventListener("click", () => {
    incidentOffset = Math.max(0, incidentOffset - incidentLimit);
    renderIncidents();
  });
}

if (incidentsNext) {
  incidentsNext.addEventListener("click", () => {
    incidentOffset += incidentLimit;
    renderIncidents();
  });
}

const actionButtons = document.querySelectorAll(".action-btn");

actionButtons.forEach((button) => {
  button.addEventListener("click", async () => {
    animateResponseBtn(button);
    if (!lastEventId) {
      setStatus("No recent event selected.", "error");
      return;
    }
    const now = new Date().toLocaleTimeString();
    appendActionLog(`${now} — ${button.dataset.action}`);
    await fetchJson("/api/actions", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ action: button.dataset.action, event_id: lastEventId }),
    });
    renderActions();
  });
});

const clearAlertsButton = document.getElementById("clearAlerts");
const clearAllAlerts = () => {
  const container = document.getElementById("liveAlertsContainer") || alertStack;
  if (!container) return;
  container.innerHTML =
    '<p class="no-alerts" style="color: #334455; text-align: center; padding: 24px">✅ No active alerts — all clear</p>';
};
if (clearAlertsButton) {
  clearAlertsButton.addEventListener("click", clearAllAlerts);
}

const animateResponseBtn = (btn) => {
  if (!btn) return;
  btn.style.transform = "scale(0.95)";
  btn.style.opacity = "0.7";
  setTimeout(() => {
    btn.style.transform = "";
    btn.style.opacity = "";
  }, 150);
};

const flashPageTitle = (prediction) => {
  if (prediction === "normal") return;
  const original = "Autonomous Cyber Defense Platform";
  document.title = `⚠️ ALERT: ${prediction} Detected | ACD Platform`;
  setTimeout(() => {
    document.title = original;
  }, 5000);
};

const poll = async () => {
  await refreshAll();
  await updateCharts();
};

poll();
setInterval(poll, 4000);
updateHealth();
updateMetrics();
setInterval(updateMetrics, 10000);
