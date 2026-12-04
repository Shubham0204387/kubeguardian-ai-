// ============================================================
// KubeGuardian AI Dashboard JavaScript - Phase 7G
// ============================================================

const API_BASE = "/api";
let currentPage = "overview";
let charts = {};

// ============================================================
// LOGS STATE (Global)
// ============================================================
let logsState = {
    selectedPod: null,
    selectedNamespace: null,
    selectedContainer: null,
    lineCount: 100,
    autoRefresh: false,
    autoScroll: true,
    searchFilter: "",
    refreshInterval: null
};

// ============================================================
// GRAPH STATE (Global)
// ============================================================
let graphState = {
    simulation: null,
    svg: null,
    zoom: null,
    nodes: [],
    links: [],
    activeFilters: new Set(["Pod", "Node", "Service", "Deployment", "Namespace", "ConfigMap", "Secret", "ReplicaSet", "PersistentVolume", "PersistentVolumeClaim"]),
    searchTerm: "",
    selectedNode: null
};

// ============================================================
// SECURITY STATE (Global)
// ============================================================
let securityState = {
    activeTab: "overview",
    vulnerabilities: [],
    filteredVulns: [],
    images: [],
    kubescapeIssues: [],
    misconfigIssues: [],
    currentPage: 1,
    perPage: 25,
    severityFilter: "ALL",
    searchTerm: "",
    sortBy: "severity",
    sortOrder: "desc",
    selectedVuln: null
};

// ============================================================
// INCIDENTS STATE
// ============================================================
let incidentsState = {
    incidents: [],
    filtered: [],
    currentPage: 1,
    perPage: 15,
    severityFilter: "ALL",
    searchTerm: "",
    namespaceFilter: "",
    sortBy: "analyzed_at",
    sortOrder: "desc"
};

// ============================================================
// REPORTS STATE
// ============================================================
let reportsState = {
    timeRange: "7d",
    charts: {}
};

// ============================================================
// LIVE CLOCK
// ============================================================
function updateClock() {
    const now = new Date();
    const timeStr = now.toLocaleTimeString('en-US', { hour12: false });
    const el = document.getElementById("live-time");
    if (el) el.textContent = timeStr;
}
setInterval(updateClock, 1000);
updateClock();

// ============================================================
// NAVIGATION
// ============================================================
function navigateTo(page) {
    if (currentPage === "logs" && page !== "logs") {
        if (logsState.refreshInterval) {
            clearInterval(logsState.refreshInterval);
            logsState.refreshInterval = null;
            logsState.autoRefresh = false;
        }
    }

    if (currentPage === "graph" && page !== "graph") {
        if (graphState.simulation) {
            graphState.simulation.stop();
        }
    }

    currentPage = page;
    document.querySelectorAll('.nav-item').forEach(item => {
        item.classList.toggle('active', item.dataset.page === page);
    });
    loadPage(page);
}

// ============================================================
// PAGE LOADER
// ============================================================
async function loadPage(page) {
    const content = document.getElementById("page-content");
    content.innerHTML = '<div style="text-align: center; padding: 60px;"><i class="fas fa-spinner fa-spin" style="font-size: 32px; color: var(--neon-green);"></i></div>';

    switch(page) {
        case "overview": await renderOverview(); break;
        case "cluster": await renderCluster(); break;
        case "nodes": await renderNodes(); break;
        case "pods": await renderPods(); break;
        case "deployments": await renderDeployments(); break;
        case "services": await renderServices(); break;
        case "incidents": await renderIncidents(); break;
        case "security": await renderSecurity(); break;
        case "logs": await renderLogs(); break;
        case "ai-assistant": await renderAIAssistant(); break;
        case "remediation": await renderRemediation(); break;
        case "graph": await renderGraph(); break;
        case "reports": await renderReports(); break;
        case "settings": await renderSettings(); break;
        default: await renderOverview();
    }
}

// ============================================================
// SAFE FETCH
// ============================================================
async function safeFetch(url) {
    try {
        const response = await fetch(url);
        return await response.json();
    } catch (error) {
        console.error(`Fetch error ${url}:`, error);
        return null;
    }
}

// ============================================================
// AUTHENTICATION (Phase 7G)
// ============================================================
function getAuthToken() {
    return localStorage.getItem("kubeguardian_token") || 
           sessionStorage.getItem("kubeguardian_token");
}

function getCurrentUser() {
    const userStr = localStorage.getItem("kubeguardian_user") || 
                    sessionStorage.getItem("kubeguardian_user");
    try {
        return userStr ? JSON.parse(userStr) : null;
    } catch {
        return null;
    }
}

function loadUserInfo() {
    const user = getCurrentUser();
    if (!user) return;
    
    const initial = (user.full_name || user.username || "U").charAt(0).toUpperCase();
    
    const avatarEl = document.getElementById("user-avatar");
    const nameEl = document.getElementById("user-name");
    const dropdownAvatar = document.getElementById("dropdown-avatar");
    const dropdownName = document.getElementById("dropdown-name");
    const dropdownEmail = document.getElementById("dropdown-email");
    const dropdownRole = document.getElementById("dropdown-role");
    
    if (avatarEl) avatarEl.textContent = initial;
    if (nameEl) nameEl.textContent = user.full_name || user.username;
    if (dropdownAvatar) dropdownAvatar.textContent = initial;
    if (dropdownName) dropdownName.textContent = user.full_name || user.username;
    if (dropdownEmail) dropdownEmail.textContent = user.email || "";
    if (dropdownRole) dropdownRole.textContent = user.role === "admin" ? "Administrator" : "Viewer";
}

function toggleUserMenu(event) {
    event.stopPropagation();
    const dropdown = document.getElementById("user-dropdown");
    if (!dropdown) return;
    
    if (dropdown.style.display === "none" || !dropdown.style.display) {
        dropdown.style.display = "block";
    } else {
        dropdown.style.display = "none";
    }
}

async function logoutUser() {
    if (!confirm("Are you sure you want to logout?")) return;
    
    try {
        const token = getAuthToken();
        if (token) {
            await fetch(`${API_BASE}/auth/logout`, {
                method: "POST",
                headers: { "Authorization": `Bearer ${token}` }
            });
        }
    } catch (error) {
        console.error("Logout error:", error);
    }
    
    localStorage.removeItem("kubeguardian_token");
    localStorage.removeItem("kubeguardian_user");
    sessionStorage.removeItem("kubeguardian_token");
    sessionStorage.removeItem("kubeguardian_user");
    
    window.location.href = "/login";
}

// Auto-close dropdown when clicking outside
document.addEventListener("click", (event) => {
    const dropdown = document.getElementById("user-dropdown");
    const userBtn = document.querySelector(".header-user");
    if (dropdown && userBtn && !userBtn.contains(event.target)) {
        dropdown.style.display = "none";
    }
});

// ============================================================
// ADD TOKENS TO FETCH REQUESTS
// ============================================================
const originalFetch = window.fetch;
window.fetch = function(url, options = {}) {
    const token = getAuthToken();
    if (token && typeof url === 'string' && url.startsWith(API_BASE)) {
        options.headers = options.headers || {};
        options.headers["Authorization"] = `Bearer ${token}`;
    }
    return originalFetch(url, options);
};

// ============================================================
// OVERVIEW PAGE
// ============================================================
async function renderOverview() {
    const [cluster, security, incidents, graph] = await Promise.all([
        safeFetch(`${API_BASE}/cluster/status`),
        safeFetch(`${API_BASE}/security/report`),
        safeFetch(`${API_BASE}/incidents`),
        safeFetch(`${API_BASE}/graph/summary`)
    ]);

    const health = cluster?.health_score || 0;
    const totalPods = cluster?.total_pods || 0;
    const runningPods = cluster?.running_pods || 0;
    const totalNodes = cluster?.total_nodes || 0;
    const totalDeployments = cluster?.total_deployments || 0;
    const totalServices = cluster?.total_services || 0;
    const alertCount = totalPods - runningPods;
    const securityScore = security?.security_score || 0;
    const incidentCount = incidents?.total || 0;

    document.getElementById("page-content").innerHTML = `
        <div class="page-header">
            <h1 class="page-title">Dashboard Overview</h1>
            <p class="page-subtitle">Real-time monitoring of your Kubernetes cluster</p>
        </div>

        <div class="kpi-grid">
            <div class="kpi-card">
                <div class="kpi-card-header">
                    <div class="kpi-icon green"><i class="fas fa-heart-pulse"></i></div>
                    <span class="kpi-trend up"><i class="fas fa-arrow-up"></i> Live</span>
                </div>
                <div class="kpi-value">${health}%</div>
                <div class="kpi-label">Cluster Health</div>
                <div class="progress"><div class="progress-bar green" style="width: ${health}%"></div></div>
            </div>

            <div class="kpi-card">
                <div class="kpi-card-header">
                    <div class="kpi-icon yellow"><i class="fas fa-triangle-exclamation"></i></div>
                    <span class="kpi-trend ${alertCount > 0 ? 'down' : 'neutral'}">${alertCount > 0 ? 'Attention' : 'All Clear'}</span>
                </div>
                <div class="kpi-value">${alertCount}</div>
                <div class="kpi-label">Active Alerts</div>
            </div>

            <div class="kpi-card">
                <div class="kpi-card-header">
                    <div class="kpi-icon red"><i class="fas fa-shield-virus"></i></div>
                    <span class="kpi-trend down">${security?.summary?.critical || 0} Critical</span>
                </div>
                <div class="kpi-value">${securityScore}<span style="font-size: 16px; color: var(--text-muted);">/100</span></div>
                <div class="kpi-label">Security Score</div>
            </div>

            <div class="kpi-card">
                <div class="kpi-card-header">
                    <div class="kpi-icon purple"><i class="fas fa-robot"></i></div>
                    <span class="kpi-trend up"><i class="fas fa-brain"></i> AI</span>
                </div>
                <div class="kpi-value">${incidentCount}</div>
                <div class="kpi-label">AI Incidents</div>
            </div>
        </div>

        <div class="grid-2">
            <div class="card">
                <div class="card-header">
                    <div class="card-title"><i class="fas fa-chart-line"></i> Resource Utilization</div>
                </div>
                <div class="card-body">
                    <div class="chart-container"><canvas id="resourceChart"></canvas></div>
                </div>
            </div>

            <div class="card">
                <div class="card-header">
                    <div class="card-title"><i class="fas fa-server"></i> Cluster Resources</div>
                </div>
                <div class="card-body">
                    <table>
                        <tbody>
                            <tr><td>Total Pods</td><td style="text-align: right; font-weight: 600; color: var(--text-primary);">${totalPods}</td></tr>
                            <tr><td>Running Pods</td><td style="text-align: right; font-weight: 600; color: var(--success);">${runningPods}</td></tr>
                            <tr><td>Nodes</td><td style="text-align: right; font-weight: 600; color: var(--text-primary);">${totalNodes}</td></tr>
                            <tr><td>Deployments</td><td style="text-align: right; font-weight: 600; color: var(--text-primary);">${totalDeployments}</td></tr>
                            <tr><td>Services</td><td style="text-align: right; font-weight: 600; color: var(--text-primary);">${totalServices}</td></tr>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>

        <div class="card mb-2">
            <div class="card-header">
                <div class="card-title"><i class="fas fa-robot"></i> Recent AI Incidents</div>
                <button class="btn btn-secondary btn-sm" onclick="navigateTo('incidents')">View All</button>
            </div>
            <div class="card-body">
                <div class="incident-list">
                    ${renderIncidentList(incidents?.incidents || [])}
                </div>
            </div>
        </div>

        <div class="card">
            <div class="card-header">
                <div class="card-title"><i class="fas fa-project-diagram"></i> Knowledge Graph Summary</div>
            </div>
            <div class="card-body">
                <div style="display: flex; flex-wrap: wrap; gap: 8px;">
                    ${Object.entries(graph?.nodes || {}).map(([k, v]) =>
                        `<span class="badge badge-purple">${k}: ${v}</span>`
                    ).join('')}
                </div>
                <div style="display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px;">
                    ${Object.entries(graph?.relationships || {}).map(([k, v]) =>
                        `<span class="badge badge-info">${k}: ${v}</span>`
                    ).join('')}
                </div>
            </div>
        </div>
    `;

    drawResourceChart();
}

// ============================================================
// CHART HELPER
// ============================================================
function drawResourceChart() {
    const ctx = document.getElementById('resourceChart');
    if (!ctx) return;
    if (charts.resource) charts.resource.destroy();

    const labels = Array.from({length: 12}, (_, i) => `${i*5}m ago`).reverse();
    const cpuData = [35, 42, 38, 45, 52, 48, 55, 62, 58, 65, 60, 68];
    const memData = [55, 58, 62, 60, 65, 68, 72, 70, 75, 78, 82, 80];

    charts.resource = new Chart(ctx, {
        type: 'line',
        data: {
            labels: labels,
            datasets: [
                {
                    label: 'CPU %',
                    data: cpuData,
                    borderColor: '#00ff88',
                    backgroundColor: 'rgba(0, 255, 136, 0.1)',
                    tension: 0.4, fill: true, pointRadius: 0, borderWidth: 2
                },
                {
                    label: 'Memory %',
                    data: memData,
                    borderColor: '#00d4ff',
                    backgroundColor: 'rgba(0, 212, 255, 0.1)',
                    tension: 0.4, fill: true, pointRadius: 0, borderWidth: 2
                }
            ]
        },
        options: {
            responsive: true, maintainAspectRatio: false,
            plugins: {
                legend: { labels: { color: '#a0a0a0', font: { size: 11 }, usePointStyle: true } }
            },
            scales: {
                x: { grid: { color: 'rgba(0, 255, 136, 0.1)' }, ticks: { color: '#505050', font: { size: 10 } } },
                y: { grid: { color: 'rgba(0, 255, 136, 0.1)' }, ticks: { color: '#505050', font: { size: 10 } }, beginAtZero: true, max: 100 }
            }
        }
    });
}

// ============================================================
// INCIDENT LIST HELPER (used in overview)
// ============================================================
function renderIncidentList(incidents) {
    if (!incidents || incidents.length === 0) {
        return '<p class="text-muted" style="text-align: center; padding: 20px;"><i class="fas fa-check-circle text-success"></i> No incidents. Cluster is healthy!</p>';
    }
    return incidents.map(inc => `
        <div class="incident-item ${getSeverityClass(inc.severity)}" onclick="viewIncidentDetail('${inc.incident_id}')">
            <div class="incident-left">
                <div class="incident-icon"><i class="fas fa-cube"></i></div>
                <div>
                    <div class="incident-title">${inc.pod_name || 'Unknown'}</div>
                    <div class="incident-subtitle">${inc.root_cause || 'N/A'}</div>
                </div>
            </div>
            <div class="incident-right">
                <span class="badge badge-${getSeverityColor(inc.severity)}">${inc.severity || 'UNKNOWN'}</span>
                <span class="incident-time">${formatTime(inc.analyzed_at)}</span>
            </div>
        </div>
    `).join('');
}

// ============================================================
// CLUSTER PAGE - ENHANCED
// ============================================================
async function renderCluster() {
    const data = await safeFetch(`${API_BASE}/cluster/status`);
    const namespaces = data?.namespaces || {};
    const nsKeys = Object.keys(namespaces).sort();

    document.getElementById("page-content").innerHTML = `
        <div class="page-header">
            <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px;">
                <div>
                    <h1 class="page-title">Cluster</h1>
                    <p class="page-subtitle">Overall cluster overview • Real-time health and resources</p>
                </div>
                <div style="display: flex; gap: 12px; align-items: center;">
                    <select id="ns-filter" onchange="filterClusterByNamespace(this.value)"
                        style="padding: 8px 14px; background: var(--bg-tertiary); border: 1px solid var(--border-color); border-radius: 8px; color: var(--text-primary); font-size: 13px;">
                        <option value="all">All Namespaces</option>
                        ${nsKeys.map(ns => `<option value="${ns}">${ns}</option>`).join('')}
                    </select>
                    <button class="btn btn-secondary btn-sm" onclick="refreshAll()">
                        <i class="fas fa-rotate"></i> Refresh
                    </button>
                </div>
            </div>
        </div>

        <!-- Main KPI Cards (5 cards) -->
        <div class="kpi-grid" style="grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));">
            <!-- Health Score -->
            <div class="kpi-card" style="border-left: 3px solid var(--neon-green);">
                <div class="kpi-card-header">
                    <div class="kpi-icon green"><i class="fas fa-heart-pulse"></i></div>
                    <span class="kpi-trend ${data?.health_score >= 90 ? 'up' : data?.health_score >= 70 ? 'neutral' : 'down'}">
                        ${data?.health_score >= 90 ? 'Healthy' : data?.health_score >= 70 ? 'Warning' : 'Critical'}
                    </span>
                </div>
                <div class="kpi-value">${data?.health_score || 0}%</div>
                <div class="kpi-label">Cluster Health</div>
                <div class="progress"><div class="progress-bar green" style="width: ${data?.health_score || 0}%"></div></div>
            </div>

            <!-- Running / Total Pods -->
            <div class="kpi-card" style="border-left: 3px solid var(--info);">
                <div class="kpi-card-header">
                    <div class="kpi-icon blue"><i class="fas fa-cube"></i></div>
                </div>
                <div class="kpi-value">
                    ${data?.running_pods || 0}<span style="font-size: 18px; color: var(--text-muted);">/${data?.total_pods || 0}</span>
                </div>
                <div class="kpi-label">Running Pods</div>
            </div>

            <!-- Nodes -->
            <div class="kpi-card" style="border-left: 3px solid var(--purple);">
                <div class="kpi-card-header">
                    <div class="kpi-icon purple"><i class="fas fa-server"></i></div>
                </div>
                <div class="kpi-value">${data?.total_nodes || 0}</div>
                <div class="kpi-label">Nodes</div>
            </div>

            <!-- Deployments -->
            <div class="kpi-card" style="border-left: 3px solid var(--warning);">
                <div class="kpi-card-header">
                    <div class="kpi-icon yellow"><i class="fas fa-layer-group"></i></div>
                </div>
                <div class="kpi-value">${data?.total_deployments || 0}</div>
                <div class="kpi-label">Deployments</div>
            </div>

            <!-- Services -->
            <div class="kpi-card" style="border-left: 3px solid var(--pink);">
                <div class="kpi-card-header">
                    <div class="kpi-icon pink"><i class="fas fa-network-wired"></i></div>
                </div>
                <div class="kpi-value">${data?.total_services || 0}</div>
                <div class="kpi-label">Services</div>
            </div>
        </div>

        <!-- Storage Row (PVC / PV) -->
        <div class="kpi-grid" style="grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));">
            <div class="kpi-card" style="border-left: 3px solid var(--info);">
                <div class="kpi-card-header">
                    <div class="kpi-icon blue"><i class="fas fa-database"></i></div>
                </div>
                <div class="kpi-value">${data?.total_pvcs || 0}</div>
                <div class="kpi-label">Persistent Volume Claims</div>
            </div>
            <div class="kpi-card" style="border-left: 3px solid var(--purple);">
                <div class="kpi-card-header">
                    <div class="kpi-icon purple"><i class="fas fa-hard-drive"></i></div>
                </div>
                <div class="kpi-value">${data?.total_pvs || 0}</div>
                <div class="kpi-label">Persistent Volumes</div>
            </div>
        </div>

        <!-- Namespace Breakdown -->
        ${nsKeys.length > 0 ? `
        <div class="card mb-2">
            <div class="card-header">
                <div class="card-title"><i class="fas fa-folder"></i> Namespace Breakdown</div>
            </div>
            <div class="card-body">
                <div style="display: flex; flex-direction: column; gap: 12px;">
                    ${nsKeys.map(ns => {
                        const nsData = namespaces[ns];
                        const percent = nsData.total > 0 ? (nsData.running / nsData.total) * 100 : 0;
                        return `
                            <div>
                                <div style="display: flex; justify-content: space-between; margin-bottom: 6px;">
                                    <span style="color: var(--text-primary); font-weight: 600;">
                                        <i class="fas fa-folder" style="color: var(--neon-green);"></i> ${ns}
                                    </span>
                                    <span style="color: var(--text-muted); font-size: 12px;">
                                        ${nsData.running}/${nsData.total} running
                                    </span>
                                </div>
                                <div style="background: var(--bg-tertiary); border-radius: 10px; height: 8px; overflow: hidden;">
                                    <div style="background: linear-gradient(90deg, var(--neon-green-dim), var(--neon-green)); height: 100%; width: ${percent}%; border-radius: 10px; box-shadow: 0 0 10px var(--neon-green-glow);"></div>
                                </div>
                            </div>
                        `;
                    }).join('')}
                </div>
            </div>
        </div>
        ` : ''}

        <!-- Quick Actions -->
        <div class="card">
            <div class="card-header">
                <div class="card-title"><i class="fas fa-bolt"></i> Quick Actions</div>
            </div>
            <div class="card-body">
                <div style="display: flex; flex-wrap: wrap; gap: 12px;">
                    <button class="btn btn-primary" onclick="navigateTo('pods')">
                        <i class="fas fa-cube"></i> View All Pods
                    </button>
                    <button class="btn btn-secondary" onclick="navigateTo('nodes')">
                        <i class="fas fa-server"></i> View Nodes
                    </button>
                    <button class="btn btn-secondary" onclick="navigateTo('deployments')">
                        <i class="fas fa-layer-group"></i> View Deployments
                    </button>
                    <button class="btn btn-secondary" onclick="navigateTo('services')">
                        <i class="fas fa-network-wired"></i> View Services
                    </button>
                    <button class="btn btn-secondary" onclick="navigateTo('logs')">
                        <i class="fas fa-file-lines"></i> View Logs
                    </button>
                    <button class="btn btn-secondary" onclick="navigateTo('security')">
                        <i class="fas fa-shield-virus"></i> Security Center
                    </button>
                </div>
            </div>
        </div>

        <!-- Last Updated -->
        <div style="text-align: center; color: var(--text-muted); font-size: 12px; margin-top: 20px;">
            <i class="fas fa-clock"></i> Last updated: ${new Date().toLocaleTimeString()}
        </div>
    `;
}

function filterClusterByNamespace(ns) {
    if (ns === "all") {
        renderCluster();
        return;
    }
    // Re-render with filter
    renderClusterFiltered(ns);
}

async function renderClusterFiltered(namespace) {
    const data = await safeFetch(`${API_BASE}/cluster/pods`);
    const pods = (data?.pods || []).filter(p => p.namespace === namespace);
    const running = pods.filter(p => p.status === "Running").length;
    const health = pods.length > 0 ? Math.round((running / pods.length) * 100) : 100;

    document.getElementById("page-content").innerHTML = `
        <div class="page-header">
            <div style="display: flex; justify-content: space-between; align-items: center;">
                <div>
                    <h1 class="page-title">Cluster • ${namespace}</h1>
                    <p class="page-subtitle">Filtered view for namespace: ${namespace}</p>
                </div>
                <button class="btn btn-secondary btn-sm" onclick="renderCluster()">
                    <i class="fas fa-times"></i> Clear Filter
                </button>
            </div>
        </div>

        <div class="kpi-grid">
            <div class="kpi-card" style="border-left: 3px solid var(--neon-green);">
                <div class="kpi-card-header">
                    <div class="kpi-icon green"><i class="fas fa-heart-pulse"></i></div>
                </div>
                <div class="kpi-value">${health}%</div>
                <div class="kpi-label">Namespace Health</div>
                <div class="progress"><div class="progress-bar green" style="width: ${health}%"></div></div>
            </div>
            <div class="kpi-card" style="border-left: 3px solid var(--info);">
                <div class="kpi-card-header">
                    <div class="kpi-icon blue"><i class="fas fa-cube"></i></div>
                </div>
                <div class="kpi-value">${running}<span style="font-size: 18px; color: var(--text-muted);">/${pods.length}</span></div>
                <div class="kpi-label">Running Pods</div>
            </div>
        </div>

        <div class="card">
            <div class="card-header">
                <div class="card-title"><i class="fas fa-cubes"></i> Pods in ${namespace} (${pods.length})</div>
            </div>
            <div class="table-container">
                <table>
                    <thead>
                        <tr><th>Pod Name</th><th>Status</th><th>Node</th><th>Restarts</th></tr>
                    </thead>
                    <tbody>
                        ${pods.map(p => `
                            <tr>
                                <td style="color: var(--text-primary); font-weight: 600;">${p.name}</td>
                                <td><span class="badge badge-${getStatusColor(p.status)}">${p.status}</span></td>
                                <td>${p.node || 'N/A'}</td>
                                <td>${p.restarts || 0}</td>
                            </tr>
                        `).join('')}
                    </tbody>
                </table>
            </div>
        </div>
    `;
}

// ============================================================
// NODES PAGE
// ============================================================
async function renderNodes() {
    const data = await safeFetch(`${API_BASE}/cluster/nodes`);
    const nodes = data?.nodes || [];

    document.getElementById("page-content").innerHTML = `
        <div class="page-header">
            <h1 class="page-title">Nodes</h1>
            <p class="page-subtitle">All Kubernetes nodes • Click any node for details</p>
        </div>

        <div class="kpi-grid">
            <div class="kpi-card">
                <div class="kpi-card-header"><div class="kpi-icon green"><i class="fas fa-server"></i></div></div>
                <div class="kpi-value">${nodes.length}</div>
                <div class="kpi-label">Total Nodes</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-card-header"><div class="kpi-icon green"><i class="fas fa-check-circle"></i></div></div>
                <div class="kpi-value">${nodes.filter(n => n.status === 'Ready').length}</div>
                <div class="kpi-label">Ready Nodes</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-card-header"><div class="kpi-icon yellow"><i class="fas fa-microchip"></i></div></div>
                <div class="kpi-value">${nodes.reduce((sum, n) => sum + parseInt(n.cpu_capacity || 0), 0)}</div>
                <div class="kpi-label">Total CPU Cores</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-card-header"><div class="kpi-icon purple"><i class="fas fa-memory"></i></div></div>
                <div class="kpi-value" style="font-size: 18px;">${nodes.length > 0 ? nodes[0].memory_capacity : 'N/A'}</div>
                <div class="kpi-label">Memory per Node</div>
            </div>
        </div>

        <div class="card">
            <div class="card-header">
                <div class="card-title"><i class="fas fa-server"></i> All Nodes</div>
            </div>
            <div class="table-container">
                <table>
                    <thead>
                        <tr>
                            <th>Name</th><th>Status</th><th>CPU</th><th>Memory</th>
                            <th>OS</th><th>Kubelet</th><th>Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${nodes.map(n => `
                            <tr style="cursor: pointer;" onclick="viewNodeDetail('${n.name}')">
                                <td style="color: var(--neon-green); font-weight: 600;">
                                    <i class="fas fa-server"></i> ${n.name}
                                </td>
                                <td><span class="badge badge-${n.status === 'Ready' ? 'success' : 'danger'}">${n.status}</span></td>
                                <td>${n.cpu_capacity || 'N/A'}</td>
                                <td>${n.memory_capacity || 'N/A'}</td>
                                <td>${n.os_image || 'N/A'}</td>
                                <td>${n.kubelet_version || 'N/A'}</td>
                                <td>
                                    <button class="btn btn-secondary btn-sm" onclick="event.stopPropagation(); viewNodeDetail('${n.name}')">
                                        <i class="fas fa-arrow-right"></i> Details
                                    </button>
                                </td>
                            </tr>
                        `).join('')}
                    </tbody>
                </table>
            </div>
        </div>
    `;
}

// ============================================================
// NODE DETAIL PAGE
// ============================================================
async function viewNodeDetail(nodeName) {
    const content = document.getElementById("page-content");
    content.innerHTML = '<div style="text-align: center; padding: 60px;"><i class="fas fa-spinner fa-spin" style="font-size: 32px; color: var(--neon-green);"></i></div>';

    const data = await safeFetch(`${API_BASE}/nodes/${nodeName}`);
    if (!data || data.error) {
        content.innerHTML = `
            <div class="page-header"><h1 class="page-title">Error</h1><p class="page-subtitle">${data?.error || 'Node not found'}</p></div>
            <button class="btn btn-secondary" onclick="navigateTo('nodes')"><i class="fas fa-arrow-left"></i> Back to Nodes</button>
        `;
        return;
    }

    const node = data.node || {};
    const pods = data.pods || [];
    const summary = data.summary || {};

    content.innerHTML = `
        <div class="page-header">
            <div style="display: flex; align-items: center; gap: 16px;">
                <button class="btn btn-secondary btn-sm" onclick="navigateTo('nodes')">
                    <i class="fas fa-arrow-left"></i> Back
                </button>
                <div>
                    <h1 class="page-title">${node.name}</h1>
                    <p class="page-subtitle">Node Details</p>
                </div>
                <span class="badge badge-${node.status === 'Ready' ? 'success' : 'danger'}" style="margin-left: auto;">
                    <i class="fas fa-circle"></i> ${node.status}
                </span>
            </div>
        </div>

        <div class="kpi-grid">
            <div class="kpi-card">
                <div class="kpi-card-header"><div class="kpi-icon green"><i class="fas fa-cube"></i></div></div>
                <div class="kpi-value">${summary.total_pods || 0}</div>
                <div class="kpi-label">Total Pods</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-card-header"><div class="kpi-icon green"><i class="fas fa-play-circle"></i></div></div>
                <div class="kpi-value">${summary.running_pods || 0}</div>
                <div class="kpi-label">Running Pods</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-card-header"><div class="kpi-icon blue"><i class="fas fa-microchip"></i></div></div>
                <div class="kpi-value">${node.cpu_capacity || 'N/A'}</div>
                <div class="kpi-label">CPU Capacity</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-card-header"><div class="kpi-icon purple"><i class="fas fa-memory"></i></div></div>
                <div class="kpi-value" style="font-size: 18px;">${node.memory_capacity || 'N/A'}</div>
                <div class="kpi-label">Memory Capacity</div>
            </div>
        </div>

        <div class="grid-2">
            <div class="card">
                <div class="card-header"><div class="card-title"><i class="fas fa-info-circle"></i> Node Information</div></div>
                <div class="card-body">
                    <table>
                        <tbody>
                            <tr><td>Name</td><td style="text-align: right; color: var(--neon-green); font-weight: 600;">${node.name}</td></tr>
                            <tr><td>Status</td><td style="text-align: right;"><span class="badge badge-${node.status === 'Ready' ? 'success' : 'danger'}">${node.status}</span></td></tr>
                            <tr><td>OS Image</td><td style="text-align: right;">${node.os_image || 'N/A'}</td></tr>
                            <tr><td>Kernel</td><td style="text-align: right;">${node.kernel_version || 'N/A'}</td></tr>
                            <tr><td>Container Runtime</td><td style="text-align: right;">${node.container_runtime || 'N/A'}</td></tr>
                            <tr><td>Kubelet Version</td><td style="text-align: right;">${node.kubelet_version || 'N/A'}</td></tr>
                            <tr><td>Internal IP</td><td style="text-align: right;">${node.addresses?.InternalIP || 'N/A'}</td></tr>
                            <tr><td>Hostname</td><td style="text-align: right;">${node.addresses?.Hostname || 'N/A'}</td></tr>
                        </tbody>
                    </table>
                </div>
            </div>

            <div class="card">
                <div class="card-header"><div class="card-title"><i class="fas fa-chart-pie"></i> Node Conditions</div></div>
                <div class="card-body">
                    <table>
                        <tbody>
                            ${Object.entries(node.conditions || {}).map(([key, value]) => `
                                <tr>
                                    <td>${key}</td>
                                    <td style="text-align: right;">
                                        <span class="badge badge-${value === 'True' ? 'success' : 'danger'}">${value}</span>
                                    </td>
                                </tr>
                            `).join('')}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>

        <div class="card">
            <div class="card-header">
                <div class="card-title"><i class="fas fa-cubes"></i> Pods on this Node (${pods.length})</div>
            </div>
            <div class="table-container">
                <table>
                    <thead>
                        <tr><th>Pod Name</th><th>Namespace</th><th>Status</th><th>Restarts</th><th>Actions</th></tr>
                    </thead>
                    <tbody>
                        ${pods.length === 0 ? '<tr><td colspan="5" style="text-align: center; color: var(--text-muted);">No pods on this node</td></tr>' :
                            pods.map(p => `
                                <tr style="cursor: pointer;" onclick="viewPodDetail('${p.name}')">
                                    <td style="color: var(--text-primary); font-weight: 600;">${p.name}</td>
                                    <td>${p.namespace}</td>
                                    <td><span class="badge badge-${getStatusColor(p.status)}">${p.status}</span></td>
                                    <td>${p.restart_count || 0}</td>
                                    <td>
                                        <button class="btn btn-secondary btn-sm" onclick="event.stopPropagation(); viewPodDetail('${p.name}')">
                                            <i class="fas fa-arrow-right"></i> Details
                                        </button>
                                    </td>
                                </tr>
                            `).join('')}
                    </tbody>
                </table>
            </div>
        </div>
    `;
}

// ============================================================
// PODS PAGE
// ============================================================
async function renderPods() {
    const data = await safeFetch(`${API_BASE}/cluster/pods`);
    const pods = data?.pods || [];

    document.getElementById("page-content").innerHTML = `
        <div class="page-header">
            <h1 class="page-title">Pods</h1>
            <p class="page-subtitle">All pods in cluster • Click any pod for details</p>
        </div>

        <div class="kpi-grid">
            <div class="kpi-card">
                <div class="kpi-card-header"><div class="kpi-icon green"><i class="fas fa-cube"></i></div></div>
                <div class="kpi-value">${pods.length}</div>
                <div class="kpi-label">Total Pods</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-card-header"><div class="kpi-icon green"><i class="fas fa-play-circle"></i></div></div>
                <div class="kpi-value">${pods.filter(p => p.status === 'Running').length}</div>
                <div class="kpi-label">Running</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-card-header"><div class="kpi-icon yellow"><i class="fas fa-pause-circle"></i></div></div>
                <div class="kpi-value">${pods.filter(p => p.status === 'Pending').length}</div>
                <div class="kpi-label">Pending</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-card-header"><div class="kpi-icon red"><i class="fas fa-times-circle"></i></div></div>
                <div class="kpi-value">${pods.filter(p => p.status === 'Failed').length}</div>
                <div class="kpi-label">Failed</div>
            </div>
        </div>

        <div class="card">
            <div class="card-header">
                <div class="card-title"><i class="fas fa-cubes"></i> All Pods</div>
                <div class="card-actions">
                    <button class="btn btn-secondary btn-sm" onclick="refreshAll()">
                        <i class="fas fa-rotate"></i> Refresh
                    </button>
                </div>
            </div>
            <div class="table-container">
                <table>
                    <thead>
                        <tr><th>Pod Name</th><th>Namespace</th><th>Status</th><th>Node</th><th>Restarts</th><th>Actions</th></tr>
                    </thead>
                    <tbody>
                        ${pods.map(p => `
                            <tr style="cursor: pointer;" onclick="viewPodDetail('${p.name}')">
                                <td style="color: var(--text-primary); font-weight: 600;">
                                    <i class="fas fa-cube" style="color: var(--neon-green);"></i> ${p.name}
                                </td>
                                <td>${p.namespace}</td>
                                <td><span class="badge badge-${getStatusColor(p.status)}">${p.status}</span></td>
                                <td>${p.node || 'N/A'}</td>
                                <td style="color: ${p.restarts > 0 ? 'var(--warning)' : 'var(--text-muted)'};">${p.restarts || 0}</td>
                                <td>
                                    <button class="btn btn-secondary btn-sm" onclick="event.stopPropagation(); viewPodDetail('${p.name}')">
                                        <i class="fas fa-arrow-right"></i> Details
                                    </button>
                                </td>
                            </tr>
                        `).join('')}
                    </tbody>
                </table>
            </div>
        </div>
    `;
}

// ============================================================
// POD DETAIL PAGE
// ============================================================
async function viewPodDetail(podName) {
    const content = document.getElementById("page-content");
    content.innerHTML = '<div style="text-align: center; padding: 60px;"><i class="fas fa-spinner fa-spin" style="font-size: 32px; color: var(--neon-green);"></i></div>';

    const data = await safeFetch(`${API_BASE}/pods/${podName}`);
    if (!data || data.error) {
        content.innerHTML = `
            <div class="page-header"><h1 class="page-title">Error</h1><p class="page-subtitle">${data?.error || 'Pod not found'}</p></div>
            <button class="btn btn-secondary" onclick="navigateTo('pods')"><i class="fas fa-arrow-left"></i> Back to Pods</button>
        `;
        return;
    }

    const pod = data.pod || {};
    const logs = data.logs || 'No logs available';
    const events = data.events || [];
    const rcaReport = data.rca_report;
    const securityFindings = data.security_findings || [];

    content.innerHTML = `
        <div class="page-header">
            <div style="display: flex; align-items: center; gap: 16px; flex-wrap: wrap;">
                <button class="btn btn-secondary btn-sm" onclick="navigateTo('pods')">
                    <i class="fas fa-arrow-left"></i> Back
                </button>
                <div>
                    <h1 class="page-title">${pod.name}</h1>
                    <p class="page-subtitle">${pod.namespace} • ${pod.node_name || 'No node'}</p>
                </div>
                <span class="badge badge-${getStatusColor(pod.status)}" style="margin-left: auto;">
                    <i class="fas fa-circle"></i> ${pod.status}
                </span>
            </div>
        </div>

        <div class="kpi-grid">
            <div class="kpi-card">
                <div class="kpi-card-header">
                    <div class="kpi-icon ${pod.restart_count > 0 ? 'yellow' : 'green'}"><i class="fas fa-rotate"></i></div>
                </div>
                <div class="kpi-value">${pod.restart_count || 0}</div>
                <div class="kpi-label">Restarts</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-card-header"><div class="kpi-icon blue"><i class="fas fa-network-wired"></i></div></div>
                <div class="kpi-value" style="font-size: 16px;">${pod.pod_ip || 'N/A'}</div>
                <div class="kpi-label">Pod IP</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-card-header"><div class="kpi-icon purple"><i class="fas fa-cube"></i></div></div>
                <div class="kpi-value">${pod.containers?.length || 0}</div>
                <div class="kpi-label">Containers</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-card-header">
                    <div class="kpi-icon ${rcaReport ? 'red' : 'green'}"><i class="fas fa-robot"></i></div>
                </div>
                <div class="kpi-value">${rcaReport ? 'Yes' : 'No'}</div>
                <div class="kpi-label">AI Analysis</div>
            </div>
        </div>

        ${rcaReport ? `
        <div class="card mb-2" style="border-color: var(--neon-green);">
            <div class="card-header" style="background: linear-gradient(180deg, rgba(0, 255, 136, 0.05), transparent);">
                <div class="card-title"><i class="fas fa-robot"></i> AI Root Cause Analysis</div>
                <span class="badge badge-${getSeverityColor(rcaReport.severity)}">${rcaReport.severity}</span>
            </div>
            <div class="card-body">
                <div style="margin-bottom: 16px;">
                    <div style="color: var(--text-muted); font-size: 11px; text-transform: uppercase; margin-bottom: 4px;">Root Cause</div>
                    <div style="color: var(--neon-green); font-weight: 600; font-size: 15px;">${rcaReport.root_cause || 'N/A'}</div>
                </div>
                <div style="margin-bottom: 16px;">
                    <div style="color: var(--text-muted); font-size: 11px; text-transform: uppercase; margin-bottom: 4px;">Explanation</div>
                    <div style="color: var(--text-secondary);">${rcaReport.explanation || 'N/A'}</div>
                </div>
                <div style="display: flex; gap: 24px; margin-bottom: 16px;">
                    <div>
                        <div style="color: var(--text-muted); font-size: 11px; text-transform: uppercase;">Confidence</div>
                        <div style="color: var(--neon-green); font-weight: 700; font-size: 20px;">${rcaReport.confidence || 0}%</div>
                    </div>
                    <div>
                        <div style="color: var(--text-muted); font-size: 11px; text-transform: uppercase;">Detected</div>
                        <div style="color: var(--text-secondary);">${formatTime(rcaReport.analyzed_at)}</div>
                    </div>
                </div>
                ${rcaReport.remediation ? `
                <div style="padding: 12px; background: var(--bg-tertiary); border-radius: 8px; border-left: 3px solid var(--neon-green);">
                    <div style="color: var(--neon-green); font-weight: 600; margin-bottom: 8px;"><i class="fas fa-wrench"></i> Recommended Fix</div>
                    <div style="color: var(--text-secondary); margin-bottom: 8px;">${rcaReport.remediation.immediate_fix || 'N/A'}</div>
                    ${rcaReport.remediation.long_term_fix ? `<div style="color: var(--text-muted); font-size: 12px;"><strong>Long-term:</strong> ${rcaReport.remediation.long_term_fix}</div>` : ''}
                </div>
                ` : ''}
            </div>
        </div>
        ` : ''}

        <div class="grid-2">
            <div class="card">
                <div class="card-header"><div class="card-title"><i class="fas fa-info-circle"></i> Pod Information</div></div>
                <div class="card-body">
                    <table>
                        <tbody>
                            <tr><td>Name</td><td style="text-align: right; color: var(--neon-green); font-weight: 600;">${pod.name}</td></tr>
                            <tr><td>Namespace</td><td style="text-align: right;">${pod.namespace}</td></tr>
                            <tr><td>Node</td><td style="text-align: right;">${pod.node_name || 'N/A'}</td></tr>
                            <tr><td>Pod IP</td><td style="text-align: right;">${pod.pod_ip || 'N/A'}</td></tr>
                            <tr><td>Status</td><td style="text-align: right;"><span class="badge badge-${getStatusColor(pod.status)}">${pod.status}</span></td></tr>
                            <tr><td>Restart Count</td><td style="text-align: right;">${pod.restart_count || 0}</td></tr>
                            <tr><td>Created</td><td style="text-align: right;">${pod.created || 'N/A'}</td></tr>
                        </tbody>
                    </table>
                </div>
            </div>

            <div class="card">
                <div class="card-header"><div class="card-title"><i class="fas fa-layer-group"></i> Containers</div></div>
                <div class="card-body">
                    ${(pod.containers || []).map(c => `
                        <div style="padding: 12px; background: var(--bg-tertiary); border-radius: 8px; margin-bottom: 8px;">
                            <div style="color: var(--neon-green); font-weight: 600; margin-bottom: 4px;"><i class="fas fa-cube"></i> ${c.name}</div>
                            <div style="color: var(--text-muted); font-size: 12px; word-break: break-all;">${c.image}</div>
                            ${c.resources?.limits ? `
                                <div style="margin-top: 8px; font-size: 11px; color: var(--text-secondary);">
                                    Limits: CPU ${c.resources.limits.cpu || 'N/A'} / Memory ${c.resources.limits.memory || 'N/A'}
                                </div>
                            ` : `<div style="margin-top: 8px; font-size: 11px; color: var(--warning);"><i class="fas fa-exclamation-triangle"></i> No resource limits set</div>`}
                        </div>
                    `).join('')}
                </div>
            </div>
        </div>

        ${securityFindings.length > 0 ? `
        <div class="card mb-2">
            <div class="card-header"><div class="card-title"><i class="fas fa-shield-virus"></i> Security Findings (${securityFindings.length})</div></div>
            <div class="card-body">
                ${securityFindings.map(f => `
                    <div style="padding: 10px; background: var(--bg-tertiary); border-radius: 6px; margin-bottom: 8px; border-left: 3px solid var(--${f.severity === 'HIGH' ? 'danger' : f.severity === 'MEDIUM' ? 'warning' : 'info'});">
                        <div style="display: flex; justify-content: space-between;">
                            <div style="color: var(--text-primary); font-weight: 600;">${f.type}</div>
                            <span class="badge badge-${f.severity === 'HIGH' ? 'danger' : f.severity === 'MEDIUM' ? 'warning' : 'info'}">${f.severity}</span>
                        </div>
                        <div style="color: var(--text-secondary); font-size: 12px; margin-top: 4px;">${f.message}</div>
                    </div>
                `).join('')}
            </div>
        </div>
        ` : ''}

        <div class="card mb-2">
            <div class="card-header">
                <div class="card-title"><i class="fas fa-file-lines"></i> Pod Logs (Last 100 lines)</div>
                <button class="btn btn-secondary btn-sm" onclick="refreshPodLogs('${pod.name}')"><i class="fas fa-rotate"></i> Refresh</button>
            </div>
            <div class="card-body" style="padding: 0;">
                <pre id="pod-logs" style="background: var(--bg-primary); color: var(--neon-green); padding: 16px; margin: 0; max-height: 400px; overflow-y: auto; font-family: 'SF Mono', Monaco, monospace; font-size: 12px; line-height: 1.6; white-space: pre-wrap; word-wrap: break-word;">${escapeHtml(logs)}</pre>
            </div>
        </div>

        ${events.length > 0 ? `
        <div class="card">
            <div class="card-header"><div class="card-title"><i class="fas fa-calendar"></i> Events (${events.length})</div></div>
            <div class="table-container">
                <table>
                    <thead><tr><th>Type</th><th>Reason</th><th>Message</th><th>Count</th></tr></thead>
                    <tbody>
                        ${events.map(e => `
                            <tr>
                                <td><span class="badge badge-${e.type === 'Normal' ? 'success' : 'warning'}">${e.type}</span></td>
                                <td>${e.reason}</td>
                                <td style="max-width: 500px;">${e.message}</td>
                                <td>${e.count}</td>
                            </tr>
                        `).join('')}
                    </tbody>
                </table>
            </div>
        </div>
        ` : ''}
    `;
}

// ============================================================
// REFRESH POD LOGS
// ============================================================
async function refreshPodLogs(podName) {
    const data = await safeFetch(`${API_BASE}/pods/${podName}/logs`);
    const logEl = document.getElementById("pod-logs");
    if (logEl && data) {
        logEl.textContent = data.logs || "No logs available";
    }
}

// ============================================================
// INCIDENT DETAIL
// ============================================================
async function viewIncidentDetail(incidentId) {
    const content = document.getElementById("page-content");
    content.innerHTML = '<div style="text-align: center; padding: 60px;"><i class="fas fa-spinner fa-spin" style="font-size: 32px; color: var(--neon-green);"></i></div>';

    const data = await safeFetch(`${API_BASE}/incidents/${incidentId}`);
    if (!data || data.error) {
        content.innerHTML = `
            <div class="page-header"><h1 class="page-title">Error</h1><p class="page-subtitle">${data?.error || 'Incident not found'}</p></div>
            <button class="btn btn-secondary" onclick="navigateTo('incidents')"><i class="fas fa-arrow-left"></i> Back</button>
        `;
        return;
    }

    content.innerHTML = `
        <div class="page-header">
            <div style="display: flex; align-items: center; gap: 16px;">
                <button class="btn btn-secondary btn-sm" onclick="navigateTo('incidents')"><i class="fas fa-arrow-left"></i> Back</button>
                <div>
                    <h1 class="page-title">${data.pod_name || 'Incident'}</h1>
                    <p class="page-subtitle">${data.namespace || ''} • ${data.incident_id || ''}</p>
                </div>
                <span class="badge badge-${getSeverityColor(data.severity)}" style="margin-left: auto;">${data.severity}</span>
            </div>
        </div>

        <div class="card mb-2">
            <div class="card-header">
                <div class="card-title"><i class="fas fa-robot"></i> Root Cause Analysis</div>
                <div style="display: flex; gap: 16px; align-items: center;">
                    <div style="color: var(--text-muted); font-size: 11px;">Confidence</div>
                    <div style="color: var(--neon-green); font-weight: 700; font-size: 20px;">${data.confidence || 0}%</div>
                </div>
            </div>
            <div class="card-body">
                <div style="margin-bottom: 20px;">
                    <div style="color: var(--text-muted); font-size: 11px; text-transform: uppercase; margin-bottom: 6px;">Root Cause</div>
                    <div style="color: var(--neon-green); font-weight: 600; font-size: 16px;">${data.root_cause || 'N/A'}</div>
                </div>
                <div style="margin-bottom: 20px;">
                    <div style="color: var(--text-muted); font-size: 11px; text-transform: uppercase; margin-bottom: 6px;">Explanation</div>
                    <div style="color: var(--text-secondary); line-height: 1.6;">${data.explanation || 'N/A'}</div>
                </div>
                ${data.evidence && data.evidence.length > 0 ? `
                <div style="margin-bottom: 20px;">
                    <div style="color: var(--text-muted); font-size: 11px; text-transform: uppercase; margin-bottom: 6px;">Evidence</div>
                    ${data.evidence.map(e => `
                        <div style="padding: 8px 12px; background: var(--bg-tertiary); border-radius: 6px; margin-bottom: 6px; color: var(--text-secondary); font-size: 13px;">
                            <i class="fas fa-check" style="color: var(--neon-green);"></i> ${e}
                        </div>
                    `).join('')}
                </div>
                ` : ''}
                ${data.remediation ? `
                <div style="padding: 16px; background: var(--bg-tertiary); border-radius: 8px; border-left: 3px solid var(--neon-green);">
                    <div style="color: var(--neon-green); font-weight: 600; margin-bottom: 12px; font-size: 14px;"><i class="fas fa-wrench"></i> Recommended Fix</div>
                    <div style="margin-bottom: 12px;">
                        <div style="color: var(--text-muted); font-size: 11px; text-transform: uppercase; margin-bottom: 4px;">Immediate Fix</div>
                        <div style="color: var(--text-secondary); font-family: monospace; background: var(--bg-primary); padding: 8px; border-radius: 4px; font-size: 12px;">${data.remediation.immediate_fix || 'N/A'}</div>
                    </div>
                    ${data.remediation.long_term_fix ? `
                    <div>
                        <div style="color: var(--text-muted); font-size: 11px; text-transform: uppercase; margin-bottom: 4px;">Long-term Fix</div>
                        <div style="color: var(--text-secondary);">${data.remediation.long_term_fix}</div>
                    </div>
                    ` : ''}
                </div>
                ` : ''}
            </div>
        </div>

        ${data.related_resources && data.related_resources.length > 0 ? `
        <div class="card">
            <div class="card-header"><div class="card-title"><i class="fas fa-link"></i> Related Resources</div></div>
            <div class="card-body">
                ${data.related_resources.map(r => `<span class="badge badge-info" style="margin: 4px;">${r}</span>`).join('')}
            </div>
        </div>
        ` : ''}
    `;
}

// ============================================================
// DEPLOYMENTS PAGE
// ============================================================
async function renderDeployments() {
    const data = await safeFetch(`${API_BASE}/cluster/deployments`);
    const deployments = data?.deployments || [];

    document.getElementById("page-content").innerHTML = `
        <div class="page-header">
            <h1 class="page-title">Deployments</h1>
            <p class="page-subtitle">All deployments in cluster</p>
        </div>

        <div class="card">
            <div class="card-header">
                <div class="card-title"><i class="fas fa-layer-group"></i> All Deployments (${deployments.length})</div>
            </div>
            <div class="table-container">
                <table>
                    <thead>
                        <tr><th>Name</th><th>Namespace</th><th>Replicas</th><th>Ready</th><th>Available</th></tr>
                    </thead>
                    <tbody>
                        ${deployments.length === 0 ? '<tr><td colspan="5" style="text-align: center; color: var(--text-muted);">No deployments found</td></tr>' :
                            deployments.map(d => `
                                <tr>
                                    <td style="color: var(--neon-green); font-weight: 600;"><i class="fas fa-layer-group"></i> ${d.name}</td>
                                    <td>${d.namespace}</td>
                                    <td>${d.replicas || 0}</td>
                                    <td>
                                        <span class="badge badge-${d.ready_replicas === d.replicas ? 'success' : 'warning'}">
                                            ${d.ready_replicas || 0}/${d.replicas || 0}
                                        </span>
                                    </td>
                                    <td>${d.available_replicas || 0}</td>
                                </tr>
                            `).join('')}
                    </tbody>
                </table>
            </div>
        </div>
    `;
}

// ============================================================
// SERVICES PAGE
// ============================================================
async function renderServices() {
    const data = await safeFetch(`${API_BASE}/cluster/services`);
    const services = data?.services || [];

    document.getElementById("page-content").innerHTML = `
        <div class="page-header">
            <h1 class="page-title">Services</h1>
            <p class="page-subtitle">All services in cluster</p>
        </div>

        <div class="card">
            <div class="card-header">
                <div class="card-title"><i class="fas fa-network-wired"></i> All Services (${services.length})</div>
            </div>
            <div class="table-container">
                <table>
                    <thead>
                        <tr><th>Name</th><th>Namespace</th><th>Type</th><th>Cluster IP</th><th>Ports</th></tr>
                    </thead>
                    <tbody>
                        ${services.length === 0 ? '<tr><td colspan="5" style="text-align: center; color: var(--text-muted);">No services found</td></tr>' :
                            services.map(s => `
                                <tr>
                                    <td style="color: var(--neon-green); font-weight: 600;"><i class="fas fa-network-wired"></i> ${s.name}</td>
                                    <td>${s.namespace}</td>
                                    <td><span class="badge badge-info">${s.type || 'ClusterIP'}</span></td>
                                    <td>${s.cluster_ip || 'N/A'}</td>
                                    <td>${(s.ports || []).map(p => p.port).join(', ') || 'N/A'}</td>
                                </tr>
                            `).join('')}
                    </tbody>
                </table>
            </div>
        </div>
    `;
}

// ============================================================
// INCIDENTS PAGE - ENHANCED
// ============================================================
async function renderIncidents() {
    const data = await safeFetch(`${API_BASE}/incidents`);
    const incidents = data?.incidents || [];

    incidentsState.incidents = incidents;
    incidentsState.currentPage = 1;

    const criticalCount = incidents.filter(i => (i.severity || "").toUpperCase() === "CRITICAL").length;
    const highCount = incidents.filter(i => (i.severity || "").toUpperCase() === "HIGH").length;
    const mediumCount = incidents.filter(i => (i.severity || "").toUpperCase() === "MEDIUM").length;
    const lowCount = incidents.filter(i => (i.severity || "").toUpperCase() === "LOW").length;
    const avgConfidence = incidents.length > 0
        ? Math.round(incidents.reduce((s, i) => s + (i.confidence || 0), 0) / incidents.length)
        : 0;

    const namespaces = [...new Set(incidents.map(i => i.namespace).filter(Boolean))].sort();

    document.getElementById("page-content").innerHTML = `
        <div class="page-header">
            <h1 class="page-title">Incidents & Alerts</h1>
            <p class="page-subtitle">All AI-detected incidents with root cause analysis</p>
        </div>

        <div class="kpi-grid">
            <div class="kpi-card">
                <div class="kpi-card-header">
                    <div class="kpi-icon purple"><i class="fas fa-robot"></i></div>
                    <span class="kpi-trend up">Total</span>
                </div>
                <div class="kpi-value">${incidents.length}</div>
                <div class="kpi-label">Total Incidents</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-card-header">
                    <div class="kpi-icon red"><i class="fas fa-circle-exclamation"></i></div>
                    <span class="kpi-trend down">Critical</span>
                </div>
                <div class="kpi-value">${criticalCount}</div>
                <div class="kpi-label">Critical Incidents</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-card-header">
                    <div class="kpi-icon green"><i class="fas fa-brain"></i></div>
                    <span class="kpi-trend up"><i class="fas fa-brain"></i> AI</span>
                </div>
                <div class="kpi-value">${avgConfidence}%</div>
                <div class="kpi-label">Avg Confidence</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-card-header">
                    <div class="kpi-icon blue"><i class="fas fa-layer-group"></i></div>
                    <span class="kpi-trend neutral">Namespaces</span>
                </div>
                <div class="kpi-value">${namespaces.length}</div>
                <div class="kpi-label">Affected Namespaces</div>
            </div>
        </div>

        <div class="card mb-2">
            <div class="card-body" style="padding: 16px;">
                <div style="display: flex; gap: 12px; flex-wrap: wrap; align-items: center;">
                    <div style="flex: 1; position: relative; min-width: 250px;">
                        <i class="fas fa-search" style="position: absolute; left: 12px; top: 50%; transform: translateY(-50%); color: var(--text-muted); font-size: 12px;"></i>
                        <input type="text" id="incident-search" placeholder="Search by pod name or root cause..."
                            value="${incidentsState.searchTerm}"
                            oninput="onIncidentSearch(this.value)"
                            style="width: 100%; padding: 8px 12px 8px 32px; background: var(--bg-tertiary); border: 1px solid var(--border-color); border-radius: 8px; color: var(--text-primary); font-size: 13px;">
                    </div>

                    <div style="display: flex; gap: 6px;">
                        <button class="btn btn-sm ${incidentsState.severityFilter === 'ALL' ? 'btn-primary' : 'btn-secondary'}"
                            onclick="setIncidentSeverity('ALL')" style="padding: 6px 14px; font-size: 12px;">All</button>
                        <button class="btn btn-sm ${incidentsState.severityFilter === 'CRITICAL' ? 'btn-primary' : 'btn-secondary'}"
                            onclick="setIncidentSeverity('CRITICAL')" style="padding: 6px 14px; font-size: 12px; color: ${incidentsState.severityFilter === 'CRITICAL' ? '' : 'var(--danger)'};">Critical</button>
                        <button class="btn btn-sm ${incidentsState.severityFilter === 'HIGH' ? 'btn-primary' : 'btn-secondary'}"
                            onclick="setIncidentSeverity('HIGH')" style="padding: 6px 14px; font-size: 12px; color: ${incidentsState.severityFilter === 'HIGH' ? '' : 'var(--warning)'};">High</button>
                        <button class="btn btn-sm ${incidentsState.severityFilter === 'MEDIUM' ? 'btn-primary' : 'btn-secondary'}"
                            onclick="setIncidentSeverity('MEDIUM')" style="padding: 6px 14px; font-size: 12px; color: ${incidentsState.severityFilter === 'MEDIUM' ? '' : 'var(--info)'};">Medium</button>
                        <button class="btn btn-sm ${incidentsState.severityFilter === 'LOW' ? 'btn-primary' : 'btn-secondary'}"
                            onclick="setIncidentSeverity('LOW')" style="padding: 6px 14px; font-size: 12px; color: ${incidentsState.severityFilter === 'LOW' ? '' : 'var(--neon-green)'};">Low</button>
                    </div>

                    ${namespaces.length > 0 ? `
                        <select id="incident-namespace" onchange="onIncidentNamespace(this.value)"
                            style="padding: 8px 12px; background: var(--bg-tertiary); border: 1px solid var(--border-color); border-radius: 8px; color: var(--text-primary); font-size: 13px;">
                            <option value="">All Namespaces</option>
                            ${namespaces.map(ns => `<option value="${ns}" ${incidentsState.namespaceFilter === ns ? 'selected' : ''}>${ns}</option>`).join('')}
                        </select>
                    ` : ''}

                    <button class="btn btn-secondary btn-sm" onclick="exportIncidentsReport()" title="Export Report">
                        <i class="fas fa-download"></i> Export
                    </button>
                </div>

                <div style="margin-top: 12px; display: flex; gap: 16px; color: var(--text-muted); font-size: 12px;">
                    <span>Total: <strong style="color: var(--neon-green);">${incidents.length}</strong></span>
                    <span>Filtered: <strong style="color: var(--text-primary);" id="incident-filtered-count">${incidents.length}</strong></span>
                    <span>Critical: <strong style="color: var(--danger);">${criticalCount}</strong></span>
                    <span>High: <strong style="color: var(--warning);">${highCount}</strong></span>
                </div>
            </div>
        </div>

        <div class="card">
            <div class="card-header">
                <div class="card-title"><i class="fas fa-list"></i> Incident History</div>
                <div class="card-actions">
                    <span id="incident-page-info" class="badge badge-info">Page 1</span>
                </div>
            </div>
            <div id="incidents-list-container" class="card-body">
                ${renderIncidentsList()}
            </div>
        </div>
    `;
}

function renderIncidentsList() {
    const filtered = getFilteredIncidents();
    const total = filtered.length;
    const totalPages = Math.ceil(total / incidentsState.perPage);
    const start = (incidentsState.currentPage - 1) * incidentsState.perPage;
    const end = start + incidentsState.perPage;
    const paginated = filtered.slice(start, end);

    if (paginated.length === 0) {
        return `
            <div style="text-align: center; padding: 60px 20px; color: var(--text-muted);">
                <i class="fas fa-check-circle" style="font-size: 64px; color: var(--neon-green); opacity: 0.3;"></i>
                <p style="margin-top: 16px; font-size: 16px;">No incidents found</p>
                <p style="font-size: 13px; margin-top: 8px;">${incidentsState.searchTerm || incidentsState.severityFilter !== 'ALL' ? 'Try adjusting your filters' : 'Cluster is healthy!'}</p>
            </div>
        `;
    }

    return `
        <div class="incident-list">
            ${paginated.map(inc => renderIncidentCard(inc)).join('')}
        </div>
        ${totalPages > 1 ? `
            <div style="padding: 20px 0 0 0; display: flex; justify-content: center; align-items: center; gap: 8px; border-top: 1px solid var(--border-color); margin-top: 20px;">
                <button class="btn btn-secondary btn-sm" onclick="setIncidentPage(${incidentsState.currentPage - 1})"
                    ${incidentsState.currentPage === 1 ? 'disabled style="opacity: 0.5; cursor: not-allowed;"' : ''}>
                    <i class="fas fa-chevron-left"></i> Previous
                </button>
                <div style="display: flex; gap: 4px;">
                    ${getIncidentPaginationButtons(totalPages)}
                </div>
                <button class="btn btn-secondary btn-sm" onclick="setIncidentPage(${incidentsState.currentPage + 1})"
                    ${incidentsState.currentPage === totalPages ? 'disabled style="opacity: 0.5; cursor: not-allowed;"' : ''}>
                    Next <i class="fas fa-chevron-right"></i>
                </button>
            </div>
        ` : ''}
    `;
}

function renderIncidentCard(inc) {
    const severity = (inc.severity || "UNKNOWN").toUpperCase();
    const confidence = inc.confidence || 0;
    const confidenceColor = confidence >= 80 ? 'var(--neon-green)' : confidence >= 60 ? 'var(--warning)' : 'var(--danger)';

    return `
        <div style="padding: 16px; background: var(--bg-tertiary); border-radius: 8px; margin-bottom: 12px; border-left: 4px solid var(--${getSeverityColor(severity)}); cursor: pointer; transition: all 0.2s ease;"
            onmouseover="this.style.background='var(--bg-hover)'; this.style.transform='translateX(4px)';"
            onmouseout="this.style.background='var(--bg-tertiary)'; this.style.transform='translateX(0)';"
            onclick="viewIncidentDetail('${inc.incident_id}')">
            
            <div style="display: flex; justify-content: space-between; align-items: start; margin-bottom: 10px;">
                <div style="display: flex; align-items: center; gap: 12px;">
                    <div style="width: 40px; height: 40px; border-radius: 8px; background: var(--${getSeverityColor(severity)})22; color: var(--${getSeverityColor(severity)}); display: flex; align-items: center; justify-content: center; font-size: 16px;">
                        <i class="fas fa-cube"></i>
                    </div>
                    <div>
                        <div style="color: var(--text-primary); font-weight: 600; font-size: 14px;">
                            ${inc.pod_name || 'Unknown Pod'}
                        </div>
                        <div style="color: var(--text-muted); font-size: 12px; margin-top: 2px;">
                            <i class="fas fa-folder"></i> ${inc.namespace || 'default'} • 
                            <i class="fas fa-clock"></i> ${formatTime(inc.analyzed_at)}
                        </div>
                    </div>
                </div>
                <div style="display: flex; align-items: center; gap: 8px;">
                    <span class="badge badge-${getSeverityColor(severity)}">${severity}</span>
                    <div style="display: flex; align-items: center; gap: 4px; padding: 4px 8px; background: ${confidenceColor}22; border-radius: 6px; color: ${confidenceColor}; font-size: 11px; font-weight: 600;">
                        <i class="fas fa-chart-line"></i> ${confidence}%
                    </div>
                </div>
            </div>

            <div style="color: var(--text-secondary); font-size: 13px; line-height: 1.5; padding: 8px 12px; background: var(--bg-primary); border-radius: 6px;">
                <strong style="color: var(--neon-green);"><i class="fas fa-bullseye"></i> Root Cause:</strong> ${inc.root_cause || 'N/A'}
            </div>

            <div style="display: flex; justify-content: space-between; align-items: center; margin-top: 10px; font-size: 11px; color: var(--text-muted);">
                <span><i class="fas fa-fingerprint"></i> ${inc.incident_id || 'N/A'}</span>
                <span class="badge badge-secondary">Click to view details <i class="fas fa-arrow-right"></i></span>
            </div>
        </div>
    `;
}

function getFilteredIncidents() {
    let filtered = [...incidentsState.incidents];

    if (incidentsState.severityFilter !== "ALL") {
        filtered = filtered.filter(i => (i.severity || "").toUpperCase() === incidentsState.severityFilter);
    }

    if (incidentsState.searchTerm) {
        const term = incidentsState.searchTerm.toLowerCase();
        filtered = filtered.filter(i =>
            (i.pod_name || "").toLowerCase().includes(term) ||
            (i.root_cause || "").toLowerCase().includes(term)
        );
    }

    if (incidentsState.namespaceFilter) {
        filtered = filtered.filter(i => i.namespace === incidentsState.namespaceFilter);
    }

    const { sortBy, sortOrder } = incidentsState;
    filtered.sort((a, b) => {
        let cmp = 0;
        if (sortBy === "severity") {
            const order = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
            cmp = (order[(a.severity || "").toUpperCase()] || 5) - (order[(b.severity || "").toUpperCase()] || 5);
        } else {
            cmp = (a[sortBy] || "").localeCompare(b[sortBy] || "");
        }
        return sortOrder === "asc" ? cmp : -cmp;
    });

    return filtered;
}

function onIncidentSearch(value) {
    incidentsState.searchTerm = value;
    incidentsState.currentPage = 1;
    refreshIncidentsList();
}

function setIncidentSeverity(severity) {
    incidentsState.severityFilter = severity;
    incidentsState.currentPage = 1;
    renderIncidents();
}

function onIncidentNamespace(value) {
    incidentsState.namespaceFilter = value;
    incidentsState.currentPage = 1;
    refreshIncidentsList();
}

function setIncidentPage(page) {
    incidentsState.currentPage = page;
    refreshIncidentsList();
}

function refreshIncidentsList() {
    const container = document.getElementById("incidents-list-container");
    if (container) {
        container.innerHTML = renderIncidentsList();
    }
    const filteredCount = document.getElementById("incident-filtered-count");
    if (filteredCount) {
        filteredCount.textContent = getFilteredIncidents().length;
    }
    const pageInfo = document.getElementById("incident-page-info");
    if (pageInfo) {
        pageInfo.textContent = `Page ${incidentsState.currentPage}`;
    }
}

function getIncidentPaginationButtons(totalPages) {
    const current = incidentsState.currentPage;
    const pages = [];
    let start = Math.max(1, current - 2);
    let end = Math.min(totalPages, start + 4);
    if (end - start < 4) start = Math.max(1, end - 4);

    for (let i = start; i <= end; i++) {
        pages.push(`
            <button class="btn btn-sm ${i === current ? 'btn-primary' : 'btn-secondary'}"
                onclick="setIncidentPage(${i})" style="min-width: 36px; padding: 6px 10px;">${i}</button>
        `);
    }
    return pages.join('');
}

function exportIncidentsReport() {
    const filtered = getFilteredIncidents();
    const report = {
        generated_at: new Date().toISOString(),
        total: filtered.length,
        filters: {
            severity: incidentsState.severityFilter,
            search: incidentsState.searchTerm,
            namespace: incidentsState.namespaceFilter
        },
        incidents: filtered
    };

    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `kubeguardian_incidents_${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
}

// ============================================================
// SECURITY PAGE - ENHANCED
// ============================================================
async function renderSecurity() {
    const data = await safeFetch(`${API_BASE}/security/all`);
    const imagesData = await safeFetch(`${API_BASE}/security/images`);

    if (!data) {
        document.getElementById("page-content").innerHTML = `
            <div class="page-header"><h1 class="page-title">Security</h1></div>
            <div class="card"><div class="card-body"><p class="text-muted">Security report not available</p></div></div>
        `;
        return;
    }

    securityState.vulnerabilities = data.vulnerabilities || [];
    securityState.kubescapeIssues = data.kubescape_issues || [];
    securityState.misconfigIssues = data.misconfig_issues || [];
    securityState.images = imagesData?.images || [];
    securityState.filteredVulns = [...securityState.vulnerabilities];
    securityState.currentPage = 1;

    const score = data.score || 0;
    const summary = data.summary || {};

    document.getElementById("page-content").innerHTML = `
        <div class="page-header">
            <h1 class="page-title">Security Center</h1>
            <p class="page-subtitle">Comprehensive vulnerability and misconfiguration analysis</p>
        </div>

        <div style="display: grid; grid-template-columns: 280px 1fr; gap: 16px; margin-bottom: 24px;">
            <div class="card" style="border-color: ${getScoreColor(score)}33;">
                <div class="card-body" style="text-align: center; padding: 24px;">
                    <div style="position: relative; width: 160px; height: 160px; margin: 0 auto;">
                        <svg width="160" height="160" viewBox="0 0 160 160" style="transform: rotate(-90deg);">
                            <circle cx="80" cy="80" r="70" fill="none" stroke="#1a1a1a" stroke-width="12"/>
                            <circle cx="80" cy="80" r="70" fill="none" stroke="${getScoreColor(score)}" stroke-width="12"
                                stroke-dasharray="${2 * Math.PI * 70}"
                                stroke-dashoffset="${2 * Math.PI * 70 * (1 - score / 100)}"
                                stroke-linecap="round"
                                style="filter: drop-shadow(0 0 8px ${getScoreColor(score)}); transition: stroke-dashoffset 1s ease;"/>
                        </svg>
                        <div style="position: absolute; top: 50%; left: 50%; transform: translate(-50%, -50%); text-align: center;">
                            <div style="font-size: 42px; font-weight: 800; color: ${getScoreColor(score)}; text-shadow: 0 0 20px ${getScoreColor(score)}66;">
                                ${score}
                            </div>
                            <div style="color: var(--text-muted); font-size: 11px; text-transform: uppercase; margin-top: -4px;">Score</div>
                        </div>
                    </div>
                    <div style="margin-top: 16px; color: ${getScoreColor(score)}; font-weight: 600; font-size: 14px;">
                        ${getScoreLabel(score)}
                    </div>
                </div>
            </div>

            <div style="display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px;">
                <div class="kpi-card" style="border-left: 3px solid var(--danger);">
                    <div class="kpi-card-header"><div class="kpi-icon red"><i class="fas fa-circle-exclamation"></i></div></div>
                    <div class="kpi-value">${summary.critical || 0}</div>
                    <div class="kpi-label">Critical</div>
                </div>
                <div class="kpi-card" style="border-left: 3px solid var(--warning);">
                    <div class="kpi-card-header"><div class="kpi-icon yellow"><i class="fas fa-triangle-exclamation"></i></div></div>
                    <div class="kpi-value">${summary.high || 0}</div>
                    <div class="kpi-label">High</div>
                </div>
                <div class="kpi-card" style="border-left: 3px solid var(--info);">
                    <div class="kpi-card-header"><div class="kpi-icon blue"><i class="fas fa-circle-info"></i></div></div>
                    <div class="kpi-value">${summary.medium || 0}</div>
                    <div class="kpi-label">Medium</div>
                </div>
                <div class="kpi-card" style="border-left: 3px solid var(--neon-green);">
                    <div class="kpi-card-header"><div class="kpi-icon green"><i class="fas fa-circle-check"></i></div></div>
                    <div class="kpi-value">${summary.low || 0}</div>
                    <div class="kpi-label">Low</div>
                </div>
            </div>
        </div>

        <div id="security-tabs" style="display: flex; gap: 8px; margin-bottom: 16px; border-bottom: 1px solid var(--border-color); padding-bottom: 0;">
            ${renderSecurityTabs()}
        </div>

        <div id="security-tab-content">
            ${renderSecurityTabContent()}
        </div>

        <div id="vuln-modal" style="display: none; position: fixed; top: 0; left: 0; width: 100%; height: 100%; background: rgba(0,0,0,0.85); z-index: 1000; justify-content: center; align-items: center;">
            <div id="vuln-modal-content" style="background: var(--bg-secondary); border: 1px solid var(--neon-green); border-radius: 12px; max-width: 700px; width: 90%; max-height: 80vh; overflow-y: auto; box-shadow: 0 0 40px rgba(0, 255, 136, 0.3);"></div>
        </div>
    `;
}

function renderSecurityTabs() {
    const tabs = [
        { id: "overview", label: "Vulnerabilities", icon: "fa-shield-virus", count: securityState.vulnerabilities.length },
        { id: "images", label: "By Image", icon: "fa-layer-group", count: securityState.images.length },
        { id: "misconfig", label: "Misconfigurations", icon: "fa-gears", count: securityState.misconfigIssues.length },
        { id: "kubescape", label: "Kubescape", icon: "fa-shield-halved", count: securityState.kubescapeIssues.length }
    ];

    return tabs.map(tab => `
        <button onclick="switchSecurityTab('${tab.id}')"
            style="background: none; border: none; padding: 12px 20px; cursor: pointer; color: ${securityState.activeTab === tab.id ? 'var(--neon-green)' : 'var(--text-secondary)'}; font-size: 13px; font-weight: 600; border-bottom: 2px solid ${securityState.activeTab === tab.id ? 'var(--neon-green)' : 'transparent'}; transition: all 0.2s ease; display: flex; align-items: center; gap: 8px;">
            <i class="fas ${tab.icon}"></i>
            <span>${tab.label}</span>
            <span class="badge badge-${securityState.activeTab === tab.id ? 'success' : 'secondary'}" style="font-size: 10px;">${tab.count}</span>
        </button>
    `).join('');
}

function switchSecurityTab(tabId) {
    securityState.activeTab = tabId;
    securityState.currentPage = 1;
    const tabsContainer = document.getElementById("security-tabs");
    if (tabsContainer) tabsContainer.innerHTML = renderSecurityTabs();
    const contentContainer = document.getElementById("security-tab-content");
    if (contentContainer) contentContainer.innerHTML = renderSecurityTabContent();
}

function renderSecurityTabContent() {
    switch(securityState.activeTab) {
        case "overview": return renderVulnerabilitiesTab();
        case "images": return renderImagesTab();
        case "misconfig": return renderMisconfigTab();
        case "kubescape": return renderKubescapeTab();
        default: return renderVulnerabilitiesTab();
    }
}

function renderVulnerabilitiesTab() {
    const vulns = getFilteredVulns();
    const total = vulns.length;
    const totalPages = Math.ceil(total / securityState.perPage);
    const start = (securityState.currentPage - 1) * securityState.perPage;
    const end = start + securityState.perPage;
    const paginated = vulns.slice(start, end);

    return `
        <div class="card mb-2">
            <div class="card-body" style="padding: 16px;">
                <div style="display: flex; gap: 12px; flex-wrap: wrap; align-items: center;">
                    <div style="flex: 1; position: relative; min-width: 250px;">
                        <i class="fas fa-search" style="position: absolute; left: 12px; top: 50%; transform: translateY(-50%); color: var(--text-muted); font-size: 12px;"></i>
                        <input type="text" id="vuln-search" placeholder="Search by CVE, package, or title..." value="${securityState.searchTerm}"
                            oninput="onVulnSearch(this.value)"
                            style="width: 100%; padding: 8px 12px 8px 32px; background: var(--bg-tertiary); border: 1px solid var(--border-color); border-radius: 8px; color: var(--text-primary); font-size: 13px;">
                    </div>

                    <div style="display: flex; gap: 6px;">
                        <button class="btn btn-sm ${securityState.severityFilter === 'ALL' ? 'btn-primary' : 'btn-secondary'}"
                            onclick="setSeverityFilter('ALL')" style="padding: 6px 14px; font-size: 12px;">All</button>
                        <button class="btn btn-sm ${securityState.severityFilter === 'CRITICAL' ? 'btn-primary' : 'btn-secondary'}"
                            onclick="setSeverityFilter('CRITICAL')" style="padding: 6px 14px; font-size: 12px; color: ${securityState.severityFilter === 'CRITICAL' ? '' : 'var(--danger)'};">Critical</button>
                        <button class="btn btn-sm ${securityState.severityFilter === 'HIGH' ? 'btn-primary' : 'btn-secondary'}"
                            onclick="setSeverityFilter('HIGH')" style="padding: 6px 14px; font-size: 12px; color: ${securityState.severityFilter === 'HIGH' ? '' : 'var(--warning)'};">High</button>
                        <button class="btn btn-sm ${securityState.severityFilter === 'MEDIUM' ? 'btn-primary' : 'btn-secondary'}"
                            onclick="setSeverityFilter('MEDIUM')" style="padding: 6px 14px; font-size: 12px; color: ${securityState.severityFilter === 'MEDIUM' ? '' : 'var(--info)'};">Medium</button>
                        <button class="btn btn-sm ${securityState.severityFilter === 'LOW' ? 'btn-primary' : 'btn-secondary'}"
                            onclick="setSeverityFilter('LOW')" style="padding: 6px 14px; font-size: 12px; color: ${securityState.severityFilter === 'LOW' ? '' : 'var(--neon-green)'};">Low</button>
                    </div>

                    <button class="btn btn-secondary btn-sm" onclick="exportSecurityReport()" title="Export Report">
                        <i class="fas fa-download"></i> Export
                    </button>
                </div>

                <div style="margin-top: 12px; display: flex; gap: 16px; color: var(--text-muted); font-size: 12px;">
                    <span>Total: <strong style="color: var(--neon-green);">${total}</strong></span>
                    <span>Showing: <strong style="color: var(--text-primary);">${paginated.length}</strong> results</span>
                    <span>Page: <strong style="color: var(--text-primary);">${securityState.currentPage} / ${totalPages || 1}</strong></span>
                </div>
            </div>
        </div>

        <div class="card">
            <div class="table-container">
                <table>
                    <thead>
                        <tr>
                            <th onclick="sortVulns('severity')" style="cursor: pointer; user-select: none;">
                                Severity ${getSortIcon('severity')}
                            </th>
                            <th onclick="sortVulns('vulnerability_id')" style="cursor: pointer; user-select: none;">
                                CVE ID ${getSortIcon('vulnerability_id')}
                            </th>
                            <th onclick="sortVulns('package')" style="cursor: pointer; user-select: none;">
                                Package ${getSortIcon('package')}
                            </th>
                            <th>Installed</th>
                            <th>Fixed</th>
                            <th onclick="sortVulns('image')" style="cursor: pointer; user-select: none;">
                                Image ${getSortIcon('image')}
                            </th>
                            <th style="text-align: right;">Action</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${paginated.length === 0 ? `
                            <tr><td colspan="7" style="text-align: center; color: var(--text-muted); padding: 40px;">
                                <i class="fas fa-check-circle" style="font-size: 32px; color: var(--neon-green); opacity: 0.5;"></i>
                                <p style="margin-top: 8px;">No vulnerabilities match your filters</p>
                            </td></tr>
                        ` : paginated.map(v => `
                            <tr style="cursor: pointer;" onclick="viewVulnerability('${v.vulnerability_id}', '${v.package}', '${(v.image || '').replace(/'/g, "\\'")}')">
                                <td><span class="badge badge-${getSeverityColor(v.severity)}">${v.severity || 'UNKNOWN'}</span></td>
                                <td style="color: var(--neon-green); font-family: monospace; font-size: 12px;">${v.vulnerability_id || 'N/A'}</td>
                                <td style="color: var(--text-primary); font-weight: 500;">${v.package || 'N/A'}</td>
                                <td style="font-family: monospace; font-size: 11px; color: var(--text-muted);">${v.installed_version || 'N/A'}</td>
                                <td style="font-family: monospace; font-size: 11px; color: ${v.fixed_version ? 'var(--neon-green)' : 'var(--text-muted)'};">
                                    ${v.fixed_version || 'Not fixed'}
                                </td>
                                <td style="font-size: 11px; color: var(--text-secondary); word-break: break-all; max-width: 200px;">
                                    ${shortenImage(v.image || 'N/A')}
                                </td>
                                <td style="text-align: right;">
                                    <button class="btn btn-secondary btn-sm" onclick="event.stopPropagation(); viewVulnerability('${v.vulnerability_id}', '${v.package}', '${(v.image || '').replace(/'/g, "\\'")}')">
                                        <i class="fas fa-eye"></i>
                                    </button>
                                </td>
                            </tr>
                        `).join('')}
                    </tbody>
                </table>
            </div>

            ${totalPages > 1 ? `
                <div style="padding: 16px; display: flex; justify-content: center; align-items: center; gap: 8px; border-top: 1px solid var(--border-color);">
                    <button class="btn btn-secondary btn-sm" onclick="setVulnPage(${securityState.currentPage - 1})"
                        ${securityState.currentPage === 1 ? 'disabled style="opacity: 0.5; cursor: not-allowed;"' : ''}>
                        <i class="fas fa-chevron-left"></i> Previous
                    </button>

                    <div style="display: flex; gap: 4px;">
                        ${getPaginationButtons(totalPages)}
                    </div>

                    <button class="btn btn-secondary btn-sm" onclick="setVulnPage(${securityState.currentPage + 1})"
                        ${securityState.currentPage === totalPages ? 'disabled style="opacity: 0.5; cursor: not-allowed;"' : ''}>
                        Next <i class="fas fa-chevron-right"></i>
                    </button>
                </div>
            ` : ''}
        </div>
    `;
}

function getFilteredVulns() {
    let filtered = [...securityState.vulnerabilities];

    if (securityState.severityFilter !== "ALL") {
        filtered = filtered.filter(v => (v.severity || "").toUpperCase() === securityState.severityFilter);
    }

    if (securityState.searchTerm) {
        const term = securityState.searchTerm.toLowerCase();
        filtered = filtered.filter(v =>
            (v.vulnerability_id || "").toLowerCase().includes(term) ||
            (v.package || "").toLowerCase().includes(term) ||
            (v.title || "").toLowerCase().includes(term)
        );
    }

    const { sortBy, sortOrder } = securityState;
    const severityOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, UNKNOWN: 4 };

    filtered.sort((a, b) => {
        let cmp = 0;
        if (sortBy === "severity") {
            cmp = (severityOrder[(a.severity || "").toUpperCase()] || 5) - (severityOrder[(b.severity || "").toUpperCase()] || 5);
        } else {
            cmp = (a[sortBy] || "").localeCompare(b[sortBy] || "");
        }
        return sortOrder === "asc" ? cmp : -cmp;
    });

    return filtered;
}

function onVulnSearch(value) {
    securityState.searchTerm = value;
    securityState.currentPage = 1;
    refreshSecurityTab();
}

function setSeverityFilter(severity) {
    securityState.severityFilter = severity;
    securityState.currentPage = 1;
    refreshSecurityTab();
}

function setVulnPage(page) {
    securityState.currentPage = page;
    refreshSecurityTab();
}

function sortVulns(field) {
    if (securityState.sortBy === field) {
        securityState.sortOrder = securityState.sortOrder === "asc" ? "desc" : "asc";
    } else {
        securityState.sortBy = field;
        securityState.sortOrder = "desc";
    }
    refreshSecurityTab();
}

function getSortIcon(field) {
    if (securityState.sortBy !== field) return '<i class="fas fa-sort" style="opacity: 0.3;"></i>';
    return securityState.sortOrder === "asc"
        ? '<i class="fas fa-sort-up" style="color: var(--neon-green);"></i>'
        : '<i class="fas fa-sort-down" style="color: var(--neon-green);"></i>';
}

function refreshSecurityTab() {
    const content = document.getElementById("security-tab-content");
    if (content) {
        content.innerHTML = renderSecurityTabContent();
    }
}

function getPaginationButtons(totalPages) {
    const current = securityState.currentPage;
    const pages = [];
    let start = Math.max(1, current - 2);
    let end = Math.min(totalPages, start + 4);
    if (end - start < 4) start = Math.max(1, end - 4);

    for (let i = start; i <= end; i++) {
        pages.push(`
            <button class="btn btn-sm ${i === current ? 'btn-primary' : 'btn-secondary'}"
                onclick="setVulnPage(${i})" style="min-width: 36px; padding: 6px 10px;">${i}</button>
        `);
    }
    return pages.join('');
}

function shortenImage(img) {
    if (!img) return 'N/A';
    const parts = img.split('/');
    return parts[parts.length - 1];
}

function viewVulnerability(vulnId, pkg, image) {
    const vuln = securityState.vulnerabilities.find(v =>
        v.vulnerability_id === vulnId && v.package === pkg && (v.image || '') === (image || '')
    );

    if (!vuln) return;

    const modal = document.getElementById("vuln-modal");
    const content = document.getElementById("vuln-modal-content");

    content.innerHTML = `
        <div style="padding: 24px;">
            <div style="display: flex; justify-content: space-between; align-items: start; margin-bottom: 20px;">
                <div>
                    <div style="display: flex; align-items: center; gap: 12px; margin-bottom: 8px;">
                        <span class="badge badge-${getSeverityColor(vuln.severity)}" style="font-size: 12px; padding: 6px 12px;">
                            ${vuln.severity || 'UNKNOWN'}
                        </span>
                        <span style="font-family: monospace; font-size: 16px; color: var(--neon-green); font-weight: 700;">
                            ${vuln.vulnerability_id || 'N/A'}
                        </span>
                    </div>
                    <div style="color: var(--text-secondary); font-size: 13px;">
                        ${vuln.title || 'No title available'}
                    </div>
                </div>
                <button onclick="closeVulnModal()" style="background: none; border: none; color: var(--text-muted); cursor: pointer; font-size: 20px;">
                    <i class="fas fa-times"></i>
                </button>
            </div>

            <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 20px;">
                <div style="padding: 12px; background: var(--bg-tertiary); border-radius: 8px;">
                    <div style="color: var(--text-muted); font-size: 11px; text-transform: uppercase; margin-bottom: 4px;">Package</div>
                    <div style="color: var(--text-primary); font-weight: 600;">${vuln.package || 'N/A'}</div>
                </div>
                <div style="padding: 12px; background: var(--bg-tertiary); border-radius: 8px;">
                    <div style="color: var(--text-muted); font-size: 11px; text-transform: uppercase; margin-bottom: 4px;">Installed Version</div>
                    <div style="color: var(--text-primary); font-family: monospace;">${vuln.installed_version || 'N/A'}</div>
                </div>
                <div style="padding: 12px; background: var(--bg-tertiary); border-radius: 8px;">
                    <div style="color: var(--text-muted); font-size: 11px; text-transform: uppercase; margin-bottom: 4px;">Fixed Version</div>
                    <div style="color: ${vuln.fixed_version ? 'var(--neon-green)' : 'var(--text-muted)'}; font-family: monospace; font-weight: 600;">
                        ${vuln.fixed_version || 'Not yet fixed'}
                    </div>
                </div>
                <div style="padding: 12px; background: var(--bg-tertiary); border-radius: 8px;">
                    <div style="color: var(--text-muted); font-size: 11px; text-transform: uppercase; margin-bottom: 4px;">Image</div>
                    <div style="color: var(--text-primary); font-size: 12px; word-break: break-all;">${vuln.image || 'N/A'}</div>
                </div>
            </div>

            ${vuln.description ? `
            <div style="margin-bottom: 20px;">
                <div style="color: var(--text-muted); font-size: 11px; text-transform: uppercase; margin-bottom: 8px;">Description</div>
                <div style="color: var(--text-secondary); font-size: 13px; line-height: 1.6; padding: 12px; background: var(--bg-tertiary); border-radius: 8px;">
                    ${vuln.description}
                </div>
            </div>
            ` : ''}

            ${vuln.target ? `
            <div style="margin-bottom: 20px;">
                <div style="color: var(--text-muted); font-size: 11px; text-transform: uppercase; margin-bottom: 8px;">Target</div>
                <div style="color: var(--text-secondary); font-family: monospace; font-size: 12px; padding: 8px; background: var(--bg-tertiary); border-radius: 6px;">
                    ${vuln.target}
                </div>
            </div>
            ` : ''}

            <div style="display: flex; gap: 12px; justify-content: flex-end;">
                <button class="btn btn-secondary" onclick="closeVulnModal()">Close</button>
                ${vuln.fixed_version ? `
                    <button class="btn btn-primary" onclick="copyFixCommand('${vuln.package}', '${vuln.fixed_version}')">
                        <i class="fas fa-copy"></i> Copy Fix Command
                    </button>
                ` : ''}
            </div>
        </div>
    `;

    modal.style.display = "flex";
}

function closeVulnModal() {
    const modal = document.getElementById("vuln-modal");
    if (modal) modal.style.display = "none";
}

function copyFixCommand(pkg, version) {
    const cmd = `# Update ${pkg} to ${version}\n# Rebuild container image with updated package`;
    navigator.clipboard.writeText(cmd);
    alert("Fix command copied to clipboard!");
}

function renderImagesTab() {
    const images = securityState.images;

    if (images.length === 0) {
        return `<div class="card"><div class="card-body" style="text-align: center; padding: 60px; color: var(--text-muted);">
            <i class="fas fa-layer-group" style="font-size: 48px; opacity: 0.3;"></i>
            <p style="margin-top: 16px;">No image data available</p>
        </div></div>`;
    }

    return `
        <div class="card">
            <div class="card-header">
                <div class="card-title"><i class="fas fa-layer-group"></i> Vulnerabilities by Image (${images.length})</div>
            </div>
            <div class="table-container">
                <table>
                    <thead>
                        <tr>
                            <th>Image</th>
                            <th style="text-align: center;">Total</th>
                            <th style="text-align: center;">Critical</th>
                            <th style="text-align: center;">High</th>
                            <th style="text-align: center;">Medium</th>
                            <th style="text-align: center;">Low</th>
                            <th style="text-align: right;">Action</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${images.map(img => `
                            <tr>
                                <td style="color: var(--text-primary); font-family: monospace; font-size: 12px; word-break: break-all; max-width: 400px;">
                                    <i class="fas fa-cube" style="color: var(--neon-green);"></i> ${img.image}
                                </td>
                                <td style="text-align: center; font-weight: 700; color: var(--text-primary);">${img.total_vulnerabilities}</td>
                                <td style="text-align: center;"><span class="badge badge-danger">${img.critical}</span></td>
                                <td style="text-align: center;"><span class="badge badge-warning">${img.high}</span></td>
                                <td style="text-align: center;"><span class="badge badge-info">${img.medium}</span></td>
                                <td style="text-align: center;"><span class="badge badge-success">${img.low}</span></td>
                                <td style="text-align: right;">
                                    <button class="btn btn-secondary btn-sm" onclick="filterByImage('${img.image.replace(/'/g, "\\'")}')">
                                        <i class="fas fa-filter"></i> Filter
                                    </button>
                                </td>
                            </tr>
                        `).join('')}
                    </tbody>
                </table>
            </div>
        </div>
    `;
}

function filterByImage(image) {
    securityState.searchTerm = image.split('/').pop();
    securityState.activeTab = "overview";
    securityState.currentPage = 1;
    const tabsContainer = document.getElementById("security-tabs");
    if (tabsContainer) tabsContainer.innerHTML = renderSecurityTabs();
    const contentContainer = document.getElementById("security-tab-content");
    if (contentContainer) contentContainer.innerHTML = renderSecurityTabContent();
}

function renderMisconfigTab() {
    const issues = securityState.misconfigIssues;

    if (issues.length === 0) {
        return `<div class="card"><div class="card-body" style="text-align: center; padding: 60px; color: var(--text-muted);">
            <i class="fas fa-check-circle" style="font-size: 48px; color: var(--neon-green); opacity: 0.5;"></i>
            <p style="margin-top: 16px;">No misconfigurations found</p>
        </div></div>`;
    }

    return `
        <div class="card">
            <div class="card-header">
                <div class="card-title"><i class="fas fa-gears"></i> Misconfigurations (${issues.length})</div>
            </div>
            <div class="card-body">
                ${issues.map(issue => `
                    <div style="padding: 16px; background: var(--bg-tertiary); border-radius: 8px; margin-bottom: 12px; border-left: 3px solid var(--${getSeverityColor(issue.severity)});">
                        <div style="display: flex; justify-content: space-between; align-items: start; margin-bottom: 8px;">
                            <div>
                                <div style="color: var(--text-primary); font-weight: 600; font-size: 14px;">
                                    <i class="fas fa-exclamation-triangle" style="color: var(--${getSeverityColor(issue.severity)});"></i>
                                    ${issue.type || 'Unknown issue'}
                                </div>
                                <div style="color: var(--text-muted); font-size: 12px; margin-top: 4px;">
                                    ${issue.namespace ? `<i class="fas fa-folder"></i> ${issue.namespace}` : ''}
                                    ${issue.pod ? ` • <i class="fas fa-cube"></i> ${issue.pod}` : ''}
                                </div>
                            </div>
                            <span class="badge badge-${getSeverityColor(issue.severity)}">${issue.severity}</span>
                        </div>
                        <div style="color: var(--text-secondary); font-size: 13px; line-height: 1.5;">
                            ${issue.message || 'No description'}
                        </div>
                    </div>
                `).join('')}
            </div>
        </div>
    `;
}

function renderKubescapeTab() {
    const issues = securityState.kubescapeIssues;

    if (issues.length === 0) {
        return `<div class="card"><div class="card-body" style="text-align: center; padding: 60px; color: var(--text-muted);">
            <i class="fas fa-shield-halved" style="font-size: 48px; color: var(--neon-green); opacity: 0.5;"></i>
            <p style="margin-top: 16px;">No Kubescape findings</p>
        </div></div>`;
    }

    return `
        <div class="card">
            <div class="card-header">
                <div class="card-title"><i class="fas fa-shield-halved"></i> Kubescape Findings (${issues.length})</div>
            </div>
            <div class="card-body">
                ${issues.map(issue => `
                    <div style="padding: 16px; background: var(--bg-tertiary); border-radius: 8px; margin-bottom: 12px; border-left: 3px solid var(--${getSeverityColor(issue.severity)});">
                        <div style="display: flex; justify-content: space-between; align-items: start; margin-bottom: 8px;">
                            <div style="color: var(--text-primary); font-weight: 600; font-size: 14px;">
                                <i class="fas fa-shield-halved" style="color: var(--neon-green);"></i>
                                ${issue.name || issue.control_id || 'Unknown control'}
                            </div>
                            <span class="badge badge-${getSeverityColor(issue.severity)}">${issue.severity || 'UNKNOWN'}</span>
                        </div>
                        ${issue.description ? `
                            <div style="color: var(--text-secondary); font-size: 13px; line-height: 1.5;">
                                ${issue.description}
                            </div>
                        ` : ''}
                        ${issue.failed_resources ? `
                            <div style="color: var(--text-muted); font-size: 12px; margin-top: 8px;">
                                <i class="fas fa-exclamation-circle"></i> ${issue.failed_resources} failed resources
                            </div>
                        ` : ''}
                    </div>
                `).join('')}
            </div>
        </div>
    `;
}

function exportSecurityReport() {
    const report = {
        generated_at: new Date().toISOString(),
        vulnerabilities: securityState.vulnerabilities,
        kubescape_issues: securityState.kubescapeIssues,
        misconfig_issues: securityState.misconfigIssues,
        images: securityState.images
    };

    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `kubeguardian_security_report_${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
}

function getScoreColor(score) {
    if (score >= 80) return '#00ff88';
    if (score >= 60) return '#ffaa00';
    if (score >= 40) return '#ff8844';
    return '#ff3366';
}

function getScoreLabel(score) {
    if (score >= 80) return 'Excellent';
    if (score >= 60) return 'Good';
    if (score >= 40) return 'Fair';
    if (score >= 20) return 'Poor';
    return 'Critical';
}

// ============================================================
// LOGS PAGE - LIVE VIEWER
// ============================================================
async function renderLogs() {
    const data = await safeFetch(`${API_BASE}/logs/pods`);
    const pods = data?.pods || [];

    document.getElementById("page-content").innerHTML = `
        <div class="page-header">
            <h1 class="page-title">Live Logs</h1>
            <p class="page-subtitle">Real-time log streaming from any pod</p>
        </div>

        <div class="card mb-2">
            <div class="card-body">
                <div style="display: grid; grid-template-columns: 2fr 1fr 1fr auto auto auto; gap: 12px; align-items: end;">
                    <div>
                        <label style="display: block; color: var(--text-muted); font-size: 11px; text-transform: uppercase; margin-bottom: 6px;">Pod</label>
                        <select id="log-pod-select" onchange="onLogPodChange()"
                            style="width: 100%; padding: 8px 12px; background: var(--bg-tertiary); border: 1px solid var(--border-color); border-radius: 8px; color: var(--text-primary); font-size: 13px;">
                            <option value="">-- Select a pod --</option>
                            ${pods.map(p => `
                                <option value="${p.name}" data-namespace="${p.namespace}">
                                    ${p.name} (${p.namespace})
                                </option>
                            `).join('')}
                        </select>
                    </div>

                    <div>
                        <label style="display: block; color: var(--text-muted); font-size: 11px; text-transform: uppercase; margin-bottom: 6px;">Lines</label>
                        <select id="log-lines-select" onchange="onLogLinesChange()"
                            style="width: 100%; padding: 8px 12px; background: var(--bg-tertiary); border: 1px solid var(--border-color); border-radius: 8px; color: var(--text-primary); font-size: 13px;">
                            <option value="50">50</option>
                            <option value="100" selected>100</option>
                            <option value="200">200</option>
                            <option value="500">500</option>
                            <option value="1000">1000</option>
                        </select>
                    </div>

                    <div>
                        <label style="display: block; color: var(--text-muted); font-size: 11px; text-transform: uppercase; margin-bottom: 6px;">Container</label>
                        <select id="log-container-select" onchange="onLogContainerChange()"
                            style="width: 100%; padding: 8px 12px; background: var(--bg-tertiary); border: 1px solid var(--border-color); border-radius: 8px; color: var(--text-primary); font-size: 13px;">
                            <option value="">All</option>
                        </select>
                    </div>

                    <button class="btn btn-primary" onclick="fetchAndRenderLogs()" title="Refresh Now">
                        <i class="fas fa-rotate"></i>
                    </button>

                    <button id="log-auto-btn" class="btn btn-secondary" onclick="toggleAutoRefresh()" title="Toggle Auto-Refresh">
                        <i class="fas fa-play"></i> Live
                    </button>

                    <button class="btn btn-secondary" onclick="downloadLogs()" title="Download Logs">
                        <i class="fas fa-download"></i>
                    </button>
                </div>

                <div style="display: flex; gap: 12px; margin-top: 12px; align-items: center;">
                    <div style="flex: 1; position: relative;">
                        <i class="fas fa-search" style="position: absolute; left: 12px; top: 50%; transform: translateY(-50%); color: var(--text-muted); font-size: 12px;"></i>
                        <input type="text" id="log-search" placeholder="Search logs..." oninput="onLogSearch()"
                            style="width: 100%; padding: 8px 12px 8px 32px; background: var(--bg-tertiary); border: 1px solid var(--border-color); border-radius: 8px; color: var(--text-primary); font-size: 13px;">
                    </div>

                    <label style="display: flex; align-items: center; gap: 6px; color: var(--text-secondary); font-size: 12px; cursor: pointer;">
                        <input type="checkbox" id="log-autoscroll" checked onchange="onAutoScrollChange()" style="cursor: pointer;">
                        Auto-scroll
                    </label>

                    <span id="log-status" style="color: var(--text-muted); font-size: 12px;">Ready</span>
                </div>
            </div>
        </div>

        <div class="card">
            <div class="card-header">
                <div class="card-title">
                    <i class="fas fa-file-lines"></i>
                    <span id="log-title">No pod selected</span>
                </div>
                <div class="card-actions">
                    <span id="log-line-count" class="badge badge-info">0 lines</span>
                </div>
            </div>
            <div class="card-body" style="padding: 0;">
                <div id="log-viewer" style="background: var(--bg-primary); padding: 16px; max-height: 600px; overflow-y: auto; font-family: 'SF Mono', Monaco, monospace; font-size: 12px; line-height: 1.7;">
                    <div style="text-align: center; color: var(--text-muted); padding: 60px 20px;">
                        <i class="fas fa-file-lines" style="font-size: 48px; opacity: 0.3;"></i>
                        <p style="margin-top: 16px;">Select a pod from the dropdown above to view its logs</p>
                    </div>
                </div>
            </div>
        </div>
    `;

    if (logsState.refreshInterval) {
        clearInterval(logsState.refreshInterval);
        logsState.refreshInterval = null;
    }
}

function onLogPodChange() {
    const select = document.getElementById("log-pod-select");
    const selectedOption = select.options[select.selectedIndex];
    const podName = select.value;
    const namespace = selectedOption.dataset.namespace;

    logsState.selectedPod = podName;
    logsState.selectedNamespace = namespace;

    document.getElementById("log-title").textContent = podName || "No pod selected";

    if (podName) {
        fetchContainers(podName, namespace);
        fetchAndRenderLogs();
    } else {
        document.getElementById("log-viewer").innerHTML = `
            <div style="text-align: center; color: var(--text-muted); padding: 60px 20px;">
                <i class="fas fa-file-lines" style="font-size: 48px; opacity: 0.3;"></i>
                <p style="margin-top: 16px;">Select a pod to view its logs</p>
            </div>
        `;
    }
}

async function fetchContainers(podName, namespace) {
    const data = await safeFetch(`${API_BASE}/logs/${podName}/containers?namespace=${namespace}`);
    const containerSelect = document.getElementById("log-container-select");
    if (data && data.containers) {
        containerSelect.innerHTML = '<option value="">All</option>' +
            data.containers.map(c => `<option value="${c}">${c}</option>`).join('');
    }
}

function onLogLinesChange() {
    logsState.lineCount = parseInt(document.getElementById("log-lines-select").value);
    if (logsState.selectedPod) fetchAndRenderLogs();
}

function onLogContainerChange() {
    logsState.selectedContainer = document.getElementById("log-container-select").value || null;
    if (logsState.selectedPod) fetchAndRenderLogs();
}

function onLogSearch() {
    logsState.searchFilter = document.getElementById("log-search").value.toLowerCase();
    renderLogLines();
}

function onAutoScrollChange() {
    logsState.autoScroll = document.getElementById("log-autoscroll").checked;
}

async function fetchAndRenderLogs() {
    if (!logsState.selectedPod) return;

    const statusEl = document.getElementById("log-status");
    if (statusEl) statusEl.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Fetching...';

    let url = `${API_BASE}/logs/${logsState.selectedPod}?namespace=${logsState.selectedNamespace}&lines=${logsState.lineCount}`;
    if (logsState.selectedContainer) {
        url += `&container=${logsState.selectedContainer}`;
    }

    const data = await safeFetch(url);

    if (!data || data.error) {
        if (statusEl) statusEl.innerHTML = '<span style="color: var(--danger);">Error fetching logs</span>';
        return;
    }

    window.currentLogData = data.logs || [];
    renderLogLines();

    if (statusEl) {
        const now = new Date().toLocaleTimeString();
        statusEl.innerHTML = `<i class="fas fa-check-circle" style="color: var(--neon-green);"></i> Updated at ${now}`;
    }

    const lineCountEl = document.getElementById("log-line-count");
    if (lineCountEl) {
        const filtered = logsState.searchFilter
            ? window.currentLogData.filter(l => l.content.toLowerCase().includes(logsState.searchFilter))
            : window.currentLogData;
        lineCountEl.textContent = `${filtered.length} lines`;
    }
}

function renderLogLines() {
    const viewer = document.getElementById("log-viewer");
    if (!viewer) return;

    const data = window.currentLogData || [];
    const filter = logsState.searchFilter;

    const filtered = filter
        ? data.filter(l => l.content.toLowerCase().includes(filter))
        : data;

    if (filtered.length === 0) {
        viewer.innerHTML = `
            <div style="text-align: center; color: var(--text-muted); padding: 60px 20px;">
                <i class="fas fa-search" style="font-size: 48px; opacity: 0.3;"></i>
                <p style="margin-top: 16px;">${filter ? 'No logs match your search' : 'No logs available'}</p>
            </div>
        `;
        return;
    }

    viewer.innerHTML = filtered.map(line => {
        let color = 'var(--text-secondary)';
        let bg = 'transparent';

        if (line.severity === 'error') {
            color = '#ff6688';
            bg = 'rgba(255, 51, 102, 0.05)';
        } else if (line.severity === 'warning') {
            color = '#ffcc44';
            bg = 'rgba(255, 170, 0, 0.05)';
        } else if (line.severity === 'debug') {
            color = '#8888aa';
        } else {
            color = '#00ff88';
        }

        let content = escapeHtml(line.content);
        if (filter) {
            const regex = new RegExp(`(${escapeRegex(filter)})`, 'gi');
            content = content.replace(regex, '<mark style="background: var(--neon-green); color: #000; padding: 1px 2px; border-radius: 2px;">$1</mark>');
        }

        return `<div style="display: flex; gap: 12px; padding: 2px 8px; border-radius: 4px; background: ${bg};">
            <span style="color: var(--text-muted); user-select: none; min-width: 40px; text-align: right;">${line.line_number}</span>
            <span style="color: ${color}; white-space: pre-wrap; word-break: break-word; flex: 1;">${content}</span>
        </div>`;
    }).join('');

    if (logsState.autoScroll) {
        viewer.scrollTop = viewer.scrollHeight;
    }
}

function escapeRegex(str) {
    return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function toggleAutoRefresh() {
    const btn = document.getElementById("log-auto-btn");
    if (!btn) return;

    if (logsState.autoRefresh) {
        if (logsState.refreshInterval) {
            clearInterval(logsState.refreshInterval);
            logsState.refreshInterval = null;
        }
        logsState.autoRefresh = false;
        btn.classList.remove("btn-primary");
        btn.classList.add("btn-secondary");
        btn.innerHTML = '<i class="fas fa-play"></i> Live';
    } else {
        if (!logsState.selectedPod) {
            alert("Please select a pod first");
            return;
        }
        logsState.autoRefresh = true;
        logsState.refreshInterval = setInterval(fetchAndRenderLogs, 3000);
        btn.classList.remove("btn-secondary");
        btn.classList.add("btn-primary");
        btn.innerHTML = '<i class="fas fa-pause"></i> Pause';
        fetchAndRenderLogs();
    }
}

function downloadLogs() {
    if (!logsState.selectedPod || !window.currentLogData) {
        alert("No logs to download");
        return;
    }

    const content = window.currentLogData.map(l => l.content).join("\n");
    const blob = new Blob([content], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${logsState.selectedPod}_${new Date().toISOString().slice(0, 19).replace(/:/g, "-")}.log`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
}

// ============================================================
// AI ASSISTANT PAGE (Phase 8)
// ============================================================
async function renderAIAssistant() {
    const user = getCurrentUser();
    const userName = user?.full_name || user?.username || "there";
    
    document.getElementById("page-content").innerHTML = `
        <div class="page-header">
            <h1 class="page-title">AI Assistant</h1>
            <p class="page-subtitle">Your intelligent Kubernetes co-pilot</p>
        </div>

        <!-- Hero Card -->
        <div class="card mb-3" style="border-color: var(--neon-green); background: linear-gradient(135deg, rgba(0, 255, 136, 0.05), rgba(0, 212, 255, 0.02));">
            <div class="card-body" style="padding: 40px; text-align: center;">
                <div style="width: 80px; height: 80px; margin: 0 auto 20px; border-radius: 20px; background: linear-gradient(135deg, var(--neon-green), var(--neon-green-dim)); display: flex; align-items: center; justify-content: center; font-size: 40px; color: #000000; box-shadow: 0 0 40px var(--neon-green-glow);">
                    <i class="fas fa-robot"></i>
                </div>
                <h2 style="font-size: 24px; font-weight: 700; color: var(--text-primary); margin-bottom: 8px;">
                    Hello, ${userName}! 👋
                </h2>
                <p style="color: var(--text-secondary); font-size: 14px; max-width: 600px; margin: 0 auto 24px;">
                    I'm your AI-powered Kubernetes assistant. I can help you investigate incidents, analyze cluster health, 
                    identify security issues, and answer any questions about your infrastructure.
                </p>
                <button class="btn btn-primary" onclick="toggleChat()" style="padding: 12px 28px; font-size: 14px;">
                    <i class="fas fa-comments"></i> Start Chatting
                </button>
            </div>
        </div>

        <!-- What I Can Do -->
        <h3 style="font-size: 16px; font-weight: 700; color: var(--text-primary); margin-bottom: 16px;">
            <i class="fas fa-sparkles" style="color: var(--neon-green);"></i> What I Can Do
        </h3>

        <div class="grid-3 mb-3">
            <div class="card" style="cursor: pointer;" onclick="startAIChatWith('What is the overall cluster health?')">
                <div class="card-body" style="text-align: center; padding: 24px;">
                    <div class="kpi-icon green" style="margin: 0 auto 12px;">
                        <i class="fas fa-heart-pulse"></i>
                    </div>
                    <h4 style="font-size: 14px; font-weight: 600; color: var(--text-primary); margin-bottom: 6px;">
                        Cluster Health
                    </h4>
                    <p style="font-size: 12px; color: var(--text-muted); line-height: 1.5;">
                        Ask me about the current health status of your cluster
                    </p>
                </div>
            </div>

            <div class="card" style="cursor: pointer;" onclick="startAIChatWith('Are there any failing pods right now?')">
                <div class="card-body" style="text-align: center; padding: 24px;">
                    <div class="kpi-icon red" style="margin: 0 auto 12px;">
                        <i class="fas fa-triangle-exclamation"></i>
                    </div>
                    <h4 style="font-size: 14px; font-weight: 600; color: var(--text-primary); margin-bottom: 6px;">
                        Diagnose Failures
                    </h4>
                    <p style="font-size: 12px; color: var(--text-muted); line-height: 1.5;">
                        I can find failing pods and identify root causes
                    </p>
                </div>
            </div>

            <div class="card" style="cursor: pointer;" onclick="startAIChatWith('What is the security score of my cluster?')">
                <div class="card-body" style="text-align: center; padding: 24px;">
                    <div class="kpi-icon yellow" style="margin: 0 auto 12px;">
                        <i class="fas fa-shield-virus"></i>
                    </div>
                    <h4 style="font-size: 14px; font-weight: 600; color: var(--text-primary); margin-bottom: 6px;">
                        Security Analysis
                    </h4>
                    <p style="font-size: 12px; color: var(--text-muted); line-height: 1.5;">
                        I can explain vulnerabilities and misconfigurations
                    </p>
                </div>
            </div>

            <div class="card" style="cursor: pointer;" onclick="startAIChatWith('Show me the recent incidents')">
                <div class="card-body" style="text-align: center; padding: 24px;">
                    <div class="kpi-icon purple" style="margin: 0 auto 12px;">
                        <i class="fas fa-robot"></i>
                    </div>
                    <h4 style="font-size: 14px; font-weight: 600; color: var(--text-primary); margin-bottom: 6px;">
                        Incident History
                    </h4>
                    <p style="font-size: 12px; color: var(--text-muted); line-height: 1.5;">
                        I can summarize past incidents and their fixes
                    </p>
                </div>
            </div>

            <div class="card" style="cursor: pointer;" onclick="startAIChatWith('Explain how Kubernetes works')">
                <div class="card-body" style="text-align: center; padding: 24px;">
                    <div class="kpi-icon blue" style="margin: 0 auto 12px;">
                        <i class="fas fa-graduation-cap"></i>
                    </div>
                    <h4 style="font-size: 14px; font-weight: 600; color: var(--text-primary); margin-bottom: 6px;">
                        Learn Kubernetes
                    </h4>
                    <p style="font-size: 12px; color: var(--text-muted); line-height: 1.5;">
                        Ask me to explain any Kubernetes concept
                    </p>
                </div>
            </div>

            <div class="card" style="cursor: pointer;" onclick="startAIChatWith('What can you help me with?')">
                <div class="card-body" style="text-align: center; padding: 24px;">
                    <div class="kpi-icon pink" style="margin: 0 auto 12px;">
                        <i class="fas fa-question-circle"></i>
                    </div>
                    <h4 style="font-size: 14px; font-weight: 600; color: var(--text-primary); margin-bottom: 6px;">
                        General Questions
                    </h4>
                    <p style="font-size: 12px; color: var(--text-muted); line-height: 1.5;">
                        Ask me anything about your Kubernetes setup
                    </p>
                </div>
            </div>
        </div>

        <!-- Example Questions -->
        <div class="card mb-3">
            <div class="card-header">
                <div class="card-title"><i class="fas fa-lightbulb"></i> Try Asking Me</div>
            </div>
            <div class="card-body">
                <div style="display: flex; flex-direction: column; gap: 10px;">
                    <div style="padding: 12px 16px; background: var(--bg-tertiary); border-radius: 8px; border-left: 3px solid var(--neon-green); cursor: pointer; transition: all 0.2s ease;"
                        onmouseover="this.style.background='var(--bg-hover)';"
                        onmouseout="this.style.background='var(--bg-tertiary)';"
                        onclick="startAIChatWith('Why is the nginx pod failing?')">
                        <i class="fas fa-quote-left" style="color: var(--neon-green); font-size: 11px; margin-right: 8px;"></i>
                        <span style="color: var(--text-primary); font-size: 13px;">Why is the nginx pod failing?</span>
                    </div>
                    <div style="padding: 12px 16px; background: var(--bg-tertiary); border-radius: 8px; border-left: 3px solid var(--neon-green); cursor: pointer; transition: all 0.2s ease;"
                        onmouseover="this.style.background='var(--bg-hover)';"
                        onmouseout="this.style.background='var(--bg-tertiary)';"
                        onclick="startAIChatWith('What are the top security risks in my cluster?')">
                        <i class="fas fa-quote-left" style="color: var(--neon-green); font-size: 11px; margin-right: 8px;"></i>
                        <span style="color: var(--text-primary); font-size: 13px;">What are the top security risks in my cluster?</span>
                    </div>
                    <div style="padding: 12px 16px; background: var(--bg-tertiary); border-radius: 8px; border-left: 3px solid var(--neon-green); cursor: pointer; transition: all 0.2s ease;"
                        onmouseover="this.style.background='var(--bg-hover)';"
                        onmouseout="this.style.background='var(--bg-tertiary)';"
                        onclick="startAIChatWith('How many pods are running?')">
                        <i class="fas fa-quote-left" style="color: var(--neon-green); font-size: 11px; margin-right: 8px;"></i>
                        <span style="color: var(--text-primary); font-size: 13px;">How many pods are running?</span>
                    </div>
                    <div style="padding: 12px 16px; background: var(--bg-tertiary); border-radius: 8px; border-left: 3px solid var(--neon-green); cursor: pointer; transition: all 0.2s ease;"
                        onmouseover="this.style.background='var(--bg-hover)';"
                        onmouseout="this.style.background='var(--bg-tertiary)';"
                        onclick="startAIChatWith('Explain the most recent incident')">
                        <i class="fas fa-quote-left" style="color: var(--neon-green); font-size: 11px; margin-right: 8px;"></i>
                        <span style="color: var(--text-primary); font-size: 13px;">Explain the most recent incident</span>
                    </div>
                </div>
            </div>
        </div>

        <!-- How It Works -->
        <div class="card">
            <div class="card-header">
                <div class="card-title"><i class="fas fa-cogs"></i> How I Work</div>
            </div>
            <div class="card-body">
                <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px;">
                    <div style="padding: 16px; background: var(--bg-tertiary); border-radius: 8px;">
                        <div style="display: flex; align-items: center; gap: 10px; margin-bottom: 8px;">
                            <div style="width: 28px; height: 28px; border-radius: 6px; background: var(--neon-green-bg); color: var(--neon-green); display: flex; align-items: center; justify-content: center; font-weight: 700; font-size: 12px;">1</div>
                            <span style="font-weight: 600; color: var(--text-primary); font-size: 13px;">Read Context</span>
                        </div>
                        <p style="font-size: 12px; color: var(--text-secondary); line-height: 1.5;">
                            I read your live cluster state, Knowledge Graph, and recent incidents.
                        </p>
                    </div>
                    <div style="padding: 16px; background: var(--bg-tertiary); border-radius: 8px;">
                        <div style="display: flex; align-items: center; gap: 10px; margin-bottom: 8px;">
                            <div style="width: 28px; height: 28px; border-radius: 6px; background: var(--neon-green-bg); color: var(--neon-green); display: flex; align-items: center; justify-content: center; font-weight: 700; font-size: 12px;">2</div>
                            <span style="font-weight: 600; color: var(--text-primary); font-size: 13px;">Think</span>
                        </div>
                        <p style="font-size: 12px; color: var(--text-secondary); line-height: 1.5;">
                            I use Llama 3.2 to analyze your question against real cluster data.
                        </p>
                    </div>
                    <div style="padding: 16px; background: var(--bg-tertiary); border-radius: 8px;">
                        <div style="display: flex; align-items: center; gap: 10px; margin-bottom: 8px;">
                            <div style="width: 28px; height: 28px; border-radius: 6px; background: var(--neon-green-bg); color: var(--neon-green); display: flex; align-items: center; justify-content: center; font-weight: 700; font-size: 12px;">3</div>
                            <span style="font-weight: 600; color: var(--text-primary); font-size: 13px;">Respond</span>
                        </div>
                        <p style="font-size: 12px; color: var(--text-secondary); line-height: 1.5;">
                            I give you clear answers with actionable kubectl commands.
                        </p>
                    </div>
                </div>
            </div>
        </div>
    `;
}

// ============================================================
// START AI CHAT WITH PREFILLED QUESTION
// ============================================================
function startAIChatWith(question) {
    // Open the chat window if not open
    if (!chatState.isOpen) {
        toggleChat();
    }
    
    // Wait a moment for animation, then set input and send
    setTimeout(() => {
        const input = document.getElementById("chat-input");
        if (input) {
            input.value = question;
            autoResizeChatInput(input);
            input.focus();
            sendChatMessage();
        }
    }, 350);
}

// ============================================================
// REMEDIATION PAGE - ENHANCED (Phase 9)
// ============================================================
let remediationState = {
    rules: [],
    history: [],
    backups: [],
    activeTab: "available",
    selectedIssue: null,
    analysisResult: null,
    dryRun: true
};

async function renderRemediation() {
    const [rulesData, historyData, backupsData] = await Promise.all([
        safeFetch(`${API_BASE}/remediation/rules`),
        safeFetch(`${API_BASE}/remediation/history`),
        safeFetch(`${API_BASE}/remediation/backups`)
    ]);

    remediationState.rules = rulesData?.rules || [];
    remediationState.history = historyData?.history || [];
    remediationState.backups = backupsData?.backups || [];

    document.getElementById("page-content").innerHTML = `
        <div class="page-header">
            <h1 class="page-title">Remediation & Self-Healing</h1>
            <p class="page-subtitle">Automated fixes with validation, backup, and rollback</p>
        </div>

        <!-- Safety Banner -->
        <div class="card mb-2" style="border-color: var(--warning); background: rgba(255, 170, 0, 0.05);">
            <div class="card-body" style="display: flex; align-items: center; gap: 16px; padding: 16px;">
                <div style="width: 48px; height: 48px; border-radius: 12px; background: rgba(255, 170, 0, 0.15); color: var(--warning); display: flex; align-items: center; justify-content: center; font-size: 22px;">
                    <i class="fas fa-shield-halved"></i>
                </div>
                <div style="flex: 1;">
                    <div style="color: var(--warning); font-weight: 700; font-size: 14px; margin-bottom: 4px;">
                        Safety Mode Enabled
                    </div>
                    <div style="color: var(--text-secondary); font-size: 13px;">
                        All fixes are validated, backed up, and verified. Dangerous commands are automatically blocked.
                    </div>
                </div>
                <label style="display: flex; align-items: center; gap: 8px; color: var(--text-secondary); font-size: 12px; cursor: pointer;">
                    <input type="checkbox" id="dry-run-toggle" ${remediationState.dryRun ? 'checked' : ''} 
                        onchange="toggleDryRun(this.checked)"
                        style="cursor: pointer;">
                    Dry-run mode
                </label>
            </div>
        </div>

        <!-- KPI Stats -->
        <div class="kpi-grid">
            <div class="kpi-card">
                <div class="kpi-card-header">
                    <div class="kpi-icon green"><i class="fas fa-tools"></i></div>
                    <span class="kpi-trend up">Available</span>
                </div>
                <div class="kpi-value">${remediationState.rules.length}</div>
                <div class="kpi-label">Fix Rules</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-card-header">
                    <div class="kpi-icon blue"><i class="fas fa-history"></i></div>
                    <span class="kpi-trend neutral">History</span>
                </div>
                <div class="kpi-value">${remediationState.history.length}</div>
                <div class="kpi-label">Actions Applied</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-card-header">
                    <div class="kpi-icon yellow"><i class="fas fa-save"></i></div>
                    <span class="kpi-trend neutral">Backups</span>
                </div>
                <div class="kpi-value">${remediationState.backups.length}</div>
                <div class="kpi-label">Backup Files</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-card-header">
                    <div class="kpi-icon green"><i class="fas fa-check-circle"></i></div>
                    <span class="kpi-trend up">Success</span>
                </div>
                <div class="kpi-value">${remediationState.history.filter(h => h.success).length}</div>
                <div class="kpi-label">Successful Fixes</div>
            </div>
        </div>

        <!-- Tabs -->
        <div id="remediation-tabs" style="display: flex; gap: 8px; margin-bottom: 16px; border-bottom: 1px solid var(--border-color);">
            ${renderRemediationTabs()}
        </div>

        <!-- Tab Content -->
        <div id="remediation-tab-content">
            ${renderRemediationTabContent()}
        </div>
    `;
}

function renderRemediationTabs() {
    const tabs = [
        { id: "available", label: "Available Fixes", icon: "fa-tools", count: remediationState.rules.length },
        { id: "history", label: "History", icon: "fa-history", count: remediationState.history.length },
        { id: "backups", label: "Backups", icon: "fa-save", count: remediationState.backups.length }
    ];

    return tabs.map(tab => `
        <button onclick="switchRemediationTab('${tab.id}')"
            style="background: none; border: none; padding: 12px 20px; cursor: pointer; color: ${remediationState.activeTab === tab.id ? 'var(--neon-green)' : 'var(--text-secondary)'}; font-size: 13px; font-weight: 600; border-bottom: 2px solid ${remediationState.activeTab === tab.id ? 'var(--neon-green)' : 'transparent'}; transition: all 0.2s ease; display: flex; align-items: center; gap: 8px;">
            <i class="fas ${tab.icon}"></i>
            <span>${tab.label}</span>
            <span class="badge badge-${remediationState.activeTab === tab.id ? 'success' : 'secondary'}" style="font-size: 10px;">${tab.count}</span>
        </button>
    `).join('');
}

function switchRemediationTab(tabId) {
    remediationState.activeTab = tabId;
    const tabsContainer = document.getElementById("remediation-tabs");
    if (tabsContainer) tabsContainer.innerHTML = renderRemediationTabs();
    const contentContainer = document.getElementById("remediation-tab-content");
    if (contentContainer) contentContainer.innerHTML = renderRemediationTabContent();
}

function renderRemediationTabContent() {
    switch(remediationState.activeTab) {
        case "available": return renderAvailableFixesTab();
        case "history": return renderHistoryTab();
        case "backups": return renderBackupsTab();
        default: return renderAvailableFixesTab();
    }
}

function toggleDryRun(enabled) {
    remediationState.dryRun = enabled;
}

function renderAvailableFixesTab() {
    if (remediationState.rules.length === 0) {
        return `<div class="card"><div class="card-body" style="text-align: center; padding: 60px; color: var(--text-muted);">
            <i class="fas fa-tools" style="font-size: 48px; opacity: 0.3;"></i>
            <p style="margin-top: 16px;">No remediation rules available</p>
        </div></div>`;
    }

    return `
        <div class="card">
            <div class="card-header">
                <div class="card-title"><i class="fas fa-tools"></i> Available Fix Rules</div>
            </div>
            <div class="card-body">
                <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 12px;">
                    ${remediationState.rules.map(rule => `
                        <div style="padding: 16px; background: var(--bg-tertiary); border-radius: 8px; border-left: 4px solid var(--${getRiskColor(rule.risk)});">
                            <div style="display: flex; justify-content: space-between; align-items: start; margin-bottom: 8px;">
                                <div style="color: var(--text-primary); font-weight: 600; font-size: 14px;">
                                    <i class="fas fa-wrench" style="color: var(--neon-green);"></i>
                                    ${rule.issue_type}
                                </div>
                                <span class="badge badge-${getRiskColor(rule.risk)}">${rule.risk}</span>
                            </div>
                            <div style="color: var(--text-secondary); font-size: 13px; margin-bottom: 12px; line-height: 1.5;">
                                ${rule.description}
                            </div>
                            <div style="display: flex; justify-content: space-between; align-items: center; font-size: 11px; color: var(--text-muted); margin-bottom: 12px;">
                                <span><i class="fas fa-list"></i> ${rule.action_count} actions</span>
                                <span>${rule.requires_approval ? '<i class="fas fa-user-check"></i> Needs approval' : '<i class="fas fa-bolt"></i> Auto-fixable'}</span>
                            </div>
                            <button class="btn btn-primary btn-sm" style="width: 100%;" onclick="showFixDialog('${rule.issue_type}')">
                                <i class="fas fa-play"></i> Test Fix
                            </button>
                        </div>
                    `).join('')}
                </div>
            </div>
        </div>
    `;
}

function renderHistoryTab() {
    if (remediationState.history.length === 0) {
        return `<div class="card"><div class="card-body" style="text-align: center; padding: 60px; color: var(--text-muted);">
            <i class="fas fa-history" style="font-size: 48px; opacity: 0.3;"></i>
            <p style="margin-top: 16px;">No remediation history yet</p>
            <p style="font-size: 12px; margin-top: 8px;">Applied fixes will appear here</p>
        </div></div>`;
    }

    return `
        <div class="card">
            <div class="card-header">
                <div class="card-title"><i class="fas fa-history"></i> Remediation History</div>
            </div>
            <div class="table-container">
                <table>
                    <thead>
                        <tr>
                            <th>Remediation ID</th>
                            <th>Issue Type</th>
                            <th>Pod</th>
                            <th>Namespace</th>
                            <th>Status</th>
                            <th>Timestamp</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${remediationState.history.map(h => `
                            <tr>
                                <td style="color: var(--neon-green); font-family: monospace; font-size: 12px;">${h.remediation_id || 'N/A'}</td>
                                <td style="color: var(--text-primary); font-weight: 600;">${h.issue_type || 'N/A'}</td>
                                <td>${h.pod_name || 'N/A'}</td>
                                <td>${h.namespace || 'default'}</td>
                                <td>
                                    <span class="badge badge-${h.success ? 'success' : 'danger'}">
                                        ${h.success ? '✓ Success' : '✗ Failed'}
                                    </span>
                                </td>
                                <td style="font-size: 12px;">${formatTime(h.started_at)}</td>
                            </tr>
                        `).join('')}
                    </tbody>
                </table>
            </div>
        </div>
    `;
}

function renderBackupsTab() {
    if (remediationState.backups.length === 0) {
        return `<div class="card"><div class="card-body" style="text-align: center; padding: 60px; color: var(--text-muted);">
            <i class="fas fa-save" style="font-size: 48px; opacity: 0.3;"></i>
            <p style="margin-top: 16px;">No backup files yet</p>
            <p style="font-size: 12px; margin-top: 8px;">Backups are created automatically before fixes are applied</p>
        </div></div>`;
    }

    return `
        <div class="card">
            <div class="card-header">
                <div class="card-title"><i class="fas fa-save"></i> Backup Files (${remediationState.backups.length})</div>
            </div>
            <div class="table-container">
                <table>
                    <thead>
                        <tr>
                            <th>Filename</th>
                            <th>Size</th>
                            <th>Created</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${remediationState.backups.map(b => `
                            <tr>
                                <td style="color: var(--neon-green); font-family: monospace; font-size: 12px;">${b.filename}</td>
                                <td>${(b.size / 1024).toFixed(2)} KB</td>
                                <td style="font-size: 12px;">${formatTime(b.created)}</td>
                            </tr>
                        `).join('')}
                    </tbody>
                </table>
            </div>
        </div>
    `;
}

function getRiskColor(risk) {
    switch((risk || "").toUpperCase()) {
        case "LOW": return "success";
        case "MEDIUM": return "warning";
        case "HIGH": return "danger";
        default: return "secondary";
    }
}

async function showFixDialog(issueType) {
    const podName = prompt("Enter the pod name to test this fix on:\n\nExample: nginx-56c45fd5ff-nbzkl");
    if (!podName) return;

    const namespace = prompt("Enter the namespace:", "demo");
    if (!namespace) return;

    const content = document.getElementById("page-content");
    const originalContent = content.innerHTML;

    content.innerHTML = `
        <div class="page-header">
            <h1 class="page-title">Testing Fix: ${issueType}</h1>
            <p class="page-subtitle">Analyzing issue on ${podName} in ${namespace}...</p>
        </div>
        <div class="card">
            <div class="card-body" style="text-align: center; padding: 60px;">
                <i class="fas fa-spinner fa-spin" style="font-size: 48px; color: var(--neon-green);"></i>
                <p style="margin-top: 16px;">AI is analyzing the issue...</p>
            </div>
        </div>
    `;

    // Call analyze API
    try {
        const response = await fetch(`${API_BASE}/remediation/analyze`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                issue_type: issueType,
                pod_name: podName,
                namespace: namespace
            })
        });

        const analysis = await response.json();
        remediationState.analysisResult = analysis;
        remediationState.selectedIssue = { issueType, podName, namespace };

        renderFixDialog(issueType, podName, namespace, analysis);

    } catch (error) {
        content.innerHTML = `
            <div class="page-header"><h1 class="page-title">Error</h1></div>
            <div class="card"><div class="card-body">
                <p style="color: var(--danger);">Failed to analyze: ${error.message}</p>
                <button class="btn btn-secondary" onclick="renderRemediation()">Back</button>
            </div></div>
        `;
    }
}

function renderFixDialog(issueType, podName, namespace, analysis) {
    const content = document.getElementById("page-content");

    const canApply = analysis.issue_still_exists && !analysis.requires_approval;
    const isDryRun = remediationState.dryRun;

    content.innerHTML = `
        <div class="page-header">
            <div style="display: flex; align-items: center; gap: 16px;">
                <button class="btn btn-secondary btn-sm" onclick="renderRemediation()">
                    <i class="fas fa-arrow-left"></i> Back
                </button>
                <div>
                    <h1 class="page-title">Fix Analysis: ${issueType}</h1>
                    <p class="page-subtitle">${podName} • ${namespace}</p>
                </div>
            </div>
        </div>

        <!-- Analysis Result -->
        <div class="card mb-2" style="border-color: var(--neon-green);">
            <div class="card-header" style="background: linear-gradient(180deg, rgba(0, 255, 136, 0.05), transparent);">
                <div class="card-title"><i class="fas fa-robot"></i> AI Analysis</div>
                <span class="badge badge-${analysis.issue_still_exists ? 'warning' : 'success'}">
                    ${analysis.issue_still_exists ? 'Issue Detected' : 'Issue Resolved'}
                </span>
            </div>
            <div class="card-body">
                <div style="margin-bottom: 16px;">
                    <div style="color: var(--text-muted); font-size: 11px; text-transform: uppercase; margin-bottom: 6px;">Description</div>
                    <div style="color: var(--text-secondary); font-size: 14px;">${analysis.description || 'N/A'}</div>
                </div>

                <div style="display: flex; gap: 24px; margin-bottom: 16px;">
                    <div>
                        <div style="color: var(--text-muted); font-size: 11px; text-transform: uppercase;">Risk Level</div>
                        <span class="badge badge-${getRiskColor(analysis.risk)}" style="margin-top: 4px;">${analysis.risk || 'N/A'}</span>
                    </div>
                    <div>
                        <div style="color: var(--text-muted); font-size: 11px; text-transform: uppercase;">Requires Approval</div>
                        <div style="color: ${analysis.requires_approval ? 'var(--warning)' : 'var(--neon-green)'}; font-weight: 600; margin-top: 4px;">
                            ${analysis.requires_approval ? 'Yes' : 'No (Auto)'}
                        </div>
                    </div>
                    <div>
                        <div style="color: var(--text-muted); font-size: 11px; text-transform: uppercase;">Issue Still Exists</div>
                        <div style="color: ${analysis.issue_still_exists ? 'var(--danger)' : 'var(--neon-green)'}; font-weight: 600; margin-top: 4px;">
                            ${analysis.issue_still_exists ? 'Yes' : 'No'}
                        </div>
                    </div>
                </div>

                ${analysis.actions ? `
                <div style="margin-bottom: 16px;">
                    <div style="color: var(--text-muted); font-size: 11px; text-transform: uppercase; margin-bottom: 8px;">Fix Plan (${analysis.actions.length} steps)</div>
                    ${analysis.actions.map((action, i) => `
                        <div style="padding: 12px; background: var(--bg-tertiary); border-radius: 8px; margin-bottom: 8px; border-left: 3px solid var(--neon-green);">
                            <div style="color: var(--text-primary); font-weight: 600; margin-bottom: 6px;">
                                <span style="color: var(--neon-green);">Step ${i + 1}:</span> ${action.step}
                            </div>
                            <div style="color: var(--text-secondary); font-family: monospace; font-size: 11px; padding: 8px; background: var(--bg-primary); border-radius: 4px; word-break: break-all;">
                                ${action.command.replace(/{namespace}/g, namespace).replace(/{pod}/g, podName).replace(/{deployment}/g, podName.split('-').slice(0, -2).join('-'))}
                            </div>
                            ${action.safe === false ? '<div style="color: var(--warning); font-size: 11px; margin-top: 6px;"><i class="fas fa-exclamation-triangle"></i> Requires manual review</div>' : ''}
                        </div>
                    `).join('')}
                </div>
                ` : ''}

                <div style="display: flex; gap: 12px; justify-content: flex-end;">
                    <button class="btn btn-secondary" onclick="renderRemediation()">
                        <i class="fas fa-times"></i> Cancel
                    </button>
                    ${canApply || analysis.requires_approval ? `
                        <button class="btn btn-primary" onclick="applyFix()">
                            <i class="fas fa-play"></i> 
                            ${isDryRun ? 'Run Dry-Run' : (analysis.requires_approval ? 'Apply (Needs Approval)' : 'Apply Fix')}
                        </button>
                    ` : `
                        <button class="btn btn-secondary" disabled>
                            <i class="fas fa-check"></i> Issue Already Resolved
                        </button>
                    `}
                </div>
            </div>
        </div>
    `;
}

async function applyFix() {
    const { issueType, podName, namespace } = remediationState.selectedIssue;

    const content = document.getElementById("page-content");
    content.innerHTML = `
        <div class="page-header">
            <h1 class="page-title">Applying Fix...</h1>
            <p class="page-subtitle">Please wait while the remediation engine works</p>
        </div>
        <div class="card">
            <div class="card-body" style="text-align: center; padding: 60px;">
                <i class="fas fa-cog fa-spin" style="font-size: 48px; color: var(--neon-green);"></i>
                <p style="margin-top: 16px;">Running validation → backup → fix → verify...</p>
            </div>
        </div>
    `;

    try {
        const response = await fetch(`${API_BASE}/remediation/apply`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                issue_type: issueType,
                pod_name: podName,
                namespace: namespace,
                deployment: podName.split('-').slice(0, -2).join('-'),
                dry_run: remediationState.dryRun
            })
        });

        const result = await response.json();
        renderFixResult(result);

    } catch (error) {
        content.innerHTML = `
            <div class="page-header"><h1 class="page-title">Error</h1></div>
            <div class="card"><div class="card-body">
                <p style="color: var(--danger);">Failed to apply fix: ${error.message}</p>
                <button class="btn btn-secondary" onclick="renderRemediation()">Back</button>
            </div></div>
        `;
    }
}

function renderFixResult(result) {
    const content = document.getElementById("page-content");
    const success = result.success;

    content.innerHTML = `
        <div class="page-header">
            <div style="display: flex; align-items: center; gap: 16px;">
                <button class="btn btn-secondary btn-sm" onclick="renderRemediation()">
                    <i class="fas fa-arrow-left"></i> Back to Remediation
                </button>
                <div>
                    <h1 class="page-title">${success ? 'Fix Applied' : 'Fix Failed'}</h1>
                    <p class="page-subtitle">${result.remediation_id || ''}</p>
                </div>
                <span class="badge badge-${success ? 'success' : 'danger'}" style="margin-left: auto; font-size: 14px; padding: 8px 16px;">
                    ${success ? '✓ Success' : '✗ Failed'}
                </span>
            </div>
        </div>

        <div class="card">
            <div class="card-header">
                <div class="card-title"><i class="fas fa-clipboard-list"></i> Execution Steps</div>
            </div>
            <div class="card-body">
                ${(result.steps || []).map((step, i) => `
                    <div style="padding: 12px; background: var(--bg-tertiary); border-radius: 8px; margin-bottom: 8px; border-left: 3px solid var(--neon-green);">
                        <div style="color: var(--text-primary); font-weight: 600; margin-bottom: 6px;">
                            <span style="color: var(--neon-green);">Step ${i + 1}:</span> ${step.step}
                        </div>
                        ${step.command ? `<div style="color: var(--text-muted); font-family: monospace; font-size: 11px; margin-bottom: 6px;">${step.command}</div>` : ''}
                        ${step.result ? `
                            <pre style="color: var(--text-secondary); font-size: 11px; background: var(--bg-primary); padding: 8px; border-radius: 4px; max-height: 200px; overflow-y: auto;">${JSON.stringify(step.result, null, 2)}</pre>
                        ` : ''}
                        ${step.execution ? `
                            <div style="color: ${step.execution.success ? 'var(--neon-green)' : 'var(--danger)'}; font-size: 12px;">
                                ${step.execution.success ? '✓ Command executed' : '✗ Command failed'}
                            </div>
                        ` : ''}
                    </div>
                `).join('')}
            </div>
        </div>

        <div class="card mt-2">
            <div class="card-body" style="display: flex; gap: 12px; justify-content: flex-end;">
                <button class="btn btn-secondary" onclick="renderRemediation()">
                    <i class="fas fa-arrow-left"></i> Back
                </button>
                ${!success ? `
                    <button class="btn btn-danger" onclick="renderRemediation()">
                        <i class="fas fa-undo"></i> View Rollback Options
                    </button>
                ` : ''}
            </div>
        </div>
    `;
}

// ============================================================
// GRAPH PAGE - DEPENDENCY VISUALIZATION
// ============================================================
const TYPE_COLORS = {
    "Pod": "#00ff88",
    "Node": "#00d4ff",
    "Service": "#b366ff",
    "Deployment": "#ffaa00",
    "Namespace": "#ff66cc",
    "ConfigMap": "#66ccff",
    "Secret": "#ff4444",
    "ReplicaSet": "#ff8844",
    "PersistentVolume": "#44ffcc",
    "PersistentVolumeClaim": "#88ff44",
    "default": "#888888"
};

function getNodeColor(type) {
    return TYPE_COLORS[type] || TYPE_COLORS["default"];
}

async function renderGraph() {
    document.getElementById("page-content").innerHTML = `
        <div class="page-header">
            <h1 class="page-title">Dependency Graph</h1>
            <p class="page-subtitle">Interactive visualization of Kubernetes resource relationships</p>
        </div>

        <div class="card mb-2">
            <div class="card-body">
                <div style="display: flex; flex-wrap: wrap; gap: 12px; align-items: center;">
                    <div style="flex: 1; position: relative; min-width: 200px;">
                        <i class="fas fa-search" style="position: absolute; left: 12px; top: 50%; transform: translateY(-50%); color: var(--text-muted); font-size: 12px;"></i>
                        <input type="text" id="graph-search" placeholder="Search nodes..." oninput="onGraphSearch(this.value)"
                            style="width: 100%; padding: 8px 12px 8px 32px; background: var(--bg-tertiary); border: 1px solid var(--border-color); border-radius: 8px; color: var(--text-primary); font-size: 13px;">
                    </div>

                    <div id="graph-filters" style="display: flex; gap: 6px; flex-wrap: wrap;"></div>

                    <button class="btn btn-secondary btn-sm" onclick="resetGraphZoom()" title="Reset Zoom">
                        <i class="fas fa-expand"></i> Reset
                    </button>

                    <button class="btn btn-secondary btn-sm" onclick="reloadGraph()" title="Reload Graph">
                        <i class="fas fa-rotate"></i> Reload
                    </button>
                </div>
            </div>
        </div>

        <div class="card">
            <div class="card-header">
                <div class="card-title">
                    <i class="fas fa-project-diagram"></i>
                    <span>Knowledge Graph</span>
                </div>
                <div class="card-actions">
                    <span id="graph-stats" class="badge badge-info">Loading...</span>
                </div>
            </div>
            <div class="card-body" style="padding: 0; position: relative;">
                <div id="graph-container" style="width: 100%; height: 700px; background: var(--bg-primary); position: relative;">
                    <div id="graph-loading" style="position: absolute; top: 50%; left: 50%; transform: translate(-50%, -50%); text-align: center; color: var(--text-muted);">
                        <i class="fas fa-spinner fa-spin" style="font-size: 48px; color: var(--neon-green); opacity: 0.5;"></i>
                        <p style="margin-top: 16px;">Loading graph data...</p>
                    </div>
                </div>

                <div style="position: absolute; bottom: 20px; left: 20px; background: rgba(10, 10, 10, 0.9); border: 1px solid var(--border-color); border-radius: 8px; padding: 12px 16px; font-size: 12px;">
                    <div style="color: var(--neon-green); font-weight: 600; margin-bottom: 8px; font-size: 11px; text-transform: uppercase;">Legend</div>
                    <div id="graph-legend" style="display: flex; flex-direction: column; gap: 6px;"></div>
                </div>

                <div id="node-details-panel" style="display: none; position: absolute; top: 20px; right: 20px; width: 320px; background: rgba(10, 10, 10, 0.95); border: 1px solid var(--neon-green); border-radius: 8px; padding: 16px; box-shadow: 0 0 30px rgba(0, 255, 136, 0.3); max-height: 500px; overflow-y: auto;"></div>
            </div>
        </div>
    `;

    await loadGraphData();
}

async function loadGraphData() {
    const loadingEl = document.getElementById("graph-loading");
    if (loadingEl) loadingEl.style.display = "block";

    const data = await safeFetch(`${API_BASE}/graph/data`);

    if (!data || !data.nodes || data.nodes.length === 0) {
        const container = document.getElementById("graph-container");
        if (container) {
            container.innerHTML = `
                <div style="text-align: center; color: var(--text-muted); padding: 100px 20px;">
                    <i class="fas fa-project-diagram" style="font-size: 48px; opacity: 0.3;"></i>
                    <p style="margin-top: 16px;">No graph data available</p>
                    <p style="font-size: 12px; margin-top: 8px;">Run the graph builder to populate Neo4j</p>
                </div>
            `;
        }
        return;
    }

    graphState.nodes = data.nodes;
    graphState.links = data.relationships;

    const statsEl = document.getElementById("graph-stats");
    if (statsEl) {
        statsEl.textContent = `${data.node_count} nodes • ${data.relationship_count} relationships`;
    }

    buildGraphFilters();
    buildGraphLegend();
    renderForceGraph();
}

function buildGraphFilters() {
    const container = document.getElementById("graph-filters");
    if (!container) return;

    const types = [...new Set(graphState.nodes.map(n => n.type))].sort();

    container.innerHTML = types.map(type => {
        const active = graphState.activeFilters.has(type);
        return `
            <button class="btn btn-sm ${active ? 'btn-primary' : 'btn-secondary'}"
                onclick="toggleGraphFilter('${type}')"
                style="padding: 6px 12px; font-size: 11px;">
                ${type}
            </button>
        `;
    }).join('');
}

function toggleGraphFilter(type) {
    if (graphState.activeFilters.has(type)) {
        graphState.activeFilters.delete(type);
    } else {
        graphState.activeFilters.add(type);
    }
    buildGraphFilters();
    renderForceGraph();
}

function buildGraphLegend() {
    const container = document.getElementById("graph-legend");
    if (!container) return;

    const types = [...new Set(graphState.nodes.map(n => n.type))].sort();

    container.innerHTML = types.map(type => `
        <div style="display: flex; align-items: center; gap: 8px; color: var(--text-secondary);">
            <div style="width: 12px; height: 12px; border-radius: 50%; background: ${getNodeColor(type)}; box-shadow: 0 0 8px ${getNodeColor(type)};"></div>
            <span>${type}</span>
        </div>
    `).join('');
}

function renderForceGraph() {
    const container = document.getElementById("graph-container");
    if (!container) return;

    const loadingEl = document.getElementById("graph-loading");
    if (loadingEl) loadingEl.remove();

    d3.select("#graph-container svg").remove();

    const searchLower = graphState.searchTerm.toLowerCase();

    let filteredNodes = graphState.nodes.filter(n =>
        graphState.activeFilters.has(n.type) &&
        (searchLower === "" || n.name.toLowerCase().includes(searchLower))
    );

    const nodeIds = new Set(filteredNodes.map(n => n.id));
    let filteredLinks = graphState.links.filter(l =>
        nodeIds.has(l.source) && nodeIds.has(l.target)
    );

    if (filteredNodes.length === 0) {
        container.innerHTML = `
            <div style="text-align: center; color: var(--text-muted); padding: 100px 20px;">
                <i class="fas fa-filter" style="font-size: 48px; opacity: 0.3;"></i>
                <p style="margin-top: 16px;">No nodes match your filters</p>
            </div>
        `;
        return;
    }

    const nodes = filteredNodes.map(n => ({ ...n }));
    const links = filteredLinks.map(l => ({ ...l }));

    const width = container.clientWidth;
    const height = container.clientHeight || 700;

    const svg = d3.select("#graph-container")
        .append("svg")
        .attr("width", width)
        .attr("height", height)
        .attr("viewBox", [0, 0, width, height])
        .style("background", "transparent");

    const g = svg.append("g");

    const zoom = d3.zoom()
        .scaleExtent([0.1, 4])
        .on("zoom", (event) => {
            g.attr("transform", event.transform);
        });

    svg.call(zoom);

    graphState.svg = svg;
    graphState.zoom = zoom;

    svg.append("defs").selectAll("marker")
        .data(["arrow"])
        .join("marker")
        .attr("id", "arrow")
        .attr("viewBox", "0 -5 10 10")
        .attr("refX", 25)
        .attr("refY", 0)
        .attr("markerWidth", 6)
        .attr("markerHeight", 6)
        .attr("orient", "auto")
        .append("path")
        .attr("d", "M0,-5L10,0L0,5")
        .attr("fill", "#00ff88")
        .attr("opacity", 0.6);

    const simulation = d3.forceSimulation(nodes)
        .force("link", d3.forceLink(links).id(d => d.id).distance(120))
        .force("charge", d3.forceManyBody().strength(-300))
        .force("center", d3.forceCenter(width / 2, height / 2))
        .force("collision", d3.forceCollide().radius(35));

    graphState.simulation = simulation;

    const link = g.append("g")
        .attr("class", "links")
        .selectAll("line")
        .data(links)
        .join("line")
        .attr("stroke", "#1a3a2a")
        .attr("stroke-opacity", 0.6)
        .attr("stroke-width", 1.5)
        .attr("marker-end", "url(#arrow)");

    const linkLabel = g.append("g")
        .attr("class", "link-labels")
        .selectAll("text")
        .data(links)
        .join("text")
        .attr("font-size", 9)
        .attr("fill", "#00ff88")
        .attr("text-anchor", "middle")
        .attr("opacity", 0)
        .style("pointer-events", "none")
        .text(d => d.type);

    const nodeGroup = g.append("g")
        .attr("class", "nodes")
        .selectAll("g")
        .data(nodes)
        .join("g")
        .style("cursor", "pointer")
        .call(d3.drag()
            .on("start", dragStarted)
            .on("drag", dragged)
            .on("end", dragEnded)
        );

    nodeGroup.append("circle")
        .attr("r", d => {
            if (d.type === "Node") return 20;
            if (d.type === "Namespace") return 18;
            if (d.type === "Pod") return 12;
            return 10;
        })
        .attr("fill", d => getNodeColor(d.type))
        .attr("fill-opacity", 0.9)
        .attr("stroke", d => getNodeColor(d.type))
        .attr("stroke-width", 2)
        .attr("stroke-opacity", 0.5)
        .style("filter", d => `drop-shadow(0 0 8px ${getNodeColor(d.type)})`);

    nodeGroup.append("text")
        .text(d => {
            const name = d.name || "unnamed";
            return name.length > 20 ? name.substring(0, 17) + "..." : name;
        })
        .attr("font-size", 10)
        .attr("fill", "#ffffff")
        .attr("text-anchor", "middle")
        .attr("dy", d => {
            if (d.type === "Node") return 35;
            if (d.type === "Namespace") return 33;
            return 25;
        })
        .style("pointer-events", "none")
        .style("text-shadow", "0 0 4px rgba(0,0,0,0.9)");

    nodeGroup.on("click", (event, d) => {
        event.stopPropagation();
        selectGraphNode(d);
    });

    nodeGroup.on("mouseenter", (event, d) => {
        d3.select(event.currentTarget).select("circle")
            .transition().duration(200)
            .attr("r", d.type === "Node" ? 24 : d.type === "Namespace" ? 22 : 16)
            .attr("stroke-width", 3);
    });

    nodeGroup.on("mouseleave", (event, d) => {
        d3.select(event.currentTarget).select("circle")
            .transition().duration(200)
            .attr("r", d.type === "Node" ? 20 : d.type === "Namespace" ? 18 : d.type === "Pod" ? 12 : 10)
            .attr("stroke-width", 2);
    });

    link.on("mouseenter", function(event, d) {
        d3.select(this).attr("stroke", "#00ff88").attr("stroke-opacity", 1).attr("stroke-width", 3);
        linkLabel.filter(l => l === d).attr("opacity", 1);
    }).on("mouseleave", function(event, d) {
        d3.select(this).attr("stroke", "#1a3a2a").attr("stroke-opacity", 0.6).attr("stroke-width", 1.5);
        linkLabel.filter(l => l === d).attr("opacity", 0);
    });

    simulation.on("tick", () => {
        link
            .attr("x1", d => d.source.x)
            .attr("y1", d => d.source.y)
            .attr("x2", d => d.target.x)
            .attr("y2", d => d.target.y);

        linkLabel
            .attr("x", d => (d.source.x + d.target.x) / 2)
            .attr("y", d => (d.source.y + d.target.y) / 2);

        nodeGroup.attr("transform", d => `translate(${d.x},${d.y})`);
    });

    svg.on("click", () => {
        hideNodeDetails();
    });

    function dragStarted(event, d) {
        if (!event.active) simulation.alphaTarget(0.3).restart();
        d.fx = d.x;
        d.fy = d.y;
    }

    function dragged(event, d) {
        d.fx = event.x;
        d.fy = event.y;
    }

    function dragEnded(event, d) {
        if (!event.active) simulation.alphaTarget(0);
        d.fx = null;
        d.fy = null;
    }
}

async function selectGraphNode(node) {
    graphState.selectedNode = node;

    const panel = document.getElementById("node-details-panel");
    if (!panel) return;

    panel.style.display = "block";
    panel.innerHTML = `
        <div style="display: flex; justify-content: space-between; align-items: start; margin-bottom: 12px;">
            <div style="color: ${getNodeColor(node.type)}; font-weight: 600; font-size: 14px;">
                <i class="fas fa-cube"></i> ${node.name}
            </div>
            <button onclick="hideNodeDetails()" style="background: none; border: none; color: var(--text-muted); cursor: pointer; font-size: 16px;">
                <i class="fas fa-times"></i>
            </button>
        </div>

        <div style="margin-bottom: 12px;">
            <span class="badge" style="background: ${getNodeColor(node.type)}22; color: ${getNodeColor(node.type)}; border: 1px solid ${getNodeColor(node.type)}44;">
                ${node.type}
            </span>
        </div>

        <div style="display: flex; flex-direction: column; gap: 8px; font-size: 12px;">
            <div style="display: flex; justify-content: space-between;">
                <span style="color: var(--text-muted);">ID</span>
                <span style="color: var(--text-primary);">${node.id}</span>
            </div>
            ${node.namespace ? `
            <div style="display: flex; justify-content: space-between;">
                <span style="color: var(--text-muted);">Namespace</span>
                <span style="color: var(--text-primary);">${node.namespace}</span>
            </div>
            ` : ''}
            ${node.status ? `
            <div style="display: flex; justify-content: space-between;">
                <span style="color: var(--text-muted);">Status</span>
                <span class="badge badge-${getStatusColor(node.status)}">${node.status}</span>
            </div>
            ` : ''}
        </div>

        <div id="node-neighbors" style="margin-top: 16px; padding-top: 12px; border-top: 1px solid var(--border-color);">
            <div style="color: var(--text-muted); font-size: 11px; text-transform: uppercase; margin-bottom: 8px;">
                <i class="fas fa-spinner fa-spin"></i> Loading connections...
            </div>
        </div>
    `;

    const data = await safeFetch(`${API_BASE}/graph/node/${node.id}`);
    const neighborsEl = document.getElementById("node-neighbors");

    if (data && data.neighbors && data.neighbors.length > 0 && neighborsEl) {
        neighborsEl.innerHTML = `
            <div style="color: var(--text-muted); font-size: 11px; text-transform: uppercase; margin-bottom: 8px;">
                Connections (${data.neighbors.length})
            </div>
            ${data.neighbors.map(nb => `
                <div style="padding: 6px 8px; background: var(--bg-tertiary); border-radius: 4px; margin-bottom: 6px; font-size: 11px;">
                    <div style="color: ${getNodeColor(nb.type)}; font-weight: 600;">${nb.type}</div>
                    <div style="color: var(--text-secondary); font-size: 10px; word-break: break-all;">${nb.name}</div>
                    <div style="color: var(--text-muted); font-size: 10px; margin-top: 2px;">
                        <i class="fas fa-arrow-right"></i> ${nb.relationship}
                    </div>
                </div>
            `).join('')}
        `;
    } else if (neighborsEl) {
        neighborsEl.innerHTML = `
            <div style="color: var(--text-muted); font-size: 11px; text-align: center; padding: 12px;">
                No connections found
            </div>
        `;
    }
}

function hideNodeDetails() {
    const panel = document.getElementById("node-details-panel");
    if (panel) panel.style.display = "none";
    graphState.selectedNode = null;
}

let graphSearchTimeout = null;
function onGraphSearch(value) {
    clearTimeout(graphSearchTimeout);
    graphSearchTimeout = setTimeout(() => {
        graphState.searchTerm = value;
        renderForceGraph();
    }, 300);
}

function resetGraphZoom() {
    if (graphState.svg && graphState.zoom) {
        graphState.svg.transition().duration(750).call(
            graphState.zoom.transform,
            d3.zoomIdentity
        );
    }
}

async function reloadGraph() {
    await loadGraphData();
}

// ============================================================
// REPORTS PAGE - ANALYTICS
// ============================================================
async function renderReports() {
    const [overview, trends, categories, pods, namespaces] = await Promise.all([
        safeFetch(`${API_BASE}/analytics/overview`),
        safeFetch(`${API_BASE}/analytics/trends`),
        safeFetch(`${API_BASE}/analytics/categories`),
        safeFetch(`${API_BASE}/analytics/pods`),
        safeFetch(`${API_BASE}/analytics/namespaces`)
    ]);

    const totalIncidents = overview?.total_incidents || 0;
    const critical = overview?.critical || 0;
    const high = overview?.high || 0;
    const medium = overview?.medium || 0;
    const low = overview?.low || 0;
    const avgConfidence = overview?.avg_confidence || 0;
    const totalRestarts = overview?.total_restarts || 0;

    document.getElementById("page-content").innerHTML = `
        <div class="page-header">
            <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px;">
                <div>
                    <h1 class="page-title">Reports & Analytics</h1>
                    <p class="page-subtitle">Historical trends and insights from your cluster</p>
                </div>
                <div style="display: flex; gap: 12px; align-items: center;">
                    <div style="display: flex; gap: 4px; background: var(--bg-tertiary); padding: 4px; border-radius: 8px; border: 1px solid var(--border-color);">
                        <button class="btn btn-sm ${reportsState.timeRange === '24h' ? 'btn-primary' : 'btn-secondary'}"
                            onclick="setReportRange('24h')" style="padding: 6px 14px; font-size: 12px;">24h</button>
                        <button class="btn btn-sm ${reportsState.timeRange === '7d' ? 'btn-primary' : 'btn-secondary'}"
                            onclick="setReportRange('7d')" style="padding: 6px 14px; font-size: 12px;">7d</button>
                        <button class="btn btn-sm ${reportsState.timeRange === '30d' ? 'btn-primary' : 'btn-secondary'}"
                            onclick="setReportRange('30d')" style="padding: 6px 14px; font-size: 12px;">30d</button>
                        <button class="btn btn-sm ${reportsState.timeRange === '90d' ? 'btn-primary' : 'btn-secondary'}"
                            onclick="setReportRange('90d')" style="padding: 6px 14px; font-size: 12px;">90d</button>
                    </div>
                    <button class="btn btn-secondary btn-sm" onclick="exportAnalyticsReport()">
                        <i class="fas fa-download"></i> Export
                    </button>
                </div>
            </div>
        </div>

        <div class="kpi-grid">
            <div class="kpi-card">
                <div class="kpi-card-header">
                    <div class="kpi-icon purple"><i class="fas fa-robot"></i></div>
                    <span class="kpi-trend up">Total</span>
                </div>
                <div class="kpi-value">${totalIncidents}</div>
                <div class="kpi-label">Total Incidents</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-card-header">
                    <div class="kpi-icon red"><i class="fas fa-circle-exclamation"></i></div>
                    <span class="kpi-trend down">Critical</span>
                </div>
                <div class="kpi-value">${critical}</div>
                <div class="kpi-label">Critical</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-card-header">
                    <div class="kpi-icon yellow"><i class="fas fa-triangle-exclamation"></i></div>
                    <span class="kpi-trend neutral">High</span>
                </div>
                <div class="kpi-value">${high}</div>
                <div class="kpi-label">High Severity</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-card-header">
                    <div class="kpi-icon green"><i class="fas fa-brain"></i></div>
                    <span class="kpi-trend up"><i class="fas fa-brain"></i> AI</span>
                </div>
                <div class="kpi-value">${avgConfidence}%</div>
                <div class="kpi-label">Avg Confidence</div>
            </div>
        </div>

        <div class="grid-2">
            <div class="card">
                <div class="card-header">
                    <div class="card-title"><i class="fas fa-chart-line"></i> Incident Trend</div>
                    <span class="badge badge-info">${reportsState.timeRange}</span>
                </div>
                <div class="card-body">
                    <div style="position: relative; height: 280px;">
                        <canvas id="trendChart"></canvas>
                    </div>
                </div>
            </div>

            <div class="card">
                <div class="card-header">
                    <div class="card-title"><i class="fas fa-chart-pie"></i> Incident Categories</div>
                </div>
                <div class="card-body">
                    <div style="position: relative; height: 280px;">
                        <canvas id="categoryChart"></canvas>
                    </div>
                </div>
            </div>
        </div>

        <div class="grid-2">
            <div class="card">
                <div class="card-header">
                    <div class="card-title"><i class="fas fa-chart-bar"></i> Severity Distribution</div>
                </div>
                <div class="card-body">
                    <div style="position: relative; height: 250px;">
                        <canvas id="severityChart"></canvas>
                    </div>
                </div>
            </div>

            <div class="card">
                <div class="card-header">
                    <div class="card-title"><i class="fas fa-chart-area"></i> AI Confidence Distribution</div>
                </div>
                <div class="card-body">
                    <div style="position: relative; height: 250px;">
                        <canvas id="confidenceChart"></canvas>
                    </div>
                </div>
            </div>
        </div>

        <div class="card mb-2">
            <div class="card-header">
                <div class="card-title"><i class="fas fa-rotate"></i> Top Restarted Pods (${totalRestarts} total restarts)</div>
            </div>
            <div class="table-container">
                <table>
                    <thead>
                        <tr><th>Rank</th><th>Pod Name</th><th>Namespace</th><th>Status</th><th>Restarts</th><th>Actions</th></tr>
                    </thead>
                    <tbody>
                        ${(pods?.top_restarted || []).length === 0 ? '<tr><td colspan="6" style="text-align: center; color: var(--text-muted); padding: 20px;">No pod restart data available</td></tr>' :
                            pods.top_restarted.map((p, i) => `
                                <tr>
                                    <td>
                                        <div style="width: 24px; height: 24px; border-radius: 50%; background: ${i < 3 ? 'var(--neon-green)' : 'var(--bg-tertiary)'}; color: ${i < 3 ? '#000' : 'var(--text-secondary)'}; display: flex; align-items: center; justify-content: center; font-weight: 700; font-size: 11px;">
                                            ${i + 1}
                                        </div>
                                    </td>
                                    <td style="color: var(--text-primary); font-weight: 600;">${p.name}</td>
                                    <td>${p.namespace}</td>
                                    <td><span class="badge badge-${getStatusColor(p.status)}">${p.status}</span></td>
                                    <td>
                                        <span style="color: ${p.restarts > 0 ? 'var(--warning)' : 'var(--neon-green)'}; font-weight: 700;">
                                            ${p.restarts}
                                        </span>
                                    </td>
                                    <td>
                                        <button class="btn btn-secondary btn-sm" onclick="viewPodDetail('${p.name}')">
                                            <i class="fas fa-arrow-right"></i> Details
                                        </button>
                                    </td>
                                </tr>
                            `).join('')}
                    </tbody>
                </table>
            </div>
        </div>

        <div class="card">
            <div class="card-header">
                <div class="card-title"><i class="fas fa-folder"></i> Incidents by Namespace</div>
            </div>
            <div class="card-body">
                ${(namespaces?.namespaces || []).length === 0 ? `
                    <div style="text-align: center; padding: 40px; color: var(--text-muted);">
                        <i class="fas fa-folder-open" style="font-size: 48px; opacity: 0.3;"></i>
                        <p style="margin-top: 16px;">No namespace data available</p>
                    </div>
                ` : `
                    <div style="display: flex; flex-direction: column; gap: 12px;">
                        ${namespaces.namespaces.map(ns => {
                            const percent = namespaces.total > 0 ? (ns.count / namespaces.total) * 100 : 0;
                            return `
                                <div>
                                    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                                        <span style="color: var(--text-primary); font-weight: 600;">
                                            <i class="fas fa-folder" style="color: var(--neon-green);"></i> ${ns.namespace}
                                        </span>
                                        <span style="color: var(--text-muted); font-size: 12px;">${ns.count} incident${ns.count > 1 ? 's' : ''}</span>
                                    </div>
                                    <div style="background: var(--bg-tertiary); border-radius: 10px; height: 8px; overflow: hidden;">
                                        <div style="background: linear-gradient(90deg, var(--neon-green-dim), var(--neon-green)); height: 100%; width: ${percent}%; border-radius: 10px; box-shadow: 0 0 10px var(--neon-green-glow);"></div>
                                    </div>
                                </div>
                            `;
                        }).join('')}
                    </div>
                `}
            </div>
        </div>
    `;

    drawTrendChart(trends);
    drawCategoryChart(categories);
    drawSeverityChart(critical, high, medium, low);
    drawConfidenceChart(avgConfidence);
}

function drawTrendChart(trends) {
    const ctx = document.getElementById("trendChart");
    if (!ctx) return;
    if (reportsState.charts.trend) reportsState.charts.trend.destroy();

    const trendData = trends?.trends || [];

    const labels = trendData.length > 0 
        ? trendData.map(t => t.date)
        : Array.from({ length: 7 }, (_, i) => {
            const d = new Date();
            d.setDate(d.getDate() - (6 - i));
            return d.toISOString().slice(0, 10);
        });

    const counts = trendData.length > 0
        ? trendData.map(t => t.count)
        : [1, 0, 2, 1, 0, 1, 0];

    reportsState.charts.trend = new Chart(ctx, {
        type: 'line',
        data: {
            labels: labels,
            datasets: [{
                label: 'Incidents',
                data: counts,
                borderColor: '#00ff88',
                backgroundColor: 'rgba(0, 255, 136, 0.15)',
                tension: 0.4,
                fill: true,
                pointRadius: 4,
                pointBackgroundColor: '#00ff88',
                pointBorderColor: '#000',
                pointBorderWidth: 2,
                borderWidth: 2
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { labels: { color: '#a0a0a0', font: { size: 11 } } }
            },
            scales: {
                x: { grid: { color: 'rgba(0, 255, 136, 0.1)' }, ticks: { color: '#505050', font: { size: 10 } } },
                y: { grid: { color: 'rgba(0, 255, 136, 0.1)' }, ticks: { color: '#505050', font: { size: 10 } }, beginAtZero: true }
            }
        }
    });
}

function drawCategoryChart(categories) {
    const ctx = document.getElementById("categoryChart");
    if (!ctx) return;
    if (reportsState.charts.category) reportsState.charts.category.destroy();

    const cats = categories?.categories || [];

    const colors = ['#00ff88', '#00d4ff', '#b366ff', '#ffaa00', '#ff66cc', '#ff3366', '#66ccff', '#88ff44'];

    reportsState.charts.category = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: cats.map(c => c.category),
            datasets: [{
                data: cats.map(c => c.count),
                backgroundColor: colors.slice(0, cats.length),
                borderColor: '#0a0a0a',
                borderWidth: 3
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'right',
                    labels: { color: '#a0a0a0', font: { size: 11 }, padding: 12, usePointStyle: true }
                }
            },
            cutout: '60%'
        }
    });
}

function drawSeverityChart(critical, high, medium, low) {
    const ctx = document.getElementById("severityChart");
    if (!ctx) return;
    if (reportsState.charts.severity) reportsState.charts.severity.destroy();

    reportsState.charts.severity = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: ['Critical', 'High', 'Medium', 'Low'],
            datasets: [{
                data: [critical, high, medium, low],
                backgroundColor: [
                    'rgba(255, 51, 102, 0.8)',
                    'rgba(255, 170, 0, 0.8)',
                    'rgba(0, 212, 255, 0.8)',
                    'rgba(0, 255, 136, 0.8)'
                ],
                borderColor: ['#ff3366', '#ffaa00', '#00d4ff', '#00ff88'],
                borderWidth: 2,
                borderRadius: 6
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                x: { grid: { display: false }, ticks: { color: '#a0a0a0', font: { size: 11 } } },
                y: { grid: { color: 'rgba(0, 255, 136, 0.1)' }, ticks: { color: '#505050', font: { size: 10 } }, beginAtZero: true }
            }
        }
    });
}

function drawConfidenceChart(avgConfidence) {
    const ctx = document.getElementById("confidenceChart");
    if (!ctx) return;
    if (reportsState.charts.confidence) reportsState.charts.confidence.destroy();

    const buckets = [0, 0, 0, 0, 0];
    if (avgConfidence > 0) {
        const idx = Math.min(4, Math.floor(avgConfidence / 20));
        buckets[idx] = Math.round(avgConfidence / 10);
    }

    reportsState.charts.confidence = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: ['0-20%', '20-40%', '40-60%', '60-80%', '80-100%'],
            datasets: [{
                label: 'Incidents',
                data: buckets,
                backgroundColor: 'rgba(0, 255, 136, 0.6)',
                borderColor: '#00ff88',
                borderWidth: 2,
                borderRadius: 6
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                x: { grid: { display: false }, ticks: { color: '#a0a0a0', font: { size: 11 } } },
                y: { grid: { color: 'rgba(0, 255, 136, 0.1)' }, ticks: { color: '#505050', font: { size: 10 } }, beginAtZero: true }
            }
        }
    });
}

function setReportRange(range) {
    reportsState.timeRange = range;
    renderReports();
}

function exportAnalyticsReport() {
    const report = {
        generated_at: new Date().toISOString(),
        time_range: reportsState.timeRange,
        message: "Analytics report generated from KubeGuardian AI"
    };

    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `kubeguardian_analytics_${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
}

// ============================================================
// SETTINGS
// ============================================================
async function renderSettings() {
    document.getElementById("page-content").innerHTML = `
        <div class="page-header"><h1 class="page-title">Settings</h1><p class="page-subtitle">Configuration</p></div>
        <div class="card"><div class="card-body"><p class="text-muted">Settings page coming soon...</p></div></div>
    `;
}

// ============================================================
// HELPERS
// ============================================================
function getSeverityColor(sev) {
    switch((sev || '').toUpperCase()) {
        case 'CRITICAL': return 'danger';
        case 'HIGH': return 'warning';
        case 'MEDIUM': return 'info';
        case 'LOW': return 'success';
        default: return 'secondary';
    }
}

function getSeverityClass(sev) {
    switch((sev || '').toUpperCase()) {
        case 'CRITICAL': return '';
        case 'HIGH': return 'warning';
        case 'MEDIUM': return 'info';
        case 'LOW': return 'success';
        default: return '';
    }
}

function getStatusColor(status) {
    switch((status || '').toLowerCase()) {
        case 'running': return 'success';
        case 'ready': return 'success';
        case 'pending': return 'warning';
        case 'failed': return 'danger';
        case 'succeeded': return 'info';
        default: return 'secondary';
    }
}

function formatTime(str) {
    if (!str) return '';
    try {
        const d = new Date(str);
        const now = new Date();
        const diff = Math.floor((now - d) / 1000);
        if (diff < 60) return `${diff}s ago`;
        if (diff < 3600) return `${Math.floor(diff/60)}m ago`;
        if (diff < 86400) return `${Math.floor(diff/3600)}h ago`;
        return d.toLocaleDateString();
    } catch { return str; }
}

function escapeHtml(text) {
    if (!text) return '';
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

async function refreshAll() {
    const icon = document.querySelector('.header-icon i.fa-rotate');
    if (icon) icon.classList.add('fa-spin');
    await loadPage(currentPage);
    if (icon) icon.classList.remove('fa-spin');
}

// ============================================================
// AUTO REFRESH
// ============================================================
setInterval(() => {
    if (currentPage === "overview") {
        loadPage("overview");
    }
}, 30000);

// ============================================================
// INIT
// ============================================================
document.addEventListener('DOMContentLoaded', () => {
    // Load user info for the header
    setTimeout(loadUserInfo, 100);
    // Load initial page
    loadPage("overview");
});

// ============================================================
// AI CHATBOT (Phase 8)
// ============================================================
let chatState = {
    isOpen: false,
    isThinking: false,
    history: [],  // [{role: "user"|"assistant", content: "..."}]
    hasWelcomed: false
};

function toggleChat() {
    const window = document.getElementById("chat-window");
    const fab = document.getElementById("chat-fab");
    
    chatState.isOpen = !chatState.isOpen;
    
    if (chatState.isOpen) {
        window.classList.remove("hidden");
        fab.classList.add("hidden");
        setTimeout(() => document.getElementById("chat-input")?.focus(), 300);
    } else {
        window.classList.add("hidden");
        fab.classList.remove("hidden");
    }
}

function autoResizeChatInput(el) {
    el.style.height = 'auto';
    el.style.height = Math.min(el.scrollHeight, 100) + 'px';
}

function handleChatKeydown(event) {
    if (event.key === "Enter" && !event.shiftKey) {
        event.preventDefault();
        sendChatMessage();
    }
}

function sendQuickAction(text) {
    document.getElementById("chat-input").value = text;
    sendChatMessage();
}

function appendChatMessage(role, content) {
    const messages = document.getElementById("chat-messages");
    
    // Remove welcome screen on first message
    const welcome = messages.querySelector(".chat-welcome");
    if (welcome) welcome.remove();
    
    const messageDiv = document.createElement("div");
    messageDiv.className = `chat-message ${role}`;
    
    const avatarIcon = role === "user" ? "fa-user" : "fa-robot";
    
    messageDiv.innerHTML = `
        <div class="chat-message-avatar">
            <i class="fas ${avatarIcon}"></i>
        </div>
        <div class="chat-message-bubble">
            ${formatChatContent(content)}
        </div>
    `;
    
    messages.appendChild(messageDiv);
    messages.scrollTop = messages.scrollHeight;
}

function formatChatContent(text) {
    if (!text) return '';
    
    // Escape HTML first
    let formatted = text
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;");
    
    // Code blocks: ```code```
    formatted = formatted.replace(/```([\s\S]*?)```/g, '<pre>$1</pre>');
    
    // Inline code: `code`
    formatted = formatted.replace(/`([^`]+)`/g, '<code>$1</code>');
    
    // Bold: **text**
    formatted = formatted.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
    
    // Bullet lists: lines starting with - or *
    formatted = formatted.replace(/^[\-\*]\s+(.+)$/gm, '<li>$1</li>');
    formatted = formatted.replace(/(<li>.*<\/li>)/s, '<ul>$1</ul>');
    
    // Line breaks
    formatted = formatted.replace(/\n/g, '<br>');
    
    // Fix double <br> inside <pre> and <ul>
    formatted = formatted.replace(/<pre><br>/g, '<pre>');
    formatted = formatted.replace(/<br><\/pre>/g, '</pre>');
    
    return formatted;
}

function showTypingIndicator() {
    const messages = document.getElementById("chat-messages");
    
    const typing = document.createElement("div");
    typing.className = "chat-typing";
    typing.id = "chat-typing-indicator";
    typing.innerHTML = `
        <div class="chat-message-avatar" style="background: linear-gradient(135deg, var(--neon-green), var(--neon-green-dim)); color: #000;">
            <i class="fas fa-robot"></i>
        </div>
        <div class="chat-typing-bubble">
            <div class="chat-typing-dot"></div>
            <div class="chat-typing-dot"></div>
            <div class="chat-typing-dot"></div>
        </div>
    `;
    
    messages.appendChild(typing);
    messages.scrollTop = messages.scrollHeight;
}

function hideTypingIndicator() {
    const typing = document.getElementById("chat-typing-indicator");
    if (typing) typing.remove();
}

async function sendChatMessage() {
    const input = document.getElementById("chat-input");
    const sendBtn = document.getElementById("chat-send-btn");
    const message = input.value.trim();
    
    if (!message || chatState.isThinking) return;
    
    // Show user message
    appendChatMessage("user", message);
    chatState.history.push({ role: "user", content: message });
    
    // Clear input
    input.value = "";
    input.style.height = "auto";
    
    // Show typing
    chatState.isThinking = true;
    sendBtn.disabled = true;
    showTypingIndicator();
    
    try {
        const response = await fetch(`${API_BASE}/chat`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                message: message,
                history: chatState.history.slice(0, -1)  // Exclude current message
            })
        });
        
        const data = await response.json();
        
        hideTypingIndicator();
        
        if (data.response) {
            appendChatMessage("ai", data.response);
            chatState.history.push({ role: "assistant", content: data.response });
        } else if (data.error) {
            appendChatMessage("ai", `⚠️ Error: ${data.error}`);
        } else {
            appendChatMessage("ai", "I couldn't process that. Please try again.");
        }
    } catch (error) {
        console.error("Chat error:", error);
        hideTypingIndicator();
        appendChatMessage("ai", "I'm having trouble connecting. Please try again.");
    } finally {
        chatState.isThinking = false;
        sendBtn.disabled = false;
        input.focus();
    }
}

// Auto-open chat on first visit (optional - after 10 seconds)
setTimeout(() => {
    if (!chatState.hasWelcomed && !chatState.isOpen) {
        // Just show the notification dot, don't auto-open
        chatState.hasWelcomed = true;
    }
}, 10000);