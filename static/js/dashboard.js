// GHOSTTRAP SOC ENTERPRISE JS CONTROLLER

// Global Config & States
const GATEWAY_COORDS = [38.9072, -77.0369]; // Washington D.C. SOC gateway
let map = null;
let markerLayer = L.layerGroup();
let heatLayer = null;
let mapMode = 'markers'; // 'markers' or 'heat'
let timelineChart = null;
let protocolChart = null;
let severityChart = null;
let liveTerminalLines = 0;

// Search Hunting Pagination State
let currentSearchPage = 0;
const SEARCH_PAGE_SIZE = 15;
let currentSearchQuery = "";
let currentSearchProtocol = "all";
let currentSearchSeverity = "all";

document.addEventListener("DOMContentLoaded", () => {
    // 1. Initialize clock
    startLiveClock();

    // 2. Default route handling
    initRouting();

    // 3. Initialize map
    initSOCMap();

    // 4. Load initial stats & charts
    loadDashboardStats();

    // 5. Load Blacklist
    loadBlacklistData();

    // 6. Bind Search Form
    document.getElementById("forensic-search-form").addEventListener("submit", handleSearchSubmit);

    // 7. Bind Blacklist Form
    document.getElementById("blacklist-soc-form").addEventListener("submit", handleBlacklistSubmit);

    // 8. Connect SSE Live logs
    initSSEConsole();
});

// --- CLOCK ---
function startLiveClock() {
    setInterval(() => {
        const now = new Date();
        document.getElementById("live-clock").textContent = now.toUTCString().replace("GMT", "UTC");
    }, 1000);
}

// --- Sidebar collapsible toggler ---
window.toggleSidebar = function() {
    document.getElementById("app-sidebar").classList.toggle("collapsed");
}

// --- SPA SECTION ROUTING ---
window.switchSection = function(sectionId, element = null) {
    // Hide all sections
    document.querySelectorAll(".dashboard-section").forEach(s => s.classList.remove("active"));
    
    // Deactivate all nav links
    document.querySelectorAll(".sidebar-nav .nav-link").forEach(l => l.classList.remove("active"));

    // Show target section
    const target = document.getElementById(`sec-${sectionId}`);
    if (target) {
        target.classList.add("active");
    }

    // Set link active
    if (element) {
        element.classList.add("active");
    } else {
        const link = document.querySelector(`.sidebar-nav a[href="#${sectionId}"]`);
        if (link) link.classList.add("active");
    }

    // Handle section-specific triggers
    if (sectionId === 'geolocation' && map) {
        // Redraw Leaflet when panel becomes visible
        setTimeout(() => map.invalidateSize(), 150);
        loadGeolocationIntel();
    } else if (sectionId === 'attack-sessions') {
        loadSessionsData();
    } else if (sectionId === 'threat-intel') {
        loadThreatIntelStats();
    }
}

function initRouting() {
    const hash = window.location.hash.replace("#", "") || "dashboard";
    switchSection(hash);
}

// --- LEAFLET SOC WORLD MAP ---
function initSOCMap() {
    const mapEl = document.getElementById("soc-world-map");
    if (!mapEl) return;

    map = L.map('soc-world-map', {
        center: [20, 0],
        zoom: 2,
        minZoom: 1.5,
        maxZoom: 14
    });

    // Dark Matter Tiles
    L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', {
        attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> &copy; <a href="https://carto.com/attributions">CARTO</a>',
        subdomains: 'abcd',
        maxZoom: 20
    }).addTo(map);

    markerLayer.addTo(map);
}

// Loads geo data, clusters them, or creates heatmap points
async function loadGeolocationIntel() {
    try {
        const res = await fetch("/api/attacks/recent?limit=200");
        const attacks = await res.json();
        
        // Group by coordinate
        const coordGroups = {};
        const heatPoints = [];
        
        attacks.forEach(a => {
            if (!a.country || a.country === "Local Loopback" || a.country === "Unknown") return;
            
            // Query IP profile coordinates
            // We use standard coordinates for country fallbacks or fetch individual ones
            // Actually, we can fetch all profiles to get precise coordinates!
            // Let's call /api/stats to get top threat coordinates, or query recent coordinates.
        });

        // Query stats for IP location detail mapping
        const statsRes = await fetch("/api/stats");
        const stats = await statsRes.json();
        
        const listEl = document.getElementById("geo-location-list");
        listEl.innerHTML = "";
        markerLayer.clearLayers();
        
        const heatData = [];
        
        if (stats.top_threats && stats.top_threats.length > 0) {
            // Fetch detailed coordinate info
            for (const t of stats.top_threats) {
                // Fetch profile coordinates from backend
                const profileRes = await fetch(`/api/attack/SSH/${t.id || 1}`).catch(() => null);
                if (!profileRes) continue;
                const detail = await profileRes.json().catch(() => null);
                if (!detail || !detail.profile) continue;
                
                const prof = detail.profile;
                if (prof.latitude === 0 && prof.longitude === 0) continue;

                // Add list item
                const li = document.createElement("li");
                li.className = "list-group-item d-flex justify-content-between align-items-center";
                li.innerHTML = `
                    <div>
                        <strong class="font-monospace text-cyber-cyan">${prof.ip}</strong>
                        <div class="fs-8 text-muted">${prof.city}, ${prof.country}</div>
                    </div>
                    <span class="badge badge-medium font-monospace">${prof.threat_score} score</span>
                `;
                li.onclick = () => map.setView([prof.latitude, prof.longitude], 6);
                listEl.appendChild(li);

                // Add marker
                const circle = L.circleMarker([prof.latitude, prof.longitude], {
                    color: prof.threat_score >= 100 ? '#ef4444' : '#f97316',
                    fillColor: prof.threat_score >= 100 ? '#ef4444' : '#f97316',
                    fillOpacity: 0.5,
                    radius: 6 + Math.log10(prof.threat_score + 1) * 3
                });
                
                circle.bindPopup(`
                    <div class="font-monospace">
                        <b>Attacker IP:</b> ${prof.ip}<br>
                        <b>ISP:</b> ${prof.isp}<br>
                        <b>Score:</b> ${prof.threat_score}
                    </div>
                `);
                markerLayer.addLayer(circle);
                
                // Add heatmap data point: [lat, lon, intensity]
                heatData.push([prof.latitude, prof.longitude, prof.threat_score / 150]);
            }
        } else {
            listEl.innerHTML = `<li class="list-group-item text-center text-muted">No geolocation data logged yet.</li>`;
        }

        // Initialize Heat Layer if plug-in is loaded
        if (window.L && L.heatLayer) {
            if (heatLayer) {
                map.removeLayer(heatLayer);
            }
            heatLayer = L.heatLayer(heatData, {
                radius: 25,
                blur: 15,
                maxZoom: 10,
                gradient: {0.4: '#10b981', 0.65: '#f97316', 1.0: '#ef4444'}
            });
            
            if (mapMode === 'heat') {
                map.removeLayer(markerLayer);
                heatLayer.addTo(map);
            }
        }

    } catch (err) {
        console.error("Map data query failed:", err);
    }
}

window.toggleMapMode = function(mode) {
    mapMode = mode;
    document.getElementById("btn-map-markers").classList.toggle("active", mode === 'markers');
    document.getElementById("btn-map-heat").classList.toggle("active", mode === 'heat');
    
    if (!map) return;
    
    if (mode === 'markers') {
        if (heatLayer) map.removeLayer(heatLayer);
        markerLayer.addTo(map);
    } else {
        map.removeLayer(markerLayer);
        if (heatLayer) heatLayer.addTo(map);
    }
}

// Draws active flowing dashed polylines to gateway
function plotAttackFlowLine(lat, lon, severity) {
    if (!map || lat === 0 || lon === 0) return;
    
    // Select color based on severity
    let color = '#00f0ff'; // Low
    if (severity === 'MEDIUM') color = '#f59e0b';
    else if (severity === 'HIGH') color = '#f97316';
    else if (severity === 'CRITICAL') color = '#ef4444';

    const flowLine = L.polyline([[lat, lon], GATEWAY_COORDS], {
        color: color,
        weight: 1.5,
        className: 'map-flow-arc'
    }).addTo(map);

    // Fade out after animation duration
    setTimeout(() => {
        if (map) map.removeLayer(flowLine);
    }, 3000);
}

// --- OVERVIEW DASHBOARD STATS ---
async function loadDashboardStats() {
    try {
        // Toggle skeletons
        document.getElementById("timeline-skeleton").classList.remove("d-none");
        document.getElementById("protocol-skeleton").classList.remove("d-none");

        const res = await fetch("/api/stats");
        const stats = await res.json();

        // 1. Update KPI Counters
        document.getElementById("kpi-total-attacks").textContent = stats.total_attacks;
        document.getElementById("kpi-new-actors").textContent = stats.unique_ips;
        document.getElementById("kpi-blacklist-count").textContent = 0; // Blacklist calculated below

        // 2. Calculate dynamic velocity (attacks per minute based on recent 30-min window)
        const recentRes = await fetch("/api/attacks/recent?limit=20");
        const recent = await recentRes.json();
        
        let velocity = 0.0;
        if (recent.length > 1) {
            const first = new Date(recent[recent.length - 1].timestamp);
            const last = new Date(recent[0].timestamp);
            const minDiff = (last - first) / 60000;
            if (minDiff > 0) {
                velocity = (recent.length / minDiff).toFixed(1);
            }
        }
        document.getElementById("kpi-velocity").textContent = velocity;

        // 3. Update top service
        const topService = stats.ssh_count >= stats.http_count ? "SSH" : "HTTP";
        document.getElementById("kpi-top-service").textContent = `${topService} (${Math.max(stats.ssh_count, stats.http_count)})`;

        // 4. Update Ticker alert items
        const ticker = document.getElementById("threat-ticker");
        if (recent.length > 0) {
            const item = recent[0];
            ticker.innerHTML = `<span class="ticker-item text-cyber-red">
                <i class="fa-solid fa-triangle-exclamation blink me-1"></i>
                [INT_ALERT] IP ${item.source_ip} initiated ${item.protocol} scan targeting ${item.detail2 || item.detail1}
            </span>`;
        }

        // 5. Populate Country lists
        const countryList = document.getElementById("country-leaderboard");
        countryList.innerHTML = "";
        if (stats.top_countries && stats.top_countries.length > 0) {
            stats.top_countries.forEach(c => {
                const li = document.createElement("li");
                li.className = "list-group-item d-flex justify-content-between align-items-center";
                li.innerHTML = `
                    <div>
                        <span class="badge bg-cyber-dark border border-cyber me-1">${c.country_code}</span>
                        ${c.country}
                    </div>
                    <span class="text-cyber-cyan fw-bold">${c.count} hits</span>
                `;
                countryList.appendChild(li);
            });
        } else {
            countryList.innerHTML = `<li class="list-group-item text-center text-muted">No countries mapped yet.</li>`;
        }

        // 6. Draw Charts
        document.getElementById("timeline-skeleton").classList.add("d-none");
        document.getElementById("protocol-skeleton").classList.add("d-none");
        document.getElementById("dashboardTimelineChart").classList.remove("d-none");
        document.getElementById("dashboardProtocolChart").classList.remove("d-none");

        renderTimelineChart(stats.timeline);
        renderProtocolChart(stats.ssh_count, stats.http_count);

        // 7. Load Critical Intrusions list (filtering High & Critical elements)
        const critRes = await fetch("/api/attacks/search?limit=15&severity=critical");
        const critData = await critRes.json();
        
        const tbody = document.getElementById("critical-intrusions-rows");
        tbody.innerHTML = "";
        
        if (critData.results && critData.results.length > 0) {
            critData.results.forEach(attack => {
                const tr = document.createElement("tr");
                tr.onclick = () => openDrawer(attack.protocol, attack.id);
                
                const time = attack.timestamp.split(" ")[1] || attack.timestamp;
                const pathText = attack.detail2.length > 25 ? attack.detail2.substring(0, 22) + "..." : attack.detail2;
                
                tr.innerHTML = `
                    <td><span class="font-monospace text-muted">${time}</span></td>
                    <td><span class="badge ${attack.protocol === 'SSH' ? 'badge-high' : 'badge-low'}">${attack.protocol}</span></td>
                    <td><strong class="font-monospace">${attack.source_ip}</strong></td>
                    <td class="font-monospace text-muted">${escapeHtml(pathText || attack.detail1)}</td>
                    <td><span class="badge badge-critical">CRIT</span></td>
                `;
                tbody.appendChild(tr);
            });
        } else {
            tbody.innerHTML = `<tr><td colspan="5" class="text-center text-muted py-4">No critical threat alerts logged.</td></tr>`;
        }

    } catch (err) {
        console.error("Dashboard stats loader error:", err);
    }
}

// --- THREAT INTEL SECTION ---
async function loadThreatIntelStats() {
    try {
        const res = await fetch("/api/stats");
        const stats = await res.json();

        // Top IPs Leaderboard
        const tbody = document.getElementById("intel-actor-rows");
        tbody.innerHTML = "";
        
        if (stats.top_threats && stats.top_threats.length > 0) {
            stats.top_threats.forEach(t => {
                const tr = document.createElement("tr");
                tr.onclick = () => openDrawer("SSH", t.id || 1);
                
                tr.innerHTML = `
                    <td><strong class="font-monospace text-cyber-cyan">${t.ip}</strong></td>
                    <td><span class="badge bg-cyber-dark border border-cyber me-1">${t.country_code}</span> ${t.country}</td>
                    <td class="text-muted">${t.isp}</td>
                    <td><span class="text-cyber-orange fw-bold font-monospace">${t.threat_score}</span></td>
                    <td class="text-muted font-monospace fs-8">${t.last_seen}</td>
                    <td class="text-end">
                        <button class="btn btn-xs btn-cyber" onclick="openDrawer('SSH', ${t.id || 1}); event.stopPropagation();">Inspect</button>
                    </td>
                `;
                tbody.appendChild(tr);
            });
        } else {
            tbody.innerHTML = `<tr><td colspan="6" class="text-center text-muted">No threat actors mapped.</td></tr>`;
        }

        // Render sub tables
        renderTopLists(stats.top_usernames, stats.top_passwords, stats.top_paths);
        
        // Count severities dynamically for doughnut
        const searchRes = await fetch("/api/attacks/search?limit=300");
        const allAttacks = await searchRes.json();
        
        const counts = { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 };
        allAttacks.results.forEach(a => {
            counts[a.severity] = (counts[a.severity] || 0) + 1;
        });
        
        renderSeverityChart(counts);

    } catch (err) {
        console.error("Threat intel failed to load:", err);
    }
}

function renderTopLists(usernames, passwords, paths) {
    const userRows = document.getElementById("intel-usernames-rows");
    userRows.innerHTML = usernames.map(u => `
        <tr>
            <td><strong class="font-monospace text-cyber-cyan">${escapeHtml(u.username)}</strong></td>
            <td class="text-end font-monospace text-cyber-green fw-bold">${u.count}</td>
        </tr>
    `).join("") || `<tr><td colspan="2" class="text-muted text-center">Empty</td></tr>`;

    const passRows = document.getElementById("intel-passwords-rows");
    passRows.innerHTML = passwords.map(p => `
        <tr>
            <td><span class="font-monospace text-cyber-orange">${escapeHtml(p.password)}</span></td>
            <td class="text-end font-monospace text-cyber-green fw-bold">${p.count}</td>
        </tr>
    `).join("") || `<tr><td colspan="2" class="text-muted text-center">Empty</td></tr>`;

    const pathRows = document.getElementById("intel-paths-rows");
    pathRows.innerHTML = paths.map(p => `
        <tr>
            <td><span class="font-monospace text-muted">${escapeHtml(p.path)}</span></td>
            <td class="text-end font-monospace text-cyber-green fw-bold">${p.count}</td>
        </tr>
    `).join("") || `<tr><td colspan="2" class="text-muted text-center">Empty</td></tr>`;
}

// --- ATTACK SESSIONS SECTION ---
async function loadSessionsData() {
    try {
        const res = await fetch("/api/sessions");
        const sessions = await res.json();
        
        const tbody = document.getElementById("session-table-rows");
        tbody.innerHTML = "";
        
        document.getElementById("session-count-badge").textContent = `${sessions.length} Sessions`;

        if (sessions.length > 0) {
            sessions.forEach(s => {
                const tr = document.createElement("tr");
                tr.onclick = () => openDrawer(s.ssh_count > 0 ? "SSH" : "HTTP", s.id || 1);
                
                let sevBadge = "badge-low";
                if (s.severity === "MEDIUM") sevBadge = "badge-medium";
                else if (s.severity === "HIGH") sevBadge = "badge-high";
                else if (s.severity === "CRITICAL") sevBadge = "badge-critical";

                tr.innerHTML = `
                    <td><strong class="font-monospace text-cyber-cyan">${s.ip}</strong></td>
                    <td><span class="badge bg-cyber-dark border border-cyber me-1">${s.country_code}</span> ${s.country}</td>
                    <td class="text-muted">${s.isp}</td>
                    <td class="font-monospace">${s.ssh_count}</td>
                    <td class="font-monospace">${s.http_count}</td>
                    <td><span class="text-cyber-orange font-monospace fw-bold">${s.threat_score}</span></td>
                    <td><span class="badge ${sevBadge}">${s.severity}</span></td>
                    <td class="text-muted font-monospace fs-8">${s.last_seen}</td>
                    <td class="text-end">
                        <a href="/ip/${s.ip}" class="btn btn-xs btn-cyber" onclick="event.stopPropagation();"><i class="fa-solid fa-file-invoice me-1"></i>Profile</a>
                    </td>
                `;
                tbody.appendChild(tr);
            });
        } else {
            tbody.innerHTML = `<tr><td colspan="9" class="text-center text-muted">No activity grouped yet.</td></tr>`;
        }
    } catch (err) {
        console.error("Sessions loader error:", err);
    }
}

// --- SSE TERMINAL STREAM ---
function initSSEConsole() {
    const source = new EventSource("/api/stream");
    const feed = document.getElementById("terminal-feed");

    source.onmessage = (event) => {
        const attack = JSON.parse(event.data);
        if (attack.status === "connected") {
            return;
        }

        // Remove empty placeholder
        const empty = document.getElementById("terminal-empty");
        if (empty) empty.remove();

        // Increment count
        liveTerminalLines++;
        document.getElementById("terminal-line-count").textContent = liveTerminalLines;

        // Build log line
        const line = document.createElement("div");
        line.className = "terminal-line font-monospace";
        line.onclick = () => openDrawer(attack.protocol, attack.id);
        
        const timestamp = attack.timestamp.split(" ")[1] || attack.timestamp;
        
        let protocolBadge = `<span class="text-cyber-red">[SSH]</span>`;
        let logDetails = "";
        
        if (attack.protocol === "SSH") {
            logDetails = `IP: <span class="text-white fw-bold">${attack.source_ip}</span> -> User: <span class="text-cyber-cyan">${escapeHtml(attack.detail1)}</span>, Pass: <span class="text-cyber-orange">${escapeHtml(attack.detail2)}</span>`;
        } else {
            protocolBadge = `<span class="text-cyber-cyan">[HTTP]</span>`;
            const isProbe = attack.is_probe ? ` <span class="badge badge-high p-0 px-1 fs-8">PROBE</span>` : '';
            logDetails = `IP: <span class="text-white fw-bold">${attack.source_ip}</span> -> ${attack.detail1} <span class="text-cyber-orange">${escapeHtml(attack.detail2)}</span>${isProbe}`;
        }

        line.innerHTML = `
            <span class="text-muted">${timestamp}</span> ${protocolBadge} ${logDetails}
        `;
        
        feed.insertBefore(line, feed.firstChild);
        
        // Cap lines at 100 inside UI for performance
        if (feed.children.length > 100) {
            feed.removeChild(feed.lastChild);
        }

        // 1. Draw live flow lines on the Geolocation map
        if (map && attack.source_ip) {
            // Check cache or resolve IP coordinates dynamically
            fetch(`/api/attack/${attack.protocol}/${attack.id}`)
                .then(r => r.json())
                .then(data => {
                    if (data && data.profile) {
                        const lat = data.profile.latitude;
                        const lon = data.profile.longitude;
                        plotAttackFlowLine(lat, lon, data.severity);
                    }
                })
                .catch(() => null);
        }

        // 2. Incremental dashboard counters update if Overview is active
        const activeSection = document.querySelector(".dashboard-section.active");
        if (activeSection && activeSection.id === "sec-dashboard") {
            loadDashboardStats();
        }
    };

    source.onerror = (err) => {
        console.error("Terminal SSE socket disconnected. Retrying...", err);
        source.close();
        setTimeout(initSSEConsole, 5000);
    };
}

// --- INCIDENT DRAWER OVERLAY ---
window.openDrawer = function(protocol, id) {
    const drawer = document.getElementById("incident-detail-drawer");
    const body = document.getElementById("drawer-inspect-body");
    
    drawer.classList.add("open");
    body.innerHTML = `
        <div class="text-center py-5 text-muted">
            <i class="fa-solid fa-circle-notch fa-spin me-2"></i>Accessing forensic logs...
        </div>
    `;

    fetch(`/api/attack/${protocol}/${id}`)
        .then(res => res.json())
        .then(data => {
            const prof = data.profile || {};
            
            let payloadDump = "";
            let metadataDump = "";
            let banButtonText = data.is_blacklisted ? "UNBAN ATTACKER IP" : "BAN ATTACKER IP";
            let banButtonClass = data.is_blacklisted ? "btn-cyber-success" : "btn-cyber-danger";
            
            if (protocol === "HTTP") {
                payloadDump = `
<div class="mb-3">
    <label class="text-cyber-cyan fw-bold fs-7 d-block mb-1">RAW HTTP PAYLOAD</label>
    <pre class="bg-cyber-dark border border-cyber p-2 text-white rounded overflow-auto" style="max-height: 120px;">${escapeHtml(data.payload || "No HTTP POST payload body segment submitted.")}</pre>
</div>`;

                metadataDump = `
<div class="mb-3">
    <label class="text-cyber-cyan fw-bold fs-7 d-block mb-1">HTTP HEADER RECORD</label>
    <div class="bg-cyber-dark border border-cyber p-2 rounded text-muted overflow-auto" style="max-height: 120px; font-size: 0.72rem;">
        ${Object.entries(data.headers || {}).map(([k, v]) => `<div><b>${escapeHtml(k)}:</b> ${escapeHtml(v)}</div>`).join("")}
    </div>
</div>`;
            } else {
                payloadDump = `
<div class="mb-3">
    <label class="text-cyber-cyan fw-bold fs-7 d-block mb-1">AUTHENTICATION METADATA</label>
    <div class="bg-cyber-dark border border-cyber p-2 rounded text-white font-monospace">
        <div><b>Tried User:</b> ${escapeHtml(data.detail1)}</div>
        <div><b>Tried Pass:</b> ${escapeHtml(data.detail2)}</div>
    </div>
</div>`;
            }

            body.innerHTML = `
                <div class="d-flex justify-content-between align-items-center mb-3">
                    <span class="badge ${data.protocol === 'SSH' ? 'badge-high' : 'badge-low'}">${data.protocol} Incident</span>
                    <span class="badge ${data.severity === 'CRITICAL' ? 'badge-critical' : (data.severity === 'HIGH' ? 'badge-high' : 'badge-medium')}">${data.severity}</span>
                </div>

                <div class="mb-3">
                    <label class="text-cyber-cyan fw-bold fs-7 d-block">IP ADDRESS</label>
                    <div class="font-monospace text-white fs-6">${data.source_ip}</div>
                </div>

                <div class="mb-3">
                    <label class="text-cyber-cyan fw-bold fs-7 d-block">ISP / NETWORK</label>
                    <div class="text-white">${prof.isp || "Unknown"}</div>
                </div>

                <div class="mb-3">
                    <label class="text-cyber-cyan fw-bold fs-7 d-block">GEOLOCATION MAPPING</label>
                    <div class="text-white">${prof.city || "Unknown"}, ${prof.country || "Unknown"} (${prof.country_code})</div>
                    <div class="fs-8 text-muted font-monospace">Coords: ${prof.latitude}, ${prof.longitude}</div>
                </div>

                ${payloadDump}
                ${metadataDump}

                <div class="mb-4">
                    <label class="text-cyber-cyan fw-bold fs-7 d-block mb-1">IOC INTEL REPORT</label>
                    <button class="btn btn-xs btn-cyber w-100 mb-2" onclick="copyIOCReport('${data.source_ip}', '${data.protocol}', '${data.severity}')">
                        <i class="fa-solid fa-copy me-1"></i>Copy IOC parameters
                    </button>
                    <button class="btn btn-xs btn-cyber w-100" onclick="downloadJSONIncident(${data.id}, '${data.protocol}')">
                        <i class="fa-solid fa-file-code me-1"></i>Export JSON record
                    </button>
                </div>

                <button class="btn btn-sm ${banButtonClass} w-100" onclick="toggleBlacklistDrawer('${data.source_ip}', ${data.is_blacklisted})">
                    <i class="fa-solid fa-shield-halved me-1"></i>${banButtonText}
                </button>
            `;
        })
        .catch(err => {
            body.innerHTML = `<div class="text-danger p-3">Failed to load incident detail: ${err}</div>`;
        });
}

window.closeDrawer = function() {
    document.getElementById("incident-detail-drawer").classList.remove("open");
}

window.copyIOCReport = function(ip, proto, sev) {
    const text = `GhostTrap Threat Intelligence Report:\nIP: ${ip}\nProtocol: ${proto}\nSeverity: ${sev}\nIndicator: Malicious Honeypot Intercept`;
    navigator.clipboard.writeText(text)
        .then(() => alert("IOC Report copied to clipboard!"))
        .catch(() => alert("Failed to copy report."));
}

window.downloadJSONIncident = function(id, protocol) {
    window.open(`/api/attack/${protocol}/${id}`);
}

window.toggleBlacklistDrawer = function(ip, currentlyBlocked) {
    const method = currentlyBlocked ? 'DELETE' : 'POST';
    const msg = currentlyBlocked ? `Unban IP ${ip}?` : `Ban attacker IP ${ip}?`;
    if (!confirm(msg)) return;
    
    fetch('/api/blacklist', {
        method: method,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip: ip, reason: 'Toggled via Forensic drawer' })
    })
    .then(res => res.json())
    .then(data => {
        if (data.success) {
            closeDrawer();
            loadBlacklistData();
            loadDashboardStats();
        }
    })
    .catch(err => alert("Request failed: " + err));
}

// --- THREAT HUNTING FORENSIC SEARCH ---
async function handleSearchSubmit(e) {
    e.preventDefault();
    currentSearchPage = 0;
    currentSearchQuery = document.getElementById("search-query").value.trim();
    currentSearchProtocol = document.getElementById("search-protocol").value;
    currentSearchSeverity = document.getElementById("search-severity").value;

    executeSearch();
}

async function executeSearch() {
    const tbody = document.getElementById("search-results-rows");
    tbody.innerHTML = `<tr><td colspan="6" class="text-center text-muted py-5"><i class="fa-solid fa-circle-notch fa-spin me-2"></i>Hunting forensics database files...</td></tr>`;

    const offset = currentSearchPage * SEARCH_PAGE_SIZE;
    const url = `/api/attacks/search?q=${encodeURIComponent(currentSearchQuery)}&protocol=${currentSearchProtocol}&severity=${currentSearchSeverity}&limit=${SEARCH_PAGE_SIZE}&offset=${offset}`;

    try {
        const res = await fetch(url);
        const data = await res.json();

        document.getElementById("search-total-count").textContent = data.total;

        if (data.results && data.results.length > 0) {
            tbody.innerHTML = "";
            data.results.forEach(attack => {
                const tr = document.createElement("tr");
                tr.onclick = () => loadSearchIncidentDetail(attack.protocol, attack.id, tr);
                
                let sevBadge = "badge-low";
                if (attack.severity === "MEDIUM") sevBadge = "badge-medium";
                else if (attack.severity === "HIGH") sevBadge = "badge-high";
                else if (attack.severity === "CRITICAL") sevBadge = "badge-critical";

                const detailText = attack.detail2.length > 30 ? attack.detail2.substring(0, 27) + "..." : attack.detail2;

                tr.innerHTML = `
                    <td><span class="font-monospace text-muted">${attack.timestamp}</span></td>
                    <td><span class="badge ${attack.protocol === 'SSH' ? 'badge-high' : 'badge-low'}">${attack.protocol}</span></td>
                    <td><strong class="font-monospace">${attack.source_ip}</strong></td>
                    <td class="font-monospace text-muted">${escapeHtml(detailText || attack.detail1)}</td>
                    <td><span class="badge ${sevBadge}">${attack.severity}</span></td>
                    <td class="text-end">
                        <button class="btn btn-xs btn-cyber" onclick="openDrawer('${attack.protocol}', ${attack.id}); event.stopPropagation();">Payload</button>
                    </td>
                `;
                tbody.appendChild(tr);
            });
            
            // Enable/disable paginations
            document.getElementById("btn-search-prev").disabled = currentSearchPage === 0;
            document.getElementById("btn-search-next").disabled = (offset + SEARCH_PAGE_SIZE) >= data.total;

        } else {
            tbody.innerHTML = `<tr><td colspan="6" class="text-center text-muted py-5">No threat records matched your forensics search query.</td></tr>`;
            document.getElementById("btn-search-prev").disabled = true;
            document.getElementById("btn-search-next").disabled = true;
        }

    } catch (err) {
        tbody.innerHTML = `<tr><td colspan="6" class="text-center text-danger py-5">Forensics query failed: ${err}</td></tr>`;
    }
}

window.changeSearchPage = function(direction) {
    currentSearchPage += direction;
    executeSearch();
}

// Click search incident loads related timeline forensics
function loadSearchIncidentDetail(protocol, id, trElement) {
    // Highlight selected row
    document.querySelectorAll("#search-results-rows tr").forEach(r => r.style.backgroundColor = "");
    trElement.style.backgroundColor = "rgba(26, 37, 66, 0.4)";

    const container = document.getElementById("forensics-timeline-container");
    container.innerHTML = `<div class="text-center py-4"><i class="fa-solid fa-circle-notch fa-spin text-cyber-cyan me-1"></i>Compiling timeline...</div>`;

    fetch(`/api/attack/${protocol}/${id}`)
        .then(res => res.json())
        .then(data => {
            const list = data.related_attacks || [];
            if (list.length === 0) {
                container.innerHTML = `<div class="text-muted text-center py-4">No related timeline attacks found.</div>`;
                return;
            }

            container.innerHTML = "";
            list.forEach((event, idx) => {
                const item = document.createElement("div");
                item.className = `timeline-trail-item ${idx === 0 ? 'active' : ''}`;
                
                const time = event.timestamp.split(" ")[1] || event.timestamp;
                const text = event.protocol === "SSH" 
                    ? `Tried user '${escapeHtml(event.detail1)}'` 
                    : `${event.detail1} '${escapeHtml(event.detail2)}'`;

                item.innerHTML = `
                    <div class="timeline-trail-dot"></div>
                    <div class="fs-8 text-muted font-monospace">${time} - Port: ${event.port}</div>
                    <div class="fs-7 text-white font-monospace">${text}</div>
                `;
                container.appendChild(item);
            });
        })
        .catch(err => {
            container.innerHTML = `<div class="text-danger py-4">Error: ${err}</div>`;
        });
}

// --- BLACKLIST CONTROLS ---
async function loadBlacklistData() {
    try {
        const res = await fetch("/api/blacklist");
        const list = await res.json();
        
        const tbody = document.getElementById("blacklist-soc-rows");
        tbody.innerHTML = "";

        if (list.length > 0) {
            list.forEach(item => {
                const tr = document.createElement("tr");
                tr.innerHTML = `
                    <td><strong class="font-monospace text-cyber-orange">${item.ip}</strong></td>
                    <td class="text-muted">${escapeHtml(item.reason)}</td>
                    <td class="font-monospace text-muted fs-8">${item.timestamp}</td>
                    <td class="text-end">
                        <button class="btn btn-xs btn-cyber-success" onclick="unbanIp('${item.ip}')"><i class="fa-solid fa-unlock me-1"></i>Unban</button>
                    </td>
                `;
                tbody.appendChild(tr);
            });
        } else {
            tbody.innerHTML = `<tr><td colspan="4" class="text-center text-muted py-4">No active IP bans applied.</td></tr>`;
        }
    } catch (err) {
        console.error("Blacklist load failed:", err);
    }
}

async function handleBlacklistSubmit(e) {
    e.preventDefault();
    const ip = document.getElementById("bl-ip-addr").value.trim();
    const reason = document.getElementById("bl-ip-reason").value.trim() || "Manual block via SOC panel";

    try {
        const res = await fetch("/api/blacklist", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ ip, reason })
        });
        const data = await res.json();
        
        if (data.success) {
            document.getElementById("bl-ip-addr").value = "";
            document.getElementById("bl-ip-reason").value = "";
            showAndHideAlert("bl-success-msg");
            loadBlacklistData();
            loadDashboardStats();
        } else {
            showAndHideAlert("bl-error-msg");
        }
    } catch (err) {
        showAndHideAlert("bl-error-msg");
    }
}

window.unbanIp = function(ip) {
    if (!confirm(`Remove host ban on IP ${ip}?`)) return;
    
    fetch("/api/blacklist", {
        method: "DELETE",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip })
    })
    .then(res => res.json())
    .then(data => {
        if (data.success) {
            loadBlacklistData();
            loadDashboardStats();
        }
    })
    .catch(err => console.error(err));
}

// --- CHART RENDER UTILS ---

function renderTimelineChart(timelineData) {
    const labels = timelineData.map(item => item.time_bucket.split(" ")[1] || item.time_bucket);
    const data = timelineData.map(item => item.count);

    if (timelineChart) {
        timelineChart.data.labels = labels;
        timelineChart.data.datasets[0].data = data;
        timelineChart.update();
        return;
    }

    const ctx = document.getElementById('dashboardTimelineChart').getContext('2d');
    const gradient = ctx.createLinearGradient(0, 0, 0, 200);
    gradient.addColorStop(0, 'rgba(0, 240, 255, 0.15)');
    gradient.addColorStop(1, 'rgba(0, 240, 255, 0.0)');

    timelineChart = new Chart(ctx, {
        type: 'line',
        data: {
            labels: labels,
            datasets: [{
                data: data,
                borderColor: '#00f0ff',
                backgroundColor: gradient,
                borderWidth: 1.5,
                fill: true,
                tension: 0.25,
                pointBackgroundColor: '#00f0ff',
                pointRadius: 2
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                x: {
                    grid: { color: 'rgba(26, 37, 66, 0.1)' },
                    ticks: { color: '#5e6f8a', font: { family: 'Roboto Mono', size: 9 } }
                },
                y: {
                    grid: { color: 'rgba(26, 37, 66, 0.1)' },
                    ticks: { color: '#5e6f8a', precision: 0, font: { family: 'Roboto Mono', size: 9 } }
                }
            }
        }
    });
}

function renderProtocolChart(sshCount, httpCount) {
    if (protocolChart) {
        protocolChart.data.datasets[0].data = [sshCount, httpCount];
        protocolChart.update();
        return;
    }

    const ctx = document.getElementById('dashboardProtocolChart').getContext('2d');
    protocolChart = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: ['SSH', 'HTTP'],
            datasets: [{
                data: [sshCount, httpCount],
                backgroundColor: ['#ef4444', '#00f0ff'],
                borderColor: '#0d1222',
                borderWidth: 2
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: '80%',
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: { color: '#cbd5e1', font: { family: 'Space Grotesk', size: 10 } }
                }
            }
        }
    });
}

function renderSeverityChart(counts) {
    const data = [counts.LOW, counts.MEDIUM, counts.HIGH, counts.CRITICAL];
    
    if (severityChart) {
        severityChart.data.datasets[0].data = data;
        severityChart.update();
        return;
    }

    const ctx = document.getElementById('intelSeverityChart').getContext('2d');
    severityChart = new Chart(ctx, {
        type: 'polarArea',
        data: {
            labels: ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'],
            datasets: [{
                data: data,
                backgroundColor: [
                    'rgba(16, 185, 129, 0.25)', 
                    'rgba(245, 158, 11, 0.25)', 
                    'rgba(249, 115, 22, 0.25)', 
                    'rgba(239, 68, 68, 0.25)'
                ],
                borderColor: '#1a2542',
                borderWidth: 1.5
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: { color: '#cbd5e1', font: { family: 'Space Grotesk', size: 10 } }
                }
            },
            scales: {
                r: {
                    grid: { color: 'rgba(26, 37, 66, 0.15)' },
                    ticks: { display: false }
                }
            }
        }
    });
}

// --- UTILS ---
function showAndHideAlert(id) {
    const el = document.getElementById(id);
    if (!el) return;
    el.classList.remove("d-none");
    setTimeout(() => {
        el.classList.add("d-none");
    }, 4000);
}

function escapeHtml(str) {
    if (!str) return '';
    return str.toString()
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}
