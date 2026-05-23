// GHOSTTRAP DASHBOARD CONTROLLER

// Global Chart References
let timelineChart = null;
let protocolChart = null;

document.addEventListener("DOMContentLoaded", () => {
    // 1. Start UTC Clock
    startLiveClock();

    // 2. Load Stats and Render Charts
    loadStats();

    // 3. Load Recent Attacks
    loadRecentAttacks();

    // 4. Load Blacklist
    loadBlacklist();

    // 5. Establish SSE Real-time Stream
    initSSEStream();

    // 6. Bind Blacklist Form Submit
    document.getElementById("blacklist-form").addEventListener("submit", handleBlacklistSubmit);
});

// --- CLOCK ---
function startLiveClock() {
    const clockEl = document.getElementById("live-clock");
    setInterval(() => {
        const now = new Date();
        const utcStr = now.toUTCString().replace("GMT", "UTC");
        clockEl.textContent = utcStr;
    }, 1000);
}

// --- LOAD TELEMETRY ---
async function loadStats() {
    try {
        const res = await fetch("/api/stats");
        const stats = await res.json();

        // Update Summary Counts
        document.getElementById("stat-total-attacks").textContent = stats.total_attacks;
        document.getElementById("stat-unique-ips").textContent = stats.unique_ips;
        
        const topCountryEl = document.getElementById("stat-top-country");
        if (stats.top_countries && stats.top_countries.length > 0) {
            const tc = stats.top_countries[0];
            topCountryEl.innerHTML = `<span class="badge bg-cyber-dark border border-cyber me-1">${tc.country_code}</span> ${tc.country}`;
        } else {
            topCountryEl.textContent = "N/A";
        }

        // Render Charts
        renderTimelineChart(stats.timeline);
        renderProtocolChart(stats.ssh_count, stats.http_count);

        // Update Top IP Threats List
        renderTopThreats(stats.top_threats);

        // Update Top Lists tables
        renderTopLists(stats.top_usernames, stats.top_passwords, stats.top_paths);

    } catch (err) {
        console.error("Failed to load statistics:", err);
    }
}

// --- LOAD RECENT ATTACKS ---
async function loadRecentAttacks() {
    try {
        const res = await fetch("/api/attacks/recent?limit=30");
        const data = await res.json();
        
        const tbody = document.getElementById("live-attack-rows");
        if (data.length > 0) {
            tbody.innerHTML = "";
            data.forEach(attack => {
                appendAttackRow(attack, false);
            });
        }
    } catch (err) {
        console.error("Failed to load recent attacks:", err);
    }
}

// --- APPEND ATTACK ROW ---
function appendAttackRow(attack, isLive = false) {
    const tbody = document.getElementById("live-attack-rows");
    
    // Remove placeholder if present
    const placeholder = document.getElementById("no-attacks-placeholder");
    if (placeholder) {
        tbody.innerHTML = "";
    }

    const tr = document.createElement("tr");
    if (isLive) {
        tr.classList.add("new-row-highlight");
    }

    // Protocol Badge CSS Class
    const protoClass = attack.protocol === "SSH" ? "bg-cyber-red" : "bg-cyber-cyan";
    
    // Formulate Telemetry details
    let telemetryContent = "";
    if (attack.protocol === "SSH") {
        telemetryContent = `Tried username: <strong class="text-cyber-green">${escapeHtml(attack.detail1)}</strong>, password: <span class="text-cyber-orange">${escapeHtml(attack.detail2)}</span>`;
    } else {
        const probeBadge = attack.is_probe ? `<span class="badge bg-cyber-orange ms-2">Probe</span>` : '';
        telemetryContent = `<span class="text-cyber-green fw-bold">${escapeHtml(attack.detail1)}</span> <span class="font-monospace text-cyber-orange">${escapeHtml(attack.detail2)}</span>${probeBadge}`;
    }

    // Country info
    const countryText = attack.country_code !== "XX" 
        ? `<span class="badge bg-cyber-dark border border-cyber me-1">${attack.country_code}</span> ${attack.country}`
        : `<span class="text-muted">Unknown</span>`;

    // Row content HTML
    tr.innerHTML = `
        <td><span class="font-monospace text-muted" style="font-size: 0.85rem;">${attack.timestamp.split(" ")[1] || attack.timestamp}</span></td>
        <td><span class="badge ${protoClass}">${attack.protocol}</span></td>
        <td><strong class="font-monospace">${attack.source_ip}</strong></td>
        <td>${countryText}</td>
        <td>${telemetryContent}</td>
        <td><span class="font-monospace text-muted">${attack.port}</span></td>
        <td class="text-end">
            <a href="/ip/${attack.source_ip}" class="btn btn-xs btn-cyber py-0 px-2 fs-7 me-1" title="Inspect IP"><i class="fa-solid fa-magnifying-glass-chart"></i></a>
            <button class="btn btn-xs btn-cyber-danger py-0 px-2 fs-7" onclick="quickBlacklist('${attack.source_ip}')" title="Block IP"><i class="fa-solid fa-ban"></i></button>
        </td>
    `;

    if (isLive) {
        // Slide in at top
        tbody.insertBefore(tr, tbody.firstChild);
        // Keep table size capped at 50
        if (tbody.children.length > 50) {
            tbody.removeChild(tbody.lastChild);
        }
    } else {
        // Load initially at bottom
        tbody.appendChild(tr);
    }
}

// --- SSE STEAM LISTENER ---
function initSSEStream() {
    const source = new EventSource("/api/stream");
    
    source.onmessage = (event) => {
        const attack = JSON.parse(event.data);
        if (attack.status === "connected") {
            console.log("SSE Stream connected.");
            return;
        }

        // 1. Process and append row
        appendAttackRow(attack, true);

        // 2. Play trigger sound or update simple text counts immediately
        const totalEl = document.getElementById("stat-total-attacks");
        if (totalEl) {
            const currentTotal = parseInt(totalEl.textContent) || 0;
            totalEl.textContent = currentTotal + 1;
        }
    };

    source.onerror = (err) => {
        console.error("SSE stream error, re-establishing...", err);
        source.close();
        setTimeout(initSSEStream, 5000); // Reconnect loop
    };

    // Periodically reload charts and lists every 20 seconds to keep telemetry graphs updated
    setInterval(loadStats, 20000);
}

// --- RENDER TOP THREAT IP LIST ---
function renderTopThreats(threats) {
    const list = document.getElementById("top-threat-list");
    if (!threats || threats.length === 0) {
        list.innerHTML = `<li class="list-group-item text-center text-muted">No active threat profiles found.</li>`;
        return;
    }

    list.innerHTML = "";
    threats.forEach(t => {
        const item = document.createElement("li");
        item.className = "list-group-item d-flex justify-content-between align-items-center";
        
        const badgeColor = t.threat_score >= 100 ? "bg-cyber-red" : (t.threat_score >= 50 ? "bg-cyber-orange" : "bg-cyber-yellow text-dark");
        
        item.innerHTML = `
            <div>
                <a href="/ip/${t.ip}" class="text-decoration-none fw-bold font-monospace ${t.threat_score >= 100 ? 'text-cyber-red' : 'text-cyber-cyan'}">${t.ip}</a>
                <div class="fs-7 text-muted">
                    <span class="badge bg-cyber-dark border border-cyber me-1">${t.country_code}</span> ${t.isp}
                </div>
            </div>
            <span class="badge ${badgeColor} font-monospace">${t.threat_score} pts</span>
        `;
        list.appendChild(item);
    });
}

// --- RENDER TOP ATTEMPTS TABLES ---
function renderTopLists(usernames, passwords, paths) {
    // Usernames
    const userBody = document.getElementById("top-usernames-rows");
    if (usernames && usernames.length > 0) {
        userBody.innerHTML = "";
        usernames.forEach(u => {
            userBody.innerHTML += `<tr>
                <td><strong class="font-monospace text-cyber-cyan">${escapeHtml(u.username)}</strong></td>
                <td class="text-end font-monospace text-cyber-green fw-bold">${u.count}</td>
            </tr>`;
        });
    } else {
        userBody.innerHTML = `<tr><td colspan="2" class="text-center text-muted">No usernames captured.</td></tr>`;
    }

    // Passwords
    const passBody = document.getElementById("top-passwords-rows");
    if (passwords && passwords.length > 0) {
        passBody.innerHTML = "";
        passwords.forEach(p => {
            passBody.innerHTML += `<tr>
                <td><span class="font-monospace text-cyber-orange">${escapeHtml(p.password)}</span></td>
                <td class="text-end font-monospace text-cyber-green fw-bold">${p.count}</td>
            </tr>`;
        });
    } else {
        passBody.innerHTML = `<tr><td colspan="2" class="text-center text-muted">No passwords captured.</td></tr>`;
    }

    // Paths
    const pathBody = document.getElementById("top-paths-rows");
    if (paths && paths.length > 0) {
        pathBody.innerHTML = "";
        paths.forEach(p => {
            pathBody.innerHTML += `<tr>
                <td><span class="font-monospace text-muted">${escapeHtml(p.path)}</span></td>
                <td class="text-end font-monospace text-cyber-green fw-bold">${p.count}</td>
            </tr>`;
        });
    } else {
        pathBody.innerHTML = `<tr><td colspan="2" class="text-center text-muted">No HTTP probes captured.</td></tr>`;
    }
}

// --- RENDER TIMELINE CHART ---
function renderTimelineChart(timelineData) {
    const labels = timelineData.map(item => item.time_bucket.split(" ")[1] || item.time_bucket);
    const data = timelineData.map(item => item.count);

    if (timelineChart) {
        timelineChart.data.labels = labels;
        timelineChart.data.datasets[0].data = data;
        timelineChart.update();
        return;
    }

    const ctx = document.getElementById('attackTimelineChart').getContext('2d');
    const gradient = ctx.createLinearGradient(0, 0, 0, 300);
    gradient.addColorStop(0, 'rgba(0, 240, 255, 0.4)');
    gradient.addColorStop(1, 'rgba(0, 240, 255, 0.0)');

    timelineChart = new Chart(ctx, {
        type: 'line',
        data: {
            labels: labels,
            datasets: [{
                label: 'Attacks',
                data: data,
                borderColor: '#00f0ff',
                backgroundColor: gradient,
                borderWidth: 2,
                fill: true,
                tension: 0.3,
                pointBackgroundColor: '#00f0ff',
                pointBorderColor: '#0b0f19',
                pointRadius: 4
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { display: false }
            },
            scales: {
                x: {
                    grid: { color: 'rgba(30, 51, 90, 0.2)' },
                    ticks: { color: '#64748b', font: { family: 'Share Tech Mono' } }
                },
                y: {
                    grid: { color: 'rgba(30, 51, 90, 0.2)' },
                    ticks: { color: '#64748b', precision: 0, font: { family: 'Share Tech Mono' } }
                }
            }
        }
    });
}

// --- RENDER PROTOCOL BREAKDOWN CHART ---
function renderProtocolChart(sshCount, httpCount) {
    if (protocolChart) {
        protocolChart.data.datasets[0].data = [sshCount, httpCount];
        protocolChart.update();
        return;
    }

    const ctx = document.getElementById('protocolChart').getContext('2d');
    protocolChart = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: ['SSH', 'HTTP'],
            datasets: [{
                data: [sshCount, httpCount],
                backgroundColor: ['#ff0055', '#00f0ff'],
                borderColor: '#0d1527',
                borderWidth: 3
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: '75%',
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: {
                        color: '#f8fafc',
                        font: { family: 'Space Grotesk', size: 12 },
                        padding: 15
                    }
                }
            }
        }
    });
}

// --- BLACKLIST API HANDLING ---

async function loadBlacklist() {
    try {
        const res = await fetch("/api/blacklist");
        const list = await res.json();
        
        const tbody = document.getElementById("blacklist-rows");
        const countEl = document.getElementById("stat-blacklisted");
        countEl.textContent = list.length;

        if (list.length > 0) {
            tbody.innerHTML = "";
            list.forEach(item => {
                const tr = document.createElement("tr");
                tr.innerHTML = `
                    <td><strong class="font-monospace text-cyber-orange">${item.ip}</strong></td>
                    <td class="text-muted">${escapeHtml(item.reason)}</td>
                    <td class="font-monospace text-muted fs-7">${item.timestamp}</td>
                    <td class="text-end">
                        <button class="btn btn-xs btn-cyber-success py-0 px-2 fs-7" onclick="unblacklistIp('${item.ip}')"><i class="fa-solid fa-unlock"></i></button>
                    </td>
                `;
                tbody.appendChild(tr);
            });
        } else {
            tbody.innerHTML = `<tr id="no-blacklist-placeholder"><td colspan="4" class="text-center text-muted">No IPs currently blacklisted.</td></tr>`;
        }
    } catch (err) {
        console.error("Failed to load blacklist:", err);
    }
}

async function handleBlacklistSubmit(e) {
    e.preventDefault();
    const ipInput = document.getElementById("blacklist-ip");
    const reasonInput = document.getElementById("blacklist-reason");
    const ip = ipInput.value.trim();
    const reason = reasonInput.value.trim() || "Manual block via dashboard";

    if (!ip) return;

    try {
        const res = await fetch("/api/blacklist", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ ip, reason })
        });
        const data = await res.json();
        
        if (data.success) {
            ipInput.value = "";
            reasonInput.value = "";
            showAndHideAlert("blacklist-success-alert");
            loadBlacklist();
            loadStats(); // Update totals
        } else {
            showAndHideAlert("blacklist-error-alert");
        }
    } catch (err) {
        console.error("Error submitting blacklist:", err);
        showAndHideAlert("blacklist-error-alert");
    }
}

async function unblacklistIp(ip) {
    if (!confirm(`Are you sure you want to remove ${ip} from the blacklist?`)) return;

    try {
        const res = await fetch("/api/blacklist", {
            method: "DELETE",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ ip })
        });
        const data = await res.json();
        if (data.success) {
            loadBlacklist();
            loadStats();
        }
    } catch (err) {
        console.error("Failed to unblacklist IP:", err);
    }
}

function quickBlacklist(ip) {
    const reason = prompt(`Enter blacklist reason for IP ${ip}:`, "Abusive scanning behavior detected");
    if (reason === null) return; // User cancelled
    
    fetch("/api/blacklist", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip, reason })
    })
    .then(res => res.json())
    .then(data => {
        if (data.success) {
            loadBlacklist();
            loadStats();
        }
    })
    .catch(err => console.error("Error blocking IP:", err));
}

// --- UTILS ---
function showAndHideAlert(id) {
    const el = document.getElementById(id);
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
