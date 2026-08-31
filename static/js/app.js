// ===== PhishShield Frontend =====

const API = "";

// --- Tab switching ---
document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-content").forEach((c) => c.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById("tab-" + btn.dataset.tab).classList.add("active");
  });
});

// --- Example prefill ---
document.querySelectorAll(".example").forEach((a) => {
  a.addEventListener("click", (e) => {
    e.preventDefault();
    document.getElementById("urlInput").value = a.dataset.val;
  });
});

document.querySelectorAll(".example-msg").forEach((a) => {
  a.addEventListener("click", (e) => {
    e.preventDefault();
    document.getElementById("messageInput").value = a.dataset.val;
  });
});

// --- URL Analyze ---
document.getElementById("analyzeUrl").addEventListener("click", () => {
  const url = document.getElementById("urlInput").value.trim();
  if (!url) return shake("urlInput");
  analyzeURL(url);
});

document.getElementById("urlInput").addEventListener("keydown", (e) => {
  if (e.key === "Enter") document.getElementById("analyzeUrl").click();
});

async function analyzeURL(url) {
  setLoading("analyzeUrl", true);
  try {
    const res = await fetch(API + "/api/analyze/url", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    const data = await res.json();
    showResult(data);
    loadAlerts();
    loadStats();
  } catch (err) {
    alert("Error connecting to PhishShield API. Make sure the server is running.");
  } finally {
    setLoading("analyzeUrl", false);
  }
}

// --- Message Analyze ---
document.getElementById("analyzeMessage").addEventListener("click", () => {
  const msg = document.getElementById("messageInput").value.trim();
  if (!msg) return shake("messageInput");
  analyzeMessage(msg);
});

async function analyzeMessage(message) {
  setLoading("analyzeMessage", true);
  try {
    const res = await fetch(API + "/api/analyze/message", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message }),
    });
    const data = await res.json();
    showResult(data);
    loadAlerts();
    loadStats();
  } catch (err) {
    alert("Error connecting to PhishShield API. Make sure the server is running.");
  } finally {
    setLoading("analyzeMessage", false);
  }
}

// --- Render Result Card ---
function showResult(data) {
  const section = document.getElementById("resultSection");
  const card = document.getElementById("resultCard");

  section.classList.remove("hidden");
  card.className = "result-card level-" + data.level;

  document.getElementById("resultType").textContent = data.type + " Analysis";
  document.getElementById("resultTarget").textContent = data.target;
  document.getElementById("scoreValue").textContent = data.score;

  const bar = document.getElementById("riskBar");
  bar.style.width = "0%";
  setTimeout(() => (bar.style.width = data.score + "%"), 30);

  const levelIcons = { CRITICAL: "🔴", HIGH: "🟠", MEDIUM: "🟡", LOW: "🟢" };
  document.getElementById("resultLevel").textContent =
    (levelIcons[data.level] || "") + "  Risk Level: " + data.level;

  const reasonsList = document.getElementById("reasonsList");
  reasonsList.innerHTML = "";
  if (data.reasons.length === 0) {
    reasonsList.innerHTML = "<li>No specific threat indicators detected.</li>";
  } else {
    data.reasons.forEach((r) => {
      const li = document.createElement("li");
      li.textContent = r;
      reasonsList.appendChild(li);
    });
  }

  renderRecommendations(data);
  section.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function renderRecommendations(data) {
  const box = document.getElementById("recommendations");
  const recs = getRecommendations(data.level, data.type);
  box.innerHTML =
    "<h4>🔒 Security Recommendations</h4><ul>" +
    recs.map((r) => `<li>${r}</li>`).join("") +
    "</ul>";
}

function getRecommendations(level, type) {
  const base = {
    CRITICAL: [
      "Do NOT visit this URL or act on this message under any circumstances.",
      "Report this to your IT/security team immediately.",
      "If you have already clicked, run a full malware scan and change your passwords.",
      "Block the sender and mark as phishing in your email client.",
    ],
    HIGH: [
      "Treat this as highly suspicious — avoid clicking any links.",
      "Verify legitimacy by contacting the organization directly through official channels.",
      "Do not provide any personal or financial information.",
      "Consider reporting this URL/message to your security team.",
    ],
    MEDIUM: [
      "Exercise caution — some risk indicators were detected.",
      "Double-check the sender identity and the destination domain.",
      "Hover over links to preview the actual URL before clicking.",
      "If in doubt, do not interact with the content.",
    ],
    LOW: [
      "No major threats detected, but remain vigilant.",
      "Ensure HTTPS is used when entering any sensitive information.",
      "Keep your browser and antivirus software up to date.",
    ],
  };

  const urlExtra = [
    "Check the domain registration date at whois.domaintools.com.",
    "Use Google Safe Browsing to cross-verify: https://transparencyreport.google.com/safe-browsing/search",
  ];
  const msgExtra = [
    "Legitimate organizations will never ask for passwords via email or SMS.",
    "Use multi-factor authentication to protect your accounts.",
  ];

  const tips = [...(base[level] || base.LOW)];
  if (type === "URL") tips.push(...urlExtra);
  else tips.push(...msgExtra);
  return tips;
}

// --- Alerts Table ---
async function loadAlerts() {
  try {
    const res = await fetch(API + "/api/alerts");
    const alerts = await res.json();
    renderAlerts(alerts);
  } catch (_) {}
}

function renderAlerts(alerts) {
  const tbody = document.getElementById("alertsBody");
  if (alerts.length === 0) {
    tbody.innerHTML = '<tr class="empty-row"><td colspan="6">No alerts yet. Run a scan above.</td></tr>';
    return;
  }
  tbody.innerHTML = alerts
    .map((a) => {
      const levelIcons = { CRITICAL: "🔴", HIGH: "🟠", MEDIUM: "🟡", LOW: "🟢" };
      const scoreColor = { CRITICAL: "#ff4757", HIGH: "#ff7f50", MEDIUM: "#ffd700", LOW: "#2ed573" };
      return `
      <tr>
        <td style="color:var(--muted)">${a.id}</td>
        <td>${a.type === "URL" ? "🔗" : "✉️"} ${a.type}</td>
        <td style="max-width:320px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escHtml(a.target)}">${escHtml(a.target)}</td>
        <td class="score-cell" style="color:${scoreColor[a.level]}">${a.score}</td>
        <td><span class="badge badge-${a.level}">${levelIcons[a.level]} ${a.level}</span></td>
        <td style="color:var(--muted);font-size:0.8rem">${formatTime(a.timestamp)}</td>
      </tr>`;
    })
    .join("");
}

// --- Stats ---
async function loadStats() {
  try {
    const res = await fetch(API + "/api/stats");
    const s = await res.json();
    document.getElementById("statCritical").textContent = s.critical;
    document.getElementById("statHigh").textContent = s.high;
    document.getElementById("statMedium").textContent = s.medium;
    document.getElementById("statLow").textContent = s.low;
    document.getElementById("statTotal").textContent = s.total;
  } catch (_) {}
}

// --- Clear Alerts ---
document.getElementById("clearAlerts").addEventListener("click", async () => {
  if (!confirm("Clear all threat alerts?")) return;
  await fetch(API + "/api/alerts/clear", { method: "POST" });
  loadAlerts();
  loadStats();
  document.getElementById("resultSection").classList.add("hidden");
});

// --- Helpers ---
function setLoading(btnId, loading) {
  const btn = document.getElementById(btnId);
  btn.disabled = loading;
  btn.innerHTML = loading
    ? '<span class="spinner"></span>Analyzing…'
    : "Analyze";
}

function shake(id) {
  const el = document.getElementById(id);
  el.style.borderColor = "var(--critical)";
  el.focus();
  setTimeout(() => (el.style.borderColor = ""), 1200);
}

function escHtml(str) {
  return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function formatTime(iso) {
  const d = new Date(iso);
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

// --- Init ---
loadAlerts();
loadStats();
