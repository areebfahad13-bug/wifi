const $ = s => document.querySelector(s);
const esc = v => String(v ?? "-").replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const TABS = ["Overview & Networks", "Channel Congestion", "Local Network Discovery", "Security Report"];
let report = null, tab = 0, sort = ["score", 1], query = "", charts = [];
const icons = () => window.lucide && lucide.createIcons();
const badge = g => `<span class="g ${g}">${g}</span>`;
const empty = (t, d) => `<div class="empty"><h2>${esc(t)}</h2><p class="muted">${esc(d)}</p></div>`;
const table = (heads, rows) => `<div class="wrap"><table><thead><tr>${heads.map(h => `<th>${h}</th>`).join("")}</tr></thead><tbody>${rows}</tbody></table></div>`;

function setTheme(t) { document.documentElement.dataset.theme = t; if (report) render(); }
setTheme(matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");

function networkRows() {
  const [k, d] = sort;
  return report.networks.map((n, id) => ({ ...n, id }))
    .filter(n => `${n.ssid} ${n.bssid} ${n.category}`.toLowerCase().includes(query))
    .sort((a, b) => d * (typeof a[k] === "number" ? a[k] - b[k] : String(a[k]).localeCompare(b[k])))
    .map(n => `<tr data-id="${n.id}" tabindex="0"><td>${esc(n.ssid)}</td><td class="mono">${esc(n.bssid)}</td>
      <td>${n.band} GHz / ${n.channel}</td><td><span class="bar"><u style="width:${Math.min(100, n.signal)}%"></u></span>${n.rssi} dBm</td>
      <td>${esc(n.category)}${n.tkip ? " (TKIP)" : ""}</td><td>${badge(n.grade)} ${n.score}</td>
      <td>${esc(n.findings.length ? n.findings[0].issue + (n.findings.length > 1 ? ` (+${n.findings.length - 1})` : "") : "None")}</td></tr>`).join("");
}

function chart(id, data, rec) {
  if (!window.Chart) return;
  const color = getComputedStyle(document.documentElement).getPropertyValue("--muted").trim();
  charts.push(new Chart($(id), { type: "bar", data: { labels: Object.keys(data), datasets: [{ label: "Overlap score",
    data: Object.values(data), backgroundColor: Object.keys(data).map(c => +c === rec ? "#15803D" : "#64748B") }] },
    options: { maintainAspectRatio: false, animation: false, plugins: { legend: { display: false } },
      scales: { x: { ticks: { color } }, y: { beginAtZero: true, ticks: { color } } } } }));
}

function render() {
  const r = report, nets = r?.networks ?? [], c = r?.congestion, peak = c?.most_congested;
  const kpi = (label, value, sub = "") => `<div class="kpi">${label}<b class="num">${value}</b><span class="muted">${sub}</span></div>`;
  $("#kpis").innerHTML = kpi("Total access points", r ? nets.length : "-") +
    kpi("Critical / high-risk networks", r ? nets.filter(n => "DF".includes(n.grade)).length : "-", "Grades D and F") +
    kpi("Most congested channel", peak ? peak.channel : "-", peak ? `${peak.band} GHz. Recommended: ${c.recommended}` : "") +
    kpi("Active local hosts", r?.discovery.status === "ok" ? r.devices.length : "-", r && r.discovery.status !== "ok" ? "Discovery unavailable" : "");
  $("#tabs").innerHTML = TABS.map((t, i) => `<button data-tab="${i}" class="${i === tab ? "on" : ""}">${t}</button>`).join("");
  $("#stamp").textContent = r ? "Last scan " + new Date(r.timestamp).toLocaleString() : "No scan yet";
  $("#banner").innerHTML = r?.error ? `<div class="note" role="alert"><i data-lucide="wifi-off"></i>${esc(r.error)}</div>` : "";
  charts.forEach(x => x.destroy()); charts = [];
  const v = $("#view");
  if (!r) v.innerHTML = empty("No scan results", "Select Run Scan to detect nearby networks.");
  else if (tab === 0) v.innerHTML = !nets.length ? empty("No access points found", "Check that the wireless adapter is enabled, then run the scan again.") :
    `<input id="search" placeholder="Search SSID, BSSID or protocol" value="${esc(query)}"><p></p>` +
    table(["SSID:ssid", "BSSID:bssid", "Band / Channel:channel", "Signal:rssi", "Encryption:category", "Grade:score", "Flagged issues"]
      .map(h => { const [l, k] = h.split(":"); return k ? `<span data-sort="${k}">${l}</span>` : l; }), networkRows());
  else if (tab === 1) {
    v.innerHTML = `<h2>2.4 GHz (recommended: ${c.recommended24})</h2><div class="chart"><canvas id="c24"></canvas></div>
      <h2>5 GHz (recommended: ${c.recommended5})</h2><div class="chart"><canvas id="c5"></canvas></div>
      <p class="muted">The recommended channel is green. 5 GHz counts same-channel networks only.</p>`;
    chart("#c24", c.band24, c.recommended24); chart("#c5", c.band5, c.recommended5);
  } else if (tab === 2) {
    const d = r.discovery;
    v.innerHTML = (d.status === "unprivileged" ? `<div class="note">${esc(d.message)} To enable ARP scanning, close the server, then run <span class="mono">run.bat</span> as administrator (Windows) or <span class="mono">sudo ./run.sh</span> (Linux).</div>` : "") +
      (r.devices.length ? table(["IP address", "MAC address", "Vendor", "Latency ms"], r.devices.map(h =>
        `<tr><td class="mono">${esc(h.ip)}</td><td class="mono">${esc(h.mac)}</td><td>${esc(h.vendor)}</td><td>${esc(h.latency_ms)}</td></tr>`).join(""))
        : empty("No hosts to show", d.message));
  } else {
    const bad = nets.flatMap(n => n.findings.map(f => [n, f]));
    v.innerHTML = `<h2>Executive summary</h2><p>${nets.length} access points scanned; ${nets.filter(n => "DF".includes(n.grade)).length} are high risk.</p>
      <p>${[..."ABCDF"].map(g => `${badge(g)} ${nets.filter(n => n.grade === g).length}`).join(" &nbsp; ")}</p>
      <p><button data-export="csv">Download CSV</button> <button data-export="txt">Download TXT</button> <button data-export="html">Print Report</button></p>` +
      table(["Network", "Misconfiguration", "Remediation"], bad.map(([n, f]) => `<tr><td>${esc(n.ssid)}<br><span class="mono muted">${esc(n.bssid)}</span></td><td>${esc(f.issue)}</td><td>${esc(f.fix)}</td></tr>`).join(""));
  }
  icons();
}

function openDrawer(n) {
  const d = $("#drawer");
  d.innerHTML = `<button id="close" aria-label="Close"><i data-lucide="x"></i></button><h2>${esc(n.ssid)}</h2>
    <p class="mono">${esc(n.bssid)}</p><p>${badge(n.grade)} Score ${n.score} of 100</p><p class="muted">Reported security: ${esc(n.auth)}</p>` +
    n.findings.map(f => `<div class="finding"><b>-${f.points} points</b><p>${esc(f.issue)}</p><p class="muted">${esc(f.fix)}</p></div>`).join("");
  d.hidden = false; icons(); $("#close").focus();
}

async function runScan() {
  const b = $("#run"); b.disabled = true; b.classList.add("busy"); b.querySelector("span").textContent = "Scanning";
  try {
    const res = await fetch("/api/scan", { method: "POST" });
    if (!res.ok) throw new Error(`Server returned ${res.status}`);
    report = await res.json(); render();
  } catch (e) {
    $("#banner").innerHTML = `<div class="note" role="alert">Scan failed: ${esc(e.message)}. Check that the server is running.</div>`;
  }
  b.disabled = false; b.classList.remove("busy"); b.querySelector("span").textContent = "Run Scan";
}

document.addEventListener("click", e => {
  const t = e.target.closest("[data-tab],[data-sort],[data-id],[data-export],#close,#run,#theme");
  if (!t) return;
  if (t.id === "run") runScan();
  else if (t.id === "theme") setTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");
  else if (t.id === "close") $("#drawer").hidden = true;
  else if (t.dataset.tab) { tab = +t.dataset.tab; render(); }
  else if (t.dataset.sort) { sort = [t.dataset.sort, sort[0] === t.dataset.sort ? -sort[1] : 1]; render(); }
  else if (t.dataset.id) openDrawer(report.networks[t.dataset.id]);
  else if (t.dataset.export) {
    $("#exp").open = false;
    if (!report) $("#banner").innerHTML = `<div class="note">Run a scan before exporting.</div>`;
    else if (t.dataset.export === "html") window.open("/api/export/html");
    else location.href = `/api/export/${t.dataset.export}`;
  }
});
document.addEventListener("input", e => {
  if (e.target.id === "search") { query = e.target.value.toLowerCase(); $("#view tbody").innerHTML = networkRows(); }
});
document.addEventListener("keydown", e => {
  if (e.key === "Escape") $("#drawer").hidden = true;
  if (e.key === "Enter" && e.target.dataset.id) openDrawer(report.networks[e.target.dataset.id]);
});

render();
fetch("/api/status").then(r => r.json()).then(s => {
  $("#priv").textContent = `${s.privilege.os}: ${s.privilege.elevated ? "Elevated Privileges" : "Standard User"}`;
  if (s.report) { report = s.report; render(); }
});
