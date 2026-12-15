from dataclasses import asdict
import html
import json
from pathlib import Path

from nta.detector import Alert


def write_html_report(
    html_path: str | Path,
    project_meta: dict,
    baseline: dict,
    alerts: list[Alert],
    suppressed_alerts: list[Alert],
    investigation: dict,
    mitigation: dict,
) -> Path:
    """Generate a self-contained interactive HTML investigation report."""
    payload = {
        "project": project_meta,
        "baseline": baseline,
        "alerts": [asdict(a) for a in alerts],
        "suppressed_alerts": [asdict(a) for a in suppressed_alerts],
        "investigation": investigation,
        "mitigation": mitigation,
    }
    data_json = json.dumps(payload).replace("</", "<\\/")

    name = html.escape(project_meta.get("student_name", "Mayank Chaudhary"))
    roll = html.escape(str(project_meta.get("roll_no", "2500320100699")))
    repo_url = project_meta.get("github_repo", "")
    repo_esc = html.escape(repo_url)

    repo_html = (
        f'<a href="{repo_esc}" target="_blank" rel="noopener">{repo_esc}</a>'
        if repo_url.startswith("http")
        else repo_esc or "Not configured"
    )

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Network Traffic Analysis Report - {name}</title>
<style>
  :root {{
    --bg: #f6f8fa;
    --card: #ffffff;
    --border: #d0d7de;
    --text: #1f2328;
    --muted: #59636e;
    --accent: #0969da;
    --crit: #cf222e;
    --high: #bc4c00;
    --med: #9a6700;
    --low: #1a7f37;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 24px;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
  }}
  .wrap {{ max-width: 1120px; margin: 0 auto; }}
  .header, .section {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 18px 20px;
    margin-bottom: 16px;
  }}
  .header-top {{
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 12px;
    flex-wrap: wrap;
  }}
  h1 {{ margin: 0 0 8px 0; font-size: 20px; }}
  h2 {{ margin: 0 0 12px 0; font-size: 16px; border-bottom: 1px solid var(--border); padding-bottom: 6px; }}
  .meta {{ font-size: 13px; color: var(--muted); }}
  .meta span {{ margin-right: 18px; display: inline-block; }}
  .meta a {{ color: var(--accent); text-decoration: none; }}
  .meta a:hover {{ text-decoration: underline; }}
  .btn {{
    border: 1px solid var(--border);
    background: #fff;
    color: var(--text);
    padding: 6px 12px;
    border-radius: 5px;
    cursor: pointer;
    font-size: 13px;
  }}
  .btn:hover {{ background: #f3f4f6; }}
  .btn.active {{ background: var(--accent); color: #fff; border-color: var(--accent); }}
  .kpis {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 12px;
    margin-bottom: 16px;
  }}
  .kpi {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 12px 16px;
  }}
  .kpi .label {{ font-size: 12px; color: var(--muted); }}
  .kpi .val {{ font-size: 22px; font-weight: 600; margin-top: 2px; }}
  .controls {{
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
    align-items: center;
    margin-bottom: 12px;
  }}
  input[type="text"], select {{
    padding: 6px 10px;
    border: 1px solid var(--border);
    border-radius: 5px;
    font-size: 13px;
    background: #fff;
  }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }}
  th {{ background: #f6f8fa; font-weight: 600; }}
  tr.alert-row {{ cursor: pointer; }}
  tr.alert-row:hover {{ background: #f6f8fa; }}
  .badge {{
    display: inline-block;
    padding: 2px 7px;
    border-radius: 10px;
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    color: #fff;
  }}
  .sev-critical {{ background: var(--crit); }}
  .sev-high {{ background: var(--high); }}
  .sev-medium {{ background: var(--med); }}
  .sev-low {{ background: var(--low); }}
  .detail-row {{ background: #f9fafb; display: none; }}
  .detail-row.open {{ display: table-row; }}
  pre {{
    margin: 6px 0 0 0;
    padding: 10px;
    background: #f3f4f6;
    border-radius: 4px;
    font-size: 12px;
    overflow-x: auto;
  }}
  .chart-wrap {{ position: relative; overflow-x: auto; }}
  .tooltip {{
    position: fixed;
    pointer-events: none;
    background: #1f2328;
    color: #fff;
    padding: 6px 9px;
    border-radius: 4px;
    font-size: 12px;
    display: none;
    z-index: 20;
  }}
  .grid-2 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; }}
  ul {{ margin: 6px 0; padding-left: 20px; font-size: 13px; }}
  .check-item {{ display: flex; align-items: flex-start; gap: 8px; margin-bottom: 6px; font-size: 13px; }}
  .check-item.done span {{ text-decoration: line-through; color: var(--muted); }}
  @media print {{
    body {{ background: #fff; padding: 0; }}
    .no-print {{ display: none; }}
    .detail-row {{ display: table-row !important; }}
  }}
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div class="header-top">
      <div>
        <h1>Network Traffic Analysis and Anomaly Detection Report</h1>
        <div class="meta">
          <span><strong>Name:</strong> {name}</span>
          <span><strong>Roll No:</strong> {roll}</span>
          <span><strong>GitHub:</strong> {repo_html}</span>
        </div>
      </div>
      <div class="no-print">
        <button class="btn" onclick="window.print()">Print / Save PDF</button>
      </div>
    </div>
  </div>

  <div class="kpis" id="kpis"></div>

  <div class="section">
    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; margin-bottom:8px;">
      <h2 style="border:none; margin:0; padding:0;">Traffic Spike &amp; Bandwidth Timeline (60s Windows)</h2>
      <div class="no-print">
        <button class="btn active" id="metric-bytes" onclick="setMetric('bytes')">Bytes</button>
        <button class="btn" id="metric-packets" onclick="setMetric('packets')">Packets</button>
      </div>
    </div>
    <div class="chart-wrap">
      <svg id="spike-chart" width="1060" height="200" viewBox="0 0 1060 200"></svg>
    </div>
  </div>

  <div class="section">
    <h2>Detected Alerts &amp; Whitelist Tuning</h2>
    <div class="controls no-print">
      <button class="btn active" data-sev="all" onclick="setSev('all', this)">All</button>
      <button class="btn" data-sev="critical" onclick="setSev('critical', this)">Critical</button>
      <button class="btn" data-sev="high" onclick="setSev('high', this)">High</button>
      <button class="btn" data-sev="medium" onclick="setSev('medium', this)">Medium</button>
      <select id="method-filter" onchange="renderAlerts()">
        <option value="all">All Methods</option>
        <option value="rule-based">Rule-based</option>
        <option value="behavior-based">Behavior-based</option>
      </select>
      <input type="text" id="search-box" placeholder="Search IP, port, MITRE, type..." oninput="renderAlerts()">
      <label style="font-size:13px; margin-left:auto;">
        <input type="checkbox" id="show-suppressed" onchange="renderAlerts()"> Show whitelisted
      </label>
    </div>
    <table>
      <thead>
        <tr>
          <th>Time (UTC)</th>
          <th>Severity</th>
          <th>Type</th>
          <th>Source</th>
          <th>Destination</th>
          <th>Port</th>
          <th>Method</th>
          <th>MITRE</th>
        </tr>
      </thead>
      <tbody id="alerts-body"></tbody>
    </table>
  </div>

  <div class="grid-2">
    <div class="section">
      <h2>Baseline Profile &amp; Assets</h2>
      <div id="baseline-box"></div>
    </div>
    <div class="section">
      <h2>Root Cause &amp; Indicators of Compromise</h2>
      <div id="rca-box"></div>
    </div>
  </div>

  <div class="section">
    <h2>Mitigation &amp; Prevention Checklist</h2>
    <div id="mitigation-box"></div>
  </div>
</div>
<div class="tooltip" id="tooltip"></div>

<script>
const REPORT = {data_json};
let currentSev = "all";
let chartMetric = "bytes";

function fmtTime(ts) {{
  return new Date(ts * 1000).toISOString().replace("T", " ").slice(0, 19);
}}

function renderKPIs() {{
  const b = REPORT.baseline;
  const items = [
    ["Packets Analyzed", b.packet_count],
    ["Total Bytes", b.total_bytes.toLocaleString()],
    ["Active Alerts", REPORT.alerts.length],
    ["Whitelisted Events", REPORT.suppressed_alerts.length],
    ["Duration (s)", b.duration_sec]
  ];
  document.getElementById("kpis").innerHTML = items.map(([k, v]) =>
    `<div class="kpi"><div class="label">${{k}}</div><div class="val">${{v}}</div></div>`
  ).join("");
}}

function setMetric(m) {{
  chartMetric = m;
  document.getElementById("metric-bytes").classList.toggle("active", m === "bytes");
  document.getElementById("metric-packets").classList.toggle("active", m === "packets");
  renderChart();
}}

function renderChart() {{
  const wins = REPORT.baseline.time_windows || [];
  const svg = document.getElementById("spike-chart");
  const tip = document.getElementById("tooltip");
  if (!wins.length) {{ svg.innerHTML = ""; return; }}

  const W = 1060, H = 200, padL = 55, padB = 28, padT = 14, padR = 12;
  const plotW = W - padL - padR, plotH = H - padT - padB;
  const maxVal = Math.max(...wins.map(w => w[chartMetric]), 1);
  const barW = Math.max(plotW / wins.length - 4, 6);

  let html = `<line x1="${{padL}}" y1="${{padT + plotH}}" x2="${{W - padR}}" y2="${{padT + plotH}}" stroke="#d0d7de"/>`;
  html += `<text x="6" y="${{padT + 10}}" font-size="11" fill="#59636e">${{maxVal.toLocaleString()}}</text>`;
  html += `<text x="6" y="${{padT + plotH}}" font-size="11" fill="#59636e">0</text>`;

  wins.forEach((w, i) => {{
    const v = w[chartMetric];
    const bh = Math.max((v / maxVal) * plotH, 2);
    const x = padL + i * (plotW / wins.length) + 2;
    const y = padT + plotH - bh;
    const isHigh = v > maxVal * 0.6;
    const color = isHigh ? "#cf222e" : "#0969da";
    html += `<rect x="${{x.toFixed(1)}}" y="${{y.toFixed(1)}}" width="${{barW.toFixed(1)}}" height="${{bh.toFixed(1)}}" fill="${{color}}" rx="2"
      data-info="${{w.start_utc}} UTC | ${{w.bytes.toLocaleString()}} bytes | ${{w.packets}} pkts"
      onmousemove="showTip(event, this.dataset.info)" onmouseleave="hideTip()"/>`;
    if (i % 3 === 0) {{
      html += `<text x="${{x.toFixed(1)}}" y="${{H - 8}}" font-size="10" fill="#59636e">${{w.start_utc.slice(0,5)}}</text>`;
    }}
  }});
  svg.innerHTML = html;
}}

function showTip(e, text) {{
  const tip = document.getElementById("tooltip");
  tip.style.display = "block";
  tip.textContent = text;
  tip.style.left = (e.clientX + 12) + "px";
  tip.style.top = (e.clientY - 24) + "px";
}}
function hideTip() {{ document.getElementById("tooltip").style.display = "none"; }}

function setSev(sev, btn) {{
  currentSev = sev;
  document.querySelectorAll("[data-sev]").forEach(b => b.classList.remove("active"));
  btn.classList.add("active");
  renderAlerts();
}}

function toggleDetail(id) {{
  document.getElementById(id).classList.toggle("open");
}}

function renderAlerts() {{
  const method = document.getElementById("method-filter").value;
  const q = document.getElementById("search-box").value.toLowerCase().trim();
  const includeSupp = document.getElementById("show-suppressed").checked;

  let list = REPORT.alerts.slice();
  if (includeSupp) list = list.concat(REPORT.suppressed_alerts);

  const filtered = list.filter(a => {{
    if (currentSev !== "all" && a.severity !== currentSev) return false;
    if (method !== "all" && a.method !== method) return false;
    if (q) {{
      const hay = `${{a.alert_type}} ${{a.src_ip}} ${{a.dst_ip}} ${{a.dst_port || ""}} ${{a.mitre_id}} ${{a.mitre_name}} ${{a.title}}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }}
    return true;
  }});

  const tbody = document.getElementById("alerts-body");
  if (!filtered.length) {{
    tbody.innerHTML = `<tr><td colspan="8" style="color:#59636e;">No matching alerts.</td></tr>`;
    return;
  }}

  tbody.innerHTML = filtered.map((a, idx) => {{
    const did = "det-" + idx;
    const suppTag = a.suppressed ? ` <small style="color:#59636e;">(whitelisted)</small>` : "";
    return `
      <tr class="alert-row" onclick="toggleDetail('${{did}}')">
        <td>${{fmtTime(a.start_ts)}}</td>
        <td><span class="badge sev-${{a.severity}}">${{a.severity}}</span></td>
        <td>${{a.alert_type}}${{suppTag}}</td>
        <td>${{a.src_ip}}</td>
        <td>${{a.dst_ip}}</td>
        <td>${{a.dst_port || "-"}}</td>
        <td>${{a.method}}</td>
        <td>${{a.mitre_id}} (${{a.mitre_name}})</td>
      </tr>
      <tr class="detail-row" id="${{did}}">
        <td colspan="8">
          <strong>${{a.title}}</strong>
          ${{a.suppression_reason ? `<div><em>${{a.suppression_reason}}</em></div>` : ""}}
          <pre>${{JSON.stringify({{details: a.details, asset: a.asset_info}}, null, 2)}}</pre>
        </td>
      </tr>`;
  }}).join("");
}}

function renderBaselineAndRCA() {{
  const b = REPORT.baseline;
  const seg = b.segments || {{}};
  const dns = b.dns_summary || {{}};
  const talkers = (b.top_talkers_by_bytes || []).map(([ip, bytes]) => `<li>${{ip}}: ${{bytes.toLocaleString()}} bytes</li>`).join("");
  document.getElementById("baseline-box").innerHTML = `
    <ul>
      <li><strong>Segments:</strong> North-South = ${{seg.north_south || 0}} pkts, East-West = ${{seg.east_west || 0}} pkts</li>
      <li><strong>Protocols:</strong> ${{JSON.stringify(b.protocols || {{}})}}</li>
      <li><strong>DNS:</strong> ${{dns.total_queries || 0}} queries, ${{dns.unique_domains || 0}} unique domains, avg len ${{dns.avg_length || 0}}</li>
      <li><strong>Bandwidth:</strong> avg ${{(b.bandwidth || {{}}).avg_bps || 0}} B/s</li>
    </ul>
    <strong style="font-size:13px;">Top Talkers (Bytes)</strong>
    <ul>${{talkers}}</ul>
  `;

  const inv = REPORT.investigation;
  const stages = (inv.root_cause_stages || []).map(s => `<li>${{s}}</li>`).join("");
  const iocs = inv.iocs || {{}};
  document.getElementById("rca-box").innerHTML = `
    <ul>${{stages}}</ul>
    <ul style="margin-top:8px;">
      <li><strong>External IoCs:</strong> ${{(iocs.external_ips || []).join(", ") || "None"}}</li>
      <li><strong>Suspicious Domains:</strong> ${{(iocs.suspicious_domains || []).join(", ") || "None"}}</li>
      <li><strong>Abused Ports:</strong> ${{(iocs.abused_ports || []).join(", ") || "None"}}</li>
      <li><strong>Carved PCAP:</strong> ${{inv.carved_pcap_path}} (${{inv.carved_pcap_packets}} pkts)</li>
    </ul>
  `;
}}

function renderMitigation() {{
  const m = REPORT.mitigation;
  const groups = [
    ["Containment Actions", m.containment || []],
    ["Recovery Actions", m.recovery || []],
    ["Prevention Recommendations", m.prevention || []]
  ];
  document.getElementById("mitigation-box").innerHTML = groups.map(([title, items]) => `
    <div style="margin-bottom:10px;">
      <strong style="font-size:13px;">${{title}}</strong>
      <div style="margin-top:6px;">
        ${{items.map(t => `
          <label class="check-item">
            <input type="checkbox" onchange="this.parentElement.classList.toggle('done', this.checked)">
            <span>${{t}}</span>
          </label>
        `).join("")}}
      </div>
    </div>
  `).join("");
}}

renderKPIs();
renderChart();
renderAlerts();
renderBaselineAndRCA();
renderMitigation();
</script>
</body>
</html>
"""

    out = Path(html_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        f.write(doc)
    return out
