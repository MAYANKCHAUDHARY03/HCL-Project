from dataclasses import asdict
import json
from pathlib import Path

from nta.detector import Alert
from nta.html_report import write_html_report
from nta.pdf_report import markdown_to_pdf


def build_mitigation_plan(investigation: dict) -> dict:
    """Build containment, recovery, and long-term hardening steps based on findings."""
    iocs = investigation.get("iocs", {})
    affected = investigation.get("affected_systems", [])
    compromised = [s["ip"] for s in affected if s["status"] == "compromised_source"]

    containment = []
    if iocs.get("external_ips"):
        containment.append(f"Block malicious external IPs at perimeter firewall: {', '.join(iocs['external_ips'])}.")
    if iocs.get("suspicious_domains"):
        containment.append(f"Sinkhole or block suspicious domains in DNS resolver: {', '.join(iocs['suspicious_domains'])}.")
    if compromised:
        containment.append(f"Isolate compromised internal host(s) from LAN/VLAN: {', '.join(compromised)}.")
    containment.append("Reset credentials and revoke active sessions for accounts on affected systems.")

    recovery = [
        "Image or re-provision compromised hosts and verify persistence mechanisms are removed.",
        "Patch exposed services (SSH, RDP, SMB) and disable unused ports on servers.",
        "Deploy updated Suricata/Snort signatures for detected C2 ports and suspicious TLS SNIs.",
    ]

    prevention = [
        "Enforce egress filtering: restrict outbound traffic on non-standard ports (e.g., 4444, 8088, 8443).",
        "Segment workstation VLANs from server/DB VLANs and restrict East-West SMB/RDP/RPC access.",
        "Enable DNS query logging and entropy/length monitoring to catch DNS tunneling early.",
        "Apply least-privilege and Zero Trust network access controls across internal services.",
        "Continue tuning whitelist rules for approved business traffic (e.g., OS update servers).",
    ]
    return {
        "containment": containment,
        "recovery": recovery,
        "prevention": prevention,
    }


def write_reports(
    out_dir: str | Path,
    baseline: dict,
    alerts: list[Alert],
    suppressed_alerts: list[Alert],
    investigation: dict,
    project_meta: dict | None = None,
) -> tuple[Path, Path, Path, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    mitigation = build_mitigation_plan(investigation)
    meta = project_meta or {}

    summary_json = {
        "project": meta,
        "baseline": baseline,
        "alerts": [asdict(a) for a in alerts],
        "suppressed_alerts": [asdict(a) for a in suppressed_alerts],
        "investigation": investigation,
        "mitigation": mitigation,
    }
    json_path = out / "analysis_summary.json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(summary_json, f, indent=2)

    lines: list[str] = []
    lines.append("# Network Traffic Analysis and Anomaly Detection Report\n")

    student_name = meta.get("student_name", "Mayank Chaudhary")
    roll_no = meta.get("roll_no", "2500320100699")
    github_repo = meta.get("github_repo", "")
    lines.append(f"- Name: {student_name}")
    lines.append(f"- Roll No: {roll_no}")
    if github_repo:
        lines.append(f"- GitHub Repository: {github_repo}")
    lines.append("")

    lines.append("## 1. Summary")
    lines.append(f"- Total packets analyzed: {baseline['packet_count']}")
    lines.append(f"- Total bytes observed: {baseline['total_bytes']} bytes over {baseline['duration_sec']}s")
    lines.append(f"- Active alerts triggered: {len(alerts)} (suppressed by whitelist: {len(suppressed_alerts)})")
    sev = investigation.get("severity_counts", {})
    if sev:
        sev_str = ", ".join(f"{k}: {v}" for k, v in sev.items())
        lines.append(f"- Severity breakdown: {sev_str}")
    lines.append("")

    lines.append("### Affected Systems")
    for sys_info in investigation.get("affected_systems", []):
        lines.append(
            f"- {sys_info['ip']} ({sys_info['hostname']}, {sys_info['role']}) - {sys_info['status']}"
        )
    if not investigation.get("affected_systems"):
        lines.append("- None identified.")
    lines.append("")

    lines.append("## 2. Baseline Traffic Profile")
    segs = baseline.get("segments", {})
    lines.append(
        f"- Traffic segments: North-South = {segs.get('north_south', 0)} pkts, "
        f"East-West = {segs.get('east_west', 0)} pkts"
    )
    lines.append(f"- Protocols: {baseline.get('protocols', {})}")
    bw = baseline.get("bandwidth", {})
    lines.append(
        f"- Bandwidth: avg {bw.get('avg_bps', 0)} B/s, "
        f"mean {bw.get('mean_bytes_per_window', 0)} B/window (stdev {bw.get('stdev_bytes_per_window', 0)})"
    )
    dns_s = baseline.get("dns_summary", {})
    lines.append(
        f"- DNS queries: {dns_s.get('total_queries', 0)} total, "
        f"{dns_s.get('unique_domains', 0)} unique domains, avg query length {dns_s.get('avg_length', 0)}"
    )
    lines.append("- Top talkers (bytes):")
    for ip, b in baseline.get("top_talkers_by_bytes", []):
        lines.append(f"  - {ip}: {b} bytes")
    lines.append("")

    lines.append("## 3. Detected Alerts & Evidence")
    if alerts:
        lines.append("| Time (UTC) | Severity | Method | Type | Source | Destination | Port | MITRE |")
        lines.append("|---|---|---|---|---|---|---|---|")
        for item in investigation.get("timeline", []):
            port_s = str(item["dst_port"]) if item["dst_port"] else "-"
            lines.append(
                f"| {item['start']} | {item['severity']} | {item['method']} | "
                f"{item['alert_type']} | {item['src_ip']} | {item['dst_ip']} | {port_s} | {item['mitre']} |"
            )
    else:
        lines.append("No active alerts triggered.")
    lines.append("")

    if suppressed_alerts:
        lines.append("### Whitelisted / Suppressed Events")
        for s_alert in suppressed_alerts:
            lines.append(
                f"- {s_alert.alert_type} ({s_alert.src_ip} -> {s_alert.dst_ip}:{s_alert.dst_port}) "
                f"suppressed ({s_alert.suppression_reason})"
            )
        lines.append("")

    lines.append("## 4. Root Cause Analysis & Indicators of Compromise")
    for stage in investigation.get("root_cause_stages", []):
        lines.append(f"- {stage}")
    lines.append("")
    iocs = investigation.get("iocs", {})
    lines.append(f"- External IoC IPs: {', '.join(iocs.get('external_ips', [])) or 'None'}")
    lines.append(f"- Suspicious Domains: {', '.join(iocs.get('suspicious_domains', [])) or 'None'}")
    lines.append(f"- Abused Ports: {', '.join(str(p) for p in iocs.get('abused_ports', [])) or 'None'}")
    if investigation.get("carved_pcap_path"):
        lines.append(
            f"- Carved PCAP evidence: `{investigation['carved_pcap_path']}` "
            f"({investigation.get('carved_pcap_packets', 0)} packets)"
        )
    lines.append("")

    lines.append("## 5. Mitigation, Recovery & Prevention")
    lines.append("### Containment Actions")
    for step in mitigation["containment"]:
        lines.append(f"- {step}")
    lines.append("")
    lines.append("### Recovery Actions")
    for step in mitigation["recovery"]:
        lines.append(f"- {step}")
    lines.append("")
    lines.append("### Prevention Recommendations")
    for step in mitigation["prevention"]:
        lines.append(f"- {step}")
    lines.append("")

    md_text = "\n".join(lines)
    md_path = out / "investigation_report.md"
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(md_text)

    pdf_path = markdown_to_pdf(md_text, out / "investigation_report.pdf")
    html_path = write_html_report(
        out / "investigation_report.html",
        meta,
        baseline,
        alerts,
        suppressed_alerts,
        investigation,
        mitigation,
    )
    return md_path, json_path, pdf_path, html_path
