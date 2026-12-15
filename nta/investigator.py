from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from nta.baseline import is_internal_ip, parse_subnets
from nta.detector import Alert
from nta.pcap_io import Packet, write_pcap


def _fmt_ts(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def investigate_incidents(
    packets: list[Packet],
    alerts: list[Alert],
    assets_cfg: dict,
    carve_path: str | Path | None = None,
) -> dict:
    """Build IoCs, attack timeline, root-cause stages, and carve evidence PCAP."""
    nets = parse_subnets(assets_cfg.get("internal_subnets", []))
    hosts = assets_cfg.get("hosts", {})

    external_iocs: set[str] = set()
    compromised_hosts: set[str] = set()
    targeted_hosts: set[str] = set()
    suspicious_domains: set[str] = set()
    abused_ports: set[int] = set()
    mitre_techniques: dict[str, str] = {}
    severity_counts: Counter[str] = Counter()

    timeline = []
    for a in sorted(alerts, key=lambda x: x.start_ts):
        severity_counts[a.severity] += 1
        mitre_techniques[a.mitre_id] = a.mitre_name
        if a.dst_port:
            abused_ports.add(a.dst_port)

        if not is_internal_ip(a.src_ip, nets):
            external_iocs.add(a.src_ip)
        else:
            # Internal host making outbound C2, exfil, tunneling, or lateral movement
            if a.alert_type in ("C2_BEACONING", "DNS_TUNNELING", "DATA_EXFILTRATION", "LATERAL_MOVEMENT", "IDS_SIGNATURE"):
                compromised_hosts.add(a.src_ip)

        for ip_item in [x.strip() for x in a.dst_ip.split(",") if x.strip()]:
            if is_internal_ip(ip_item, nets):
                targeted_hosts.add(ip_item)
            else:
                external_iocs.add(ip_item)

        if "base_domain" in a.details:
            suspicious_domains.add(a.details["base_domain"])

        timeline.append(
            {
                "start": _fmt_ts(a.start_ts),
                "end": _fmt_ts(a.end_ts),
                "alert_type": a.alert_type,
                "severity": a.severity,
                "title": a.title,
                "src_ip": a.src_ip,
                "dst_ip": a.dst_ip,
                "dst_port": a.dst_port,
                "method": a.method,
                "mitre": f"{a.mitre_id} ({a.mitre_name})",
                "details": a.details,
            }
        )

    # Check packets for suspicious TLS SNIs linked to alerts
    for pkt in packets:
        if pkt.tls_sni and pkt.dst_ip in external_iocs:
            suspicious_domains.add(pkt.tls_sni)

    # Identify attack stages based on observed alert types
    alert_types = {a.alert_type for a in alerts}
    stages = []
    if "PORT_SCAN" in alert_types or "BRUTE_FORCE" in alert_types:
        stages.append(
            "Entry Vector / Initial Access: External host(s) performed port scanning and credential brute-force attempts against SSH/RDP services."
        )
    if "IDS_SIGNATURE" in alert_types or "C2_BEACONING" in alert_types or "UNUSUAL_PORT" in alert_types:
        stages.append(
            "Command & Control (C2): Compromised internal workstation established non-standard port callbacks and periodic beaconing to external C2 infrastructure."
        )
    if "LATERAL_MOVEMENT" in alert_types:
        stages.append(
            "Lateral Movement: Compromised host probed multiple internal servers over SMB/RPC/RDP (ports 135, 445, 3389)."
        )
    if "DNS_TUNNELING" in alert_types or "DATA_EXFILTRATION" in alert_types:
        stages.append(
            "Data Exfiltration: High-entropy DNS tunneling queries and large asymmetric outbound transfers were observed toward external endpoints."
        )
    if "DDOS_FLOOD" in alert_types or "TRAFFIC_SPIKE" in alert_types:
        stages.append(
            "Availability Impact: High-rate inbound packet flood targeted internal web/file services."
        )

    affected_systems = []
    for ip in sorted(compromised_hosts | targeted_hosts):
        meta = hosts.get(ip, {})
        affected_systems.append(
            {
                "ip": ip,
                "hostname": meta.get("name", "unknown"),
                "role": meta.get("role", "unknown"),
                "status": "compromised_source" if ip in compromised_hosts else "targeted",
            }
        )

    # PCAP carving: keep packets involving external IoCs or suspicious domains/ports
    carved_count = 0
    if carve_path is not None and packets:
        carved = [
            p
            for p in packets
            if (
                p.src_ip in external_iocs
                or p.dst_ip in external_iocs
                or (p.dns_query and any(dom in p.dns_query for dom in suspicious_domains))
                or (p.src_ip in compromised_hosts and is_internal_ip(p.dst_ip, nets) and p.dst_port in (135, 445, 3389))
            )
        ]
        write_pcap(carve_path, carved)
        carved_count = len(carved)

    return {
        "severity_counts": dict(severity_counts),
        "affected_systems": affected_systems,
        "iocs": {
            "external_ips": sorted(external_iocs),
            "suspicious_domains": sorted(suspicious_domains),
            "abused_ports": sorted(abused_ports),
        },
        "mitre_attack": [{"id": k, "name": v} for k, v in sorted(mitre_techniques.items())],
        "root_cause_stages": stages,
        "timeline": timeline,
        "carved_pcap_packets": carved_count,
        "carved_pcap_path": str(carve_path) if carve_path else "",
    }
