from collections import defaultdict
from dataclasses import dataclass, field
import statistics

from nta.baseline import is_internal_ip, parse_subnets, shannon_entropy
from nta.pcap_io import Packet, TCP_ACK, TCP_PSH, TCP_SYN


@dataclass
class Alert:
    alert_type: str
    severity: str
    title: str
    src_ip: str
    dst_ip: str
    dst_port: int | None
    proto: str
    start_ts: float
    end_ts: float
    method: str  # rule-based or behavior-based
    mitre_id: str
    mitre_name: str
    details: dict = field(default_factory=dict)
    suppressed: bool = False
    suppression_reason: str = ""
    asset_info: dict = field(default_factory=dict)


def _is_syn_only(pkt: Packet) -> bool:
    return pkt.proto == "TCP" and (pkt.tcp_flags & TCP_SYN) != 0 and (pkt.tcp_flags & TCP_ACK) == 0


def _base_domain(qname: str) -> str:
    parts = qname.strip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else qname


def _subdomain_part(qname: str) -> str:
    parts = qname.strip(".").split(".")
    return ".".join(parts[:-2]) if len(parts) > 2 else qname


def _apply_asset_and_whitelist(alerts: list[Alert], assets_cfg: dict) -> tuple[list[Alert], list[Alert]]:
    hosts = assets_cfg.get("hosts", {})
    whitelist = assets_cfg.get("whitelisted_services", [])

    active: list[Alert] = []
    suppressed: list[Alert] = []

    for alert in alerts:
        if alert.dst_ip in hosts:
            alert.asset_info = hosts[alert.dst_ip]
        elif alert.src_ip in hosts:
            alert.asset_info = hosts[alert.src_ip]

        for wl in whitelist:
            wl_ip = wl.get("dst_ip")
            wl_port = wl.get("dst_port")
            wl_proto = wl.get("proto", "").upper()
            suppress_list = wl.get("suppress_alerts", [])

            src_port = alert.details.get("src_port")
            if alert.dst_ip == wl_ip:
                port_match = wl_port is None or alert.dst_port in (wl_port, None)
                ip_match = True
            elif alert.src_ip == wl_ip:
                port_match = wl_port is None or src_port == wl_port or alert.dst_port == wl_port
                ip_match = True
            else:
                ip_match = False
                port_match = False

            proto_match = not wl_proto or alert.proto.upper() in (wl_proto, "ANY", "MIXED")
            if ip_match and port_match and proto_match and alert.alert_type in suppress_list:
                alert.suppressed = True
                alert.suppression_reason = f"Whitelisted service: {wl.get('name', wl_ip)}"
                break

        if alert.suppressed:
            suppressed.append(alert)
        else:
            active.append(alert)

    return active, suppressed


def detect_anomalies(
    packets: list[Packet],
    rules_cfg: dict,
    assets_cfg: dict,
    baseline: dict | None = None,
) -> dict:
    """Run rule-based signatures and behavioral anomaly checks on packet stream."""
    if not packets:
        return {"alerts": [], "suppressed_alerts": []}

    nets = parse_subnets(assets_cfg.get("internal_subnets", []))
    th = rules_cfg.get("thresholds", {})
    standard_ports = set(rules_cfg.get("standard_ports", []))
    suspicious_ports = set(rules_cfg.get("suspicious_ports", []))
    brute_ports = set(rules_cfg.get("brute_force_ports", []))
    lateral_ports = set(rules_cfg.get("lateral_movement_ports", []))

    raw_alerts: list[Alert] = []

    # 1. Rule-based IDS signature matching
    sig_hits: dict[tuple, list[Packet]] = defaultdict(list)
    for sig in rules_cfg.get("signatures", []):
        sig_ports = set(sig.get("dst_ports", []))
        sig_proto = sig.get("proto", "TCP").upper()
        payload_terms = [t.lower() for t in sig.get("payload_contains", [])]
        sni_terms = [t.lower() for t in sig.get("sni_contains", [])]

        for pkt in packets:
            if pkt.proto != sig_proto:
                continue
            if sig_ports and pkt.dst_port not in sig_ports:
                continue
            if payload_terms:
                text = (pkt.http_info + " " + pkt.payload.decode("latin1", errors="ignore")).lower()
                if not any(term in text for term in payload_terms):
                    continue
            if sni_terms:
                sni = pkt.tls_sni.lower()
                if not sni or not any(term in sni for term in sni_terms):
                    continue
            key = (sig["sid"], pkt.src_ip, pkt.dst_ip, pkt.dst_port)
            sig_hits[key].append(pkt)

    sig_lookup = {s["sid"]: s for s in rules_cfg.get("signatures", [])}
    for (sid, src_ip, dst_ip, dport), matched in sig_hits.items():
        sig = sig_lookup[sid]
        raw_alerts.append(
            Alert(
                alert_type="IDS_SIGNATURE",
                severity=sig["severity"],
                title=f"[SID {sid}] {sig['name']}",
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=dport,
                proto=sig.get("proto", "TCP"),
                start_ts=min(p.timestamp for p in matched),
                end_ts=max(p.timestamp for p in matched),
                method="rule-based",
                mitre_id=sig["mitre_id"],
                mitre_name=sig["mitre_name"],
                details={"sid": sid, "matched_packets": len(matched)},
            )
        )

    # 2. Port Scan detection (sliding window per src->dst)
    scan_win = th.get("port_scan_window_sec", 120)
    scan_min_ports = th.get("port_scan_unique_ports", 15)
    syn_by_pair: dict[tuple[str, str], list[tuple[float, int]]] = defaultdict(list)
    for pkt in packets:
        if _is_syn_only(pkt):
            syn_by_pair[(pkt.src_ip, pkt.dst_ip)].append((pkt.timestamp, pkt.dst_port))

    scan_pairs: set[tuple[str, str]] = set()
    for (src_ip, dst_ip), events in syn_by_pair.items():
        events.sort()
        left = 0
        best_ports: set[int] = set()
        best_span = (events[0][0], events[0][0])
        for right in range(len(events)):
            while events[right][0] - events[left][0] > scan_win:
                left += 1
            ports = {p for _, p in events[left : right + 1]}
            if len(ports) > len(best_ports):
                best_ports = ports
                best_span = (events[left][0], events[right][0])
        if len(best_ports) >= scan_min_ports:
            scan_pairs.add((src_ip, dst_ip))
            raw_alerts.append(
                Alert(
                    alert_type="PORT_SCAN",
                    severity="medium",
                    title="Network Port Scanning Detected",
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    dst_port=None,
                    proto="TCP",
                    start_ts=best_span[0],
                    end_ts=best_span[1],
                    method="behavior-based",
                    mitre_id="T1046",
                    mitre_name="Network Service Discovery",
                    details={"unique_ports": len(best_ports), "sample_ports": sorted(best_ports)[:10]},
                )
            )

    # 3. Brute-force detection
    bf_win = th.get("brute_force_window_sec", 120)
    bf_min = th.get("brute_force_attempts", 10)
    bf_events: dict[tuple[str, str, int], list[float]] = defaultdict(list)
    for pkt in packets:
        if _is_syn_only(pkt) and pkt.dst_port in brute_ports:
            bf_events[(pkt.src_ip, pkt.dst_ip, pkt.dst_port)].append(pkt.timestamp)

    for (src_ip, dst_ip, dport), times in bf_events.items():
        times.sort()
        left = 0
        max_cnt = 0
        best_span = (times[0], times[0])
        for right in range(len(times)):
            while times[right] - times[left] > bf_win:
                left += 1
            cnt = right - left + 1
            if cnt > max_cnt:
                max_cnt = cnt
                best_span = (times[left], times[right])
        if max_cnt >= bf_min:
            raw_alerts.append(
                Alert(
                    alert_type="BRUTE_FORCE",
                    severity="high",
                    title=f"Repeated Authentication/Service Brute Force on Port {dport}",
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    dst_port=dport,
                    proto="TCP",
                    start_ts=best_span[0],
                    end_ts=best_span[1],
                    method="behavior-based",
                    mitre_id="T1110",
                    mitre_name="Brute Force",
                    details={"attempts_in_window": max_cnt},
                )
            )

    # 4. Lateral Movement detection (East-West across internal assets in sliding window)
    lat_min_targets = th.get("lateral_min_targets", 2)
    lat_min_conns = th.get("lateral_min_connections", 4)
    lat_win = th.get("lateral_window_sec", 180)
    lat_by_src: dict[str, list[Packet]] = defaultdict(list)
    for pkt in packets:
        if (
            _is_syn_only(pkt)
            and pkt.dst_port in lateral_ports
            and is_internal_ip(pkt.src_ip, nets)
            and is_internal_ip(pkt.dst_ip, nets)
            and pkt.src_ip != pkt.dst_ip
        ):
            lat_by_src[pkt.src_ip].append(pkt)

    for src_ip, pkts in lat_by_src.items():
        pkts.sort(key=lambda p: p.timestamp)
        left = 0
        best_slice: list[Packet] = []
        for right in range(len(pkts)):
            while pkts[right].timestamp - pkts[left].timestamp > lat_win:
                left += 1
            cur = pkts[left : right + 1]
            cur_targets = {p.dst_ip for p in cur}
            if len(cur_targets) >= lat_min_targets and len(cur) >= lat_min_conns:
                if len(cur) > len(best_slice):
                    best_slice = cur
        if best_slice:
            targets = sorted({p.dst_ip for p in best_slice})
            ports = sorted({p.dst_port for p in best_slice})
            raw_alerts.append(
                Alert(
                    alert_type="LATERAL_MOVEMENT",
                    severity="high",
                    title="East-West Lateral Movement / Admin Service Enumeration",
                    src_ip=src_ip,
                    dst_ip=", ".join(targets),
                    dst_port=None,
                    proto="TCP",
                    start_ts=best_slice[0].timestamp,
                    end_ts=best_slice[-1].timestamp,
                    method="behavior-based",
                    mitre_id="T1021",
                    mitre_name="Remote Services",
                    details={"targets": targets, "ports": ports, "connection_attempts": len(best_slice)},
                )
            )

    # 5. Beaconing detection (periodic outbound connections with low jitter)
    beacon_min_ev = th.get("beaconing_min_events", 6)
    beacon_max_cv = th.get("beaconing_max_cv", 0.25)
    beacon_min_int = th.get("beaconing_min_interval_sec", 5)
    outbound_syns: dict[tuple[str, str, int], list[float]] = defaultdict(list)
    for pkt in packets:
        if _is_syn_only(pkt) and is_internal_ip(pkt.src_ip, nets) and not is_internal_ip(pkt.dst_ip, nets):
            outbound_syns[(pkt.src_ip, pkt.dst_ip, pkt.dst_port)].append(pkt.timestamp)

    for (src_ip, dst_ip, dport), times in outbound_syns.items():
        if len(times) < beacon_min_ev:
            continue
        times.sort()
        intervals = [times[i + 1] - times[i] for i in range(len(times) - 1) if times[i + 1] - times[i] >= 0.5]
        if len(intervals) < beacon_min_ev - 1:
            continue
        mean_int = statistics.mean(intervals)
        if mean_int < beacon_min_int:
            continue
        stdev_int = statistics.stdev(intervals) if len(intervals) > 1 else 0.0
        cv = stdev_int / mean_int
        if cv <= beacon_max_cv:
            raw_alerts.append(
                Alert(
                    alert_type="C2_BEACONING",
                    severity="high",
                    title="Periodic Outbound Beaconing (Possible C2)",
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    dst_port=dport,
                    proto="TCP",
                    start_ts=times[0],
                    end_ts=times[-1],
                    method="behavior-based",
                    mitre_id="T1071",
                    mitre_name="Application Layer Protocol",
                    details={
                        "beacon_count": len(times),
                        "mean_interval_sec": round(mean_int, 2),
                        "interval_cv": round(cv, 3),
                    },
                )
            )

    # 6. DNS Tunneling detection
    dns_min_len = th.get("dns_tunnel_min_qname_len", 40)
    dns_min_ent = th.get("dns_tunnel_min_entropy", 3.4)
    dns_min_cnt = th.get("dns_tunnel_min_queries", 10)
    susp_dns: dict[tuple[str, str], list[tuple[Packet, float]]] = defaultdict(list)

    for pkt in packets:
        if not pkt.dns_query:
            continue
        sub = _subdomain_part(pkt.dns_query)
        ent = shannon_entropy(sub)
        if len(pkt.dns_query) >= dns_min_len or ent >= dns_min_ent:
            susp_dns[(pkt.src_ip, _base_domain(pkt.dns_query))].append((pkt, ent))

    for (src_ip, base_dom), items in susp_dns.items():
        if len(items) >= dns_min_cnt:
            raw_alerts.append(
                Alert(
                    alert_type="DNS_TUNNELING",
                    severity="high",
                    title=f"Suspected DNS Tunneling to {base_dom}",
                    src_ip=src_ip,
                    dst_ip=items[0][0].dst_ip,
                    dst_port=53,
                    proto="UDP",
                    start_ts=min(p.timestamp for p, _ in items),
                    end_ts=max(p.timestamp for p, _ in items),
                    method="behavior-based",
                    mitre_id="T1048.003",
                    mitre_name="Exfiltration Over Unencrypted Non-C2 Protocol",
                    details={
                        "base_domain": base_dom,
                        "suspicious_queries": len(items),
                        "avg_entropy": round(statistics.mean(e for _, e in items), 2),
                        "sample_query": items[0][0].dns_query,
                    },
                )
            )

    # 7. Data Exfiltration (large asymmetric outbound transfer)
    exfil_bytes = th.get("exfil_min_outbound_bytes", 150000)
    exfil_ratio = th.get("exfil_min_upload_ratio", 3.0)
    pair_bytes: dict[tuple[str, str], int] = defaultdict(int)
    pair_pkts: dict[tuple[str, str], list[Packet]] = defaultdict(list)
    for pkt in packets:
        pair_bytes[(pkt.src_ip, pkt.dst_ip)] += pkt.length
        pair_pkts[(pkt.src_ip, pkt.dst_ip)].append(pkt)

    for (src_ip, dst_ip), out_b in list(pair_bytes.items()):
        if not (is_internal_ip(src_ip, nets) and not is_internal_ip(dst_ip, nets)):
            continue
        in_b = pair_bytes.get((dst_ip, src_ip), 0)
        ratio = out_b / max(in_b, 1)
        if out_b >= exfil_bytes and ratio >= exfil_ratio:
            pkts = pair_pkts[(src_ip, dst_ip)]
            ports = sorted({p.dst_port for p in pkts if p.dst_port})
            raw_alerts.append(
                Alert(
                    alert_type="DATA_EXFILTRATION",
                    severity="critical",
                    title="Large Asymmetric Outbound Data Transfer (Possible Exfiltration)",
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    dst_port=ports[0] if len(ports) == 1 else None,
                    proto="TCP",
                    start_ts=min(p.timestamp for p in pkts),
                    end_ts=max(p.timestamp for p in pkts),
                    method="behavior-based",
                    mitre_id="T1048",
                    mitre_name="Exfiltration Over Alternative Protocol",
                    details={
                        "outbound_bytes": out_b,
                        "inbound_bytes": in_b,
                        "upload_download_ratio": round(ratio, 2),
                        "dst_ports": ports,
                    },
                )
            )

    # 8. Unusual Port Usage (non-scan, non-signature data traffic on non-standard ports)
    sig_flows = {(a.src_ip, a.dst_ip, a.dst_port) for a in raw_alerts if a.alert_type == "IDS_SIGNATURE"}
    unusual_flows: dict[tuple[str, str, int, str], list[Packet]] = defaultdict(list)
    for pkt in packets:
        if pkt.proto not in ("TCP", "UDP"):
            continue
        if (pkt.src_ip, pkt.dst_ip) in scan_pairs:
            continue
        if (pkt.src_ip, pkt.dst_ip, pkt.dst_port) in sig_flows:
            continue
        is_client_flow = _is_syn_only(pkt) or (pkt.proto == "TCP" and (pkt.tcp_flags & TCP_PSH) != 0 and pkt.src_port > 1024)
        if is_client_flow and pkt.dst_port not in standard_ports and pkt.dst_port <= 49151:
            if pkt.dst_port in suspicious_ports or len(pair_pkts[(pkt.src_ip, pkt.dst_ip)]) >= 3:
                unusual_flows[(pkt.src_ip, pkt.dst_ip, pkt.dst_port, pkt.proto)].append(pkt)

    for (src_ip, dst_ip, dport, proto), pkts in unusual_flows.items():
        if not (is_internal_ip(src_ip, nets) or is_internal_ip(dst_ip, nets)):
            continue
        raw_alerts.append(
            Alert(
                alert_type="UNUSUAL_PORT",
                severity="medium",
                title=f"Traffic on Non-Standard Port {dport}/{proto}",
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=dport,
                proto=proto,
                start_ts=min(p.timestamp for p in pkts),
                end_ts=max(p.timestamp for p in pkts),
                method="rule-based",
                mitre_id="T1571",
                mitre_name="Non-Standard Port",
                details={"packets": len(pkts)},
            )
        )

    # 9. DDoS Flood & Traffic Spike detection
    win_sec = th.get("window_sec", 60)
    ddos_min = th.get("ddos_min_packets_per_window", 80)
    zscore_th = th.get("traffic_spike_zscore", 3.0)
    t0 = min(p.timestamp for p in packets)

    win_pair_pkts: dict[tuple[int, str, str], list[Packet]] = defaultdict(list)
    win_flood_pkts: dict[tuple[int, str, str], list[Packet]] = defaultdict(list)
    win_all_pkts: dict[int, list[Packet]] = defaultdict(list)
    for pkt in packets:
        b = int((pkt.timestamp - t0) // win_sec)
        win_pair_pkts[(b, pkt.src_ip, pkt.dst_ip)].append(pkt)
        if _is_syn_only(pkt) or pkt.proto == "UDP":
            win_flood_pkts[(b, pkt.src_ip, pkt.dst_ip)].append(pkt)
        win_all_pkts[b].append(pkt)

    ddos_seen: set[tuple[str, str]] = set()
    for (b, src_ip, dst_ip), pkts in win_flood_pkts.items():
        if len(pkts) >= ddos_min and not is_internal_ip(src_ip, nets) and is_internal_ip(dst_ip, nets):
            if (src_ip, dst_ip) in ddos_seen:
                continue
            ddos_seen.add((src_ip, dst_ip))
            ports = sorted({p.dst_port for p in pkts if p.dst_port})
            raw_alerts.append(
                Alert(
                    alert_type="DDOS_FLOOD",
                    severity="high",
                    title="High-Rate Inbound Packet Flood (Possible DDoS)",
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    dst_port=ports[0] if len(ports) == 1 else None,
                    proto=pkts[0].proto,
                    start_ts=min(p.timestamp for p in pkts),
                    end_ts=max(p.timestamp for p in pkts),
                    method="behavior-based",
                    mitre_id="T1498",
                    mitre_name="Network Denial of Service",
                    details={"packets_in_window": len(pkts), "window_sec": win_sec},
                )
            )

    # Bandwidth spike per window against baseline
    if baseline and baseline.get("bandwidth"):
        mean_b = baseline["bandwidth"]["mean_bytes_per_window"]
        stdev_b = baseline["bandwidth"]["stdev_bytes_per_window"]
        if stdev_b > 0:
            for b, pkts in win_all_pkts.items():
                total_b = sum(p.length for p in pkts)
                z = (total_b - mean_b) / stdev_b
                if z >= zscore_th:
                    top_pair = max(
                        ((s, d, sum(p.length for p in plist)) for (wb, s, d), plist in win_pair_pkts.items() if wb == b),
                        key=lambda x: x[2],
                    )
                    dominant_pkts = win_pair_pkts[(b, top_pair[0], top_pair[1])]
                    raw_alerts.append(
                        Alert(
                            alert_type="TRAFFIC_SPIKE",
                            severity="medium",
                            title=f"Bandwidth Spike Detected (z-score {z:.2f})",
                            src_ip=top_pair[0],
                            dst_ip=top_pair[1],
                            dst_port=dominant_pkts[0].dst_port,
                            proto=dominant_pkts[0].proto,
                            start_ts=min(p.timestamp for p in pkts),
                            end_ts=max(p.timestamp for p in pkts),
                            method="behavior-based",
                            mitre_id="T1498",
                            mitre_name="Network Denial of Service",
                            details={
                                "window_bytes": total_b,
                                "baseline_mean": mean_b,
                                "z_score": round(z, 2),
                                "src_port": dominant_pkts[0].src_port,
                            },
                        )
                    )

    active, suppressed = _apply_asset_and_whitelist(raw_alerts, assets_cfg)
    active.sort(key=lambda a: a.start_ts)
    return {"alerts": active, "suppressed_alerts": suppressed}
