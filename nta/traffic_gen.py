import json
import random
from pathlib import Path

from nta.pcap_io import Packet, TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, write_pcap


def _rand_hex(rng: random.Random, length: int) -> str:
    return "".join(rng.choice("0123456789abcdef") for _ in range(length))


def generate_lab_traffic(
    base_ts: float = 1765770000.0,
    seed: int = 42,
) -> list[Packet]:
    """Simulate benign baseline and malicious attack traffic for the lab."""
    rng = random.Random(seed)
    pkts: list[Packet] = []

    ws = "192.168.10.20"
    dns_srv = "192.168.10.2"
    file_srv = "192.168.10.30"
    db_srv = "192.168.10.40"
    attacker = "203.0.113.50"
    ddos_src = "203.0.113.80"
    c2_srv = "198.51.100.77"
    exfil_srv = "198.51.100.99"
    update_srv = "104.18.20.15"
    web_hosts = ["93.184.216.34", "151.101.1.69"]
    benign_domains = [
        "example.com",
        "github.com",
        "ubuntu.com",
        "portal.office.com",
        "docs.python.org",
    ]

    # 1. Benign background traffic across 25 minutes (0..1500s)
    t = base_ts
    while t < base_ts + 1500:
        domain = rng.choice(benign_domains)
        sport = rng.randint(40000, 60000)
        pkts.append(Packet(t, ws, dns_srv, sport, 53, "UDP", 74, dns_query=domain))
        pkts.append(Packet(t + 0.02, dns_srv, ws, 53, sport, "UDP", 110))

        web_ip = rng.choice(web_hosts)
        wsport = rng.randint(40000, 60000)
        pkts.append(Packet(t + 0.1, ws, web_ip, wsport, 443, "TCP", 66, TCP_SYN, tls_sni=domain))
        pkts.append(Packet(t + 0.14, web_ip, ws, 443, wsport, "TCP", 66, TCP_SYN | TCP_ACK))
        pkts.append(Packet(t + 0.2, ws, web_ip, wsport, 443, "TCP", 420, TCP_PSH | TCP_ACK))
        pkts.append(Packet(t + 0.25, web_ip, ws, 443, wsport, "TCP", 1420, TCP_PSH | TCP_ACK))
        pkts.append(Packet(t + 0.4, ws, web_ip, wsport, 443, "TCP", 60, TCP_FIN | TCP_ACK))

        # Occasional benign HTTP GET
        if rng.random() < 0.35:
            hsport = rng.randint(40000, 60000)
            pkts.append(
                Packet(
                    t + 1.0,
                    ws,
                    web_hosts[0],
                    hsport,
                    80,
                    "TCP",
                    180,
                    TCP_PSH | TCP_ACK,
                    http_info="GET /index.html HTTP/1.1",
                )
            )
            pkts.append(Packet(t + 1.05, web_hosts[0], ws, 80, hsport, "TCP", 1200, TCP_PSH | TCP_ACK))

        t += rng.uniform(18, 28)

    # Normal internal file access (East-West baseline to srv-file-01)
    for i in range(4):
        ft = base_ts + 120 + i * 240
        sp = 51000 + i
        pkts.append(Packet(ft, ws, file_srv, sp, 445, "TCP", 128, TCP_SYN))
        pkts.append(Packet(ft + 0.01, file_srv, ws, 445, sp, "TCP", 128, TCP_SYN | TCP_ACK))
        pkts.append(Packet(ft + 0.05, file_srv, ws, 445, sp, "TCP", 1400, TCP_PSH | TCP_ACK))

    # Software updates (whitelisted large inbound download around minute 7)
    upd_t = base_ts + 420
    upd_sp = 52300
    pkts.append(Packet(upd_t, ws, update_srv, upd_sp, 443, "TCP", 74, TCP_SYN, tls_sni="updates.ubuntu.com"))
    pkts.append(Packet(upd_t + 0.03, update_srv, ws, 443, upd_sp, "TCP", 74, TCP_SYN | TCP_ACK))
    for i in range(140):
        pkts.append(Packet(upd_t + 0.1 + i * 0.02, update_srv, ws, 443, upd_sp, "TCP", 1460, TCP_PSH | TCP_ACK))
    pkts.append(Packet(upd_t + 3.0, ws, update_srv, upd_sp, 443, "TCP", 60, TCP_FIN | TCP_ACK))

    # 2. Malicious Scenario 1: Nmap port scan (t = +900s)
    scan_t = base_ts + 900
    scan_ports = [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
        993, 995, 1433, 1521, 2049, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443,
    ]
    for idx, dport in enumerate(scan_ports):
        pt = scan_t + idx * 0.25
        sp = 42000 + idx
        pkts.append(Packet(pt, attacker, ws, sp, dport, "TCP", 60, TCP_SYN))
        pkts.append(Packet(pt + 0.01, ws, attacker, dport, sp, "TCP", 60, TCP_RST | TCP_ACK))

    # 3. Malicious Scenario 2: Brute-force SSH & RDP (t = +940s)
    bf_t = base_ts + 940
    for i in range(16):
        sp = 43000 + i
        pt = bf_t + i * 1.2
        pkts.append(Packet(pt, attacker, ws, sp, 22, "TCP", 74, TCP_SYN))
        pkts.append(Packet(pt + 0.02, ws, attacker, 22, sp, "TCP", 74, TCP_SYN | TCP_ACK))
        pkts.append(Packet(pt + 0.1, attacker, ws, sp, 22, "TCP", 120, TCP_PSH | TCP_ACK))
        pkts.append(Packet(pt + 0.2, ws, attacker, 22, sp, "TCP", 60, TCP_RST))

    for i in range(12):
        sp = 44000 + i
        pt = bf_t + 25 + i * 1.1
        pkts.append(Packet(pt, attacker, file_srv, sp, 3389, "TCP", 74, TCP_SYN))
        pkts.append(Packet(pt + 0.05, file_srv, attacker, 3389, sp, "TCP", 60, TCP_RST))

    # 4. Malicious Scenario 3: Reverse shell on port 4444 + C2 Beaconing (t = +1000s..+1360s)
    shell_t = base_ts + 1000
    pkts.append(Packet(shell_t, ws, c2_srv, 55100, 4444, "TCP", 74, TCP_SYN))
    pkts.append(Packet(shell_t + 0.03, c2_srv, ws, 4444, 55100, "TCP", 74, TCP_SYN | TCP_ACK))
    pkts.append(Packet(shell_t + 0.1, ws, c2_srv, 55100, 4444, "TCP", 220, TCP_PSH | TCP_ACK))

    for i in range(12):
        bt = base_ts + 1020 + i * 30.0 + rng.uniform(-1.0, 1.0)
        sp = 55200 + i
        pkts.append(Packet(bt, ws, c2_srv, sp, 8443, "TCP", 180, TCP_SYN, tls_sni="c2-sync-agent.example"))
        pkts.append(Packet(bt + 0.05, c2_srv, ws, 8443, sp, "TCP", 140, TCP_PSH | TCP_ACK))

    # 5. Malicious Scenario 4: Lateral Movement / SMB & RDP enumeration (t = +1080s)
    lat_t = base_ts + 1080
    for target in (file_srv, db_srv, "192.168.10.5"):
        for port in (135, 445, 3389):
            sp = rng.randint(56000, 58000)
            pkts.append(Packet(lat_t, ws, target, sp, port, "TCP", 74, TCP_SYN))
            pkts.append(Packet(lat_t + 0.02, target, ws, port, sp, "TCP", 74, TCP_SYN | TCP_ACK))
            lat_t += 1.5

    # 6. Malicious Scenario 5: DNS Tunneling (t = +1140s)
    dns_t = base_ts + 1140
    for i in range(18):
        sub = _rand_hex(rng, 36)
        qname = f"{sub}.tunnel.bad-c2.example"
        sp = 59000 + i
        pkts.append(Packet(dns_t + i * 1.5, ws, dns_srv, sp, 53, "UDP", 120, dns_query=qname))
        pkts.append(Packet(dns_t + i * 1.5 + 0.03, dns_srv, ws, 53, sp, "UDP", 130))

    # 7. Malicious Scenario 6: Data Exfiltration (t = +1220s)
    ex_t = base_ts + 1220
    ex_sp = 60100
    pkts.append(Packet(ex_t, ws, exfil_srv, ex_sp, 8088, "TCP", 74, TCP_SYN))
    pkts.append(Packet(ex_t + 0.02, exfil_srv, ws, 8088, ex_sp, "TCP", 74, TCP_SYN | TCP_ACK))
    for i in range(180):
        pkts.append(Packet(ex_t + 0.1 + i * 0.05, ws, exfil_srv, ex_sp, 8088, "TCP", 1400, TCP_PSH | TCP_ACK))
    pkts.append(Packet(ex_t + 10.0, exfil_srv, ws, 8088, ex_sp, "TCP", 80, TCP_ACK))

    # 8. Malicious Scenario 7: DDoS / Traffic Spike (t = +1300s)
    ddos_t = base_ts + 1300
    for i in range(120):
        pkts.append(Packet(ddos_t + i * 0.12, ddos_src, file_srv, 30000 + i, 80, "TCP", 60, TCP_SYN))

    pkts.sort(key=lambda p: p.timestamp)
    return pkts


def export_zeek_style_logs(packets: list[Packet], out_dir: str | Path) -> tuple[Path, Path]:
    """Write Zeek-style conn.log and dns.log (JSON lines) alongside PCAP evidence."""
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    conn_path = out_path / "conn.log"
    dns_path = out_path / "dns.log"

    flows: dict[tuple[str, str, int, int, str], dict] = {}
    dns_rows: list[str] = []

    for pkt in packets:
        key = (pkt.src_ip, pkt.dst_ip, pkt.src_port, pkt.dst_port, pkt.proto)
        entry = flows.get(key)
        if entry is None:
            flows[key] = {
                "ts": round(pkt.timestamp, 3),
                "orig_h": pkt.src_ip,
                "resp_h": pkt.dst_ip,
                "orig_p": pkt.src_port,
                "resp_p": pkt.dst_port,
                "proto": pkt.proto.lower(),
                "pkts": 1,
                "orig_bytes": pkt.length,
            }
        else:
            entry["pkts"] += 1
            entry["orig_bytes"] += pkt.length

        if pkt.dns_query:
            dns_rows.append(
                json.dumps(
                    {
                        "ts": round(pkt.timestamp, 3),
                        "orig_h": pkt.src_ip,
                        "resp_h": pkt.dst_ip,
                        "query": pkt.dns_query,
                        "proto": "udp",
                    }
                )
            )

    with open(conn_path, "w", encoding="utf-8") as f:
        for row in flows.values():
            f.write(json.dumps(row) + "\n")

    with open(dns_path, "w", encoding="utf-8") as f:
        for line in dns_rows:
            f.write(line + "\n")

    return conn_path, dns_path


def save_simulation(data_dir: str | Path) -> dict[str, Path]:
    out = Path(data_dir)
    out.mkdir(parents=True, exist_ok=True)
    pkts = generate_lab_traffic()
    pcap_path = out / "lab_traffic.pcap"
    write_pcap(pcap_path, pkts)
    conn_path, dns_path = export_zeek_style_logs(pkts, out)
    return {"pcap": pcap_path, "conn_log": conn_path, "dns_log": dns_path}
