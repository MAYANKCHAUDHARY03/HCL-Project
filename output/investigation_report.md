# Network Traffic Analysis and Anomaly Detection Report

- Name: Mayank Chaudhary
- Roll No: 2500320100699
- GitHub Repository: https://github.com/MAYANKCHAUDHARY03/HCL-Project

## 1. Summary
- Total packets analyzed: 1177
- Total bytes observed: 665890 bytes over 1492.78s
- Active alerts triggered: 12 (suppressed by whitelist: 1)
- Severity breakdown: medium: 4, high: 7, critical: 1

### Affected Systems
- 192.168.10.2 (dc-dns-01, dns_server) - targeted
- 192.168.10.20 (ws-user-01, workstation) - compromised_source
- 192.168.10.30 (srv-file-01, file_web_server) - targeted
- 192.168.10.40 (srv-db-01, db_backup_server) - targeted
- 192.168.10.5 (sec-mon-01, monitoring_siem) - targeted

## 2. Baseline Traffic Profile
- Traffic segments: North-South = 979 pkts, East-West = 198 pkts
- Protocols: {'UDP': 168, 'TCP': 1009}
- Bandwidth: avg 446.07 B/s, mean 26635.6 B/window (stdev 63619.55)
- DNS queries: 84 total, 23 unique domains, avg query length 21.86
- Top talkers (bytes):
  - 192.168.10.20: 309982 bytes
  - 104.18.20.15: 204474 bytes
  - 93.184.216.34: 85498 bytes
  - 151.101.1.69: 34178 bytes
  - 192.168.10.2: 9600 bytes

## 3. Detected Alerts & Evidence
| Time (UTC) | Severity | Method | Type | Source | Destination | Port | MITRE |
|---|---|---|---|---|---|---|---|
| 2025-12-15 03:55:00 UTC | medium | behavior-based | PORT_SCAN | 203.0.113.50 | 192.168.10.20 | - | T1046 (Network Service Discovery) |
| 2025-12-15 03:55:00 UTC | high | behavior-based | BRUTE_FORCE | 203.0.113.50 | 192.168.10.20 | 22 | T1110 (Brute Force) |
| 2025-12-15 03:56:05 UTC | high | behavior-based | BRUTE_FORCE | 203.0.113.50 | 192.168.10.30 | 3389 | T1110 (Brute Force) |
| 2025-12-15 03:56:40 UTC | high | rule-based | IDS_SIGNATURE | 192.168.10.20 | 198.51.100.77 | 4444 | T1571 (Non-Standard Port) |
| 2025-12-15 03:57:00 UTC | medium | rule-based | IDS_SIGNATURE | 192.168.10.20 | 198.51.100.77 | 8443 | T1573 (Encrypted Channel) |
| 2025-12-15 03:57:00 UTC | high | behavior-based | C2_BEACONING | 192.168.10.20 | 198.51.100.77 | 8443 | T1071 (Application Layer Protocol) |
| 2025-12-15 03:58:00 UTC | high | behavior-based | LATERAL_MOVEMENT | 192.168.10.20 | 192.168.10.30, 192.168.10.40, 192.168.10.5 | - | T1021 (Remote Services) |
| 2025-12-15 03:59:00 UTC | high | behavior-based | DNS_TUNNELING | 192.168.10.20 | 192.168.10.2 | 53 | T1048.003 (Exfiltration Over Unencrypted Non-C2 Protocol) |
| 2025-12-15 04:00:05 UTC | medium | behavior-based | TRAFFIC_SPIKE | 192.168.10.20 | 198.51.100.99 | 8088 | T1498 (Network Denial of Service) |
| 2025-12-15 04:00:20 UTC | critical | behavior-based | DATA_EXFILTRATION | 192.168.10.20 | 198.51.100.99 | 8088 | T1048 (Exfiltration Over Alternative Protocol) |
| 2025-12-15 04:00:20 UTC | medium | rule-based | UNUSUAL_PORT | 192.168.10.20 | 198.51.100.99 | 8088 | T1571 (Non-Standard Port) |
| 2025-12-15 04:01:40 UTC | high | behavior-based | DDOS_FLOOD | 203.0.113.80 | 192.168.10.30 | 80 | T1498 (Network Denial of Service) |

### Whitelisted / Suppressed Events
- TRAFFIC_SPIKE (104.18.20.15 -> 192.168.10.20:52300) suppressed (Whitelisted service: Ubuntu Software Updates)

## 4. Root Cause Analysis & Indicators of Compromise
- Entry Vector / Initial Access: External host(s) performed port scanning and credential brute-force attempts against SSH/RDP services.
- Command & Control (C2): Compromised internal workstation established non-standard port callbacks and periodic beaconing to external C2 infrastructure.
- Lateral Movement: Compromised host probed multiple internal servers over SMB/RPC/RDP (ports 135, 445, 3389).
- Data Exfiltration: High-entropy DNS tunneling queries and large asymmetric outbound transfers were observed toward external endpoints.
- Availability Impact: High-rate inbound packet flood targeted internal web/file services.

- External IoC IPs: 198.51.100.77, 198.51.100.99, 203.0.113.50, 203.0.113.80
- Suspicious Domains: bad-c2.example, c2-sync-agent.example
- Abused Ports: 22, 53, 80, 3389, 4444, 8088, 8443
- Carved PCAP evidence: `C:\CyberSecurity\Project HCL\output\incident_evidence.pcap` (501 packets)

## 5. Mitigation, Recovery & Prevention
### Containment Actions
- Block malicious external IPs at perimeter firewall: 198.51.100.77, 198.51.100.99, 203.0.113.50, 203.0.113.80.
- Sinkhole or block suspicious domains in DNS resolver: bad-c2.example, c2-sync-agent.example.
- Isolate compromised internal host(s) from LAN/VLAN: 192.168.10.20.
- Reset credentials and revoke active sessions for accounts on affected systems.

### Recovery Actions
- Image or re-provision compromised hosts and verify persistence mechanisms are removed.
- Patch exposed services (SSH, RDP, SMB) and disable unused ports on servers.
- Deploy updated Suricata/Snort signatures for detected C2 ports and suspicious TLS SNIs.

### Prevention Recommendations
- Enforce egress filtering: restrict outbound traffic on non-standard ports (e.g., 4444, 8088, 8443).
- Segment workstation VLANs from server/DB VLANs and restrict East-West SMB/RDP/RPC access.
- Enable DNS query logging and entropy/length monitoring to catch DNS tunneling early.
- Apply least-privilege and Zero Trust network access controls across internal services.
- Continue tuning whitelist rules for approved business traffic (e.g., OS update servers).
