# Network Traffic Analysis and Anomaly Detection

Python implementation of the core traffic collection, baseline profiling, rule/behavior-based anomaly detection, incident investigation, and reporting logic for the Network Traffic Analysis and Anomaly Detection project.

## Structure

- `config/assets.json` - Lab subnet, host inventory, and whitelisted business services (e.g., OS updates, DNS resolvers).
- `config/rules.json` - Detection thresholds and IDS-style signatures (ports, payload patterns, TLS SNI patterns).
- `nta/pcap_io.py` - Pure-Python PCAP reader/writer and basic Ethernet/IPv4/TCP/UDP/DNS/TLS SNI/HTTP parser.
- `nta/traffic_gen.py` - Generates a lab capture (`lab_traffic.pcap`) and Zeek-style `conn.log` / `dns.log` containing both benign traffic (web, DNS, SMB, OS updates) and attack scenarios (port scan, brute force, C2 beaconing, lateral movement, DNS tunneling, exfiltration, DDoS).
- `nta/baseline.py` - Profiles top talkers, protocol/port usage, North-South vs East-West segments, DNS patterns, and per-window bandwidth.
- `nta/detector.py` - Runs signature checks and behavioral anomaly detection, then applies asset enrichment and whitelist filtering.
- `nta/investigator.py` - Extracts IoCs, builds the chronological timeline, maps MITRE ATT&CK techniques, summarizes attack stages, and carves matching packets into `incident_evidence.pcap`.
- `nta/reporter.py` - Writes `investigation_report.md`, `investigation_report.pdf`, `investigation_report.html`, and `analysis_summary.json` with containment, recovery, and prevention steps.
- `nta/pdf_report.py` - Pure-Python A4 PDF renderer with clickable URI links.
- `nta/html_report.py` - Self-contained interactive HTML report with traffic spike chart, alert filters, and checklist.
- `main.py` - CLI entry point.
- `tests/test_detection.py` - Unit tests (`unittest`).

## Usage

Run the full simulation and analysis pipeline (uses Python 3 standard library only):

```bash
python main.py
```

Analyze an existing `.pcap` capture against the rules and asset config:

```bash
python main.py --pcap path/to/capture.pcap
```

Run the test suite:

```bash
python -m unittest discover -s tests -v
```

## Outputs

- `data/lab_traffic.pcap` - Simulated lab packet capture (can be opened in Wireshark).
- `data/conn.log`, `data/dns.log` - Zeek-style connection and DNS JSON logs.
- `output/investigation_report.md` - Incident report with baseline metrics, alerts, IoCs, and remediation steps.
- `output/investigation_report.pdf` - PDF version of the investigation report with clickable GitHub link.
- `output/investigation_report.html` - Interactive HTML dashboard/report (open in any browser).
- `output/analysis_summary.json` - Structured JSON output of baseline, alerts, and investigation data.
- `output/incident_evidence.pcap` - Carved PCAP containing packets linked to the detected incidents.
