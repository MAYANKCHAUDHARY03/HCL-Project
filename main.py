import argparse
import json
from pathlib import Path

from nta.baseline import build_baseline
from nta.detector import detect_anomalies
from nta.investigator import investigate_incidents
from nta.pcap_io import read_pcap
from nta.reporter import write_reports
from nta.traffic_gen import save_simulation


def load_json(path: Path) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def run_pipeline(
    pcap_path: Path | None,
    config_dir: Path,
    data_dir: Path,
    out_dir: Path,
    repo_url: str | None = None,
) -> dict:
    assets_cfg = load_json(config_dir / "assets.json")
    rules_cfg = load_json(config_dir / "rules.json")
    project_meta = dict(assets_cfg.get("project", {}))
    if repo_url:
        project_meta["github_repo"] = repo_url

    if pcap_path is None:
        sim_files = save_simulation(data_dir)
        pcap_path = sim_files["pcap"]
        print(f"Generated lab PCAP: {pcap_path}")
        print(f"Generated Zeek-style logs: {sim_files['conn_log']}, {sim_files['dns_log']}")

    packets = read_pcap(pcap_path)
    win_sec = rules_cfg.get("thresholds", {}).get("window_sec", 60)
    baseline = build_baseline(packets, assets_cfg.get("internal_subnets", []), window_sec=win_sec)
    det_res = detect_anomalies(packets, rules_cfg, assets_cfg, baseline=baseline)

    carved_pcap = out_dir / "incident_evidence.pcap"
    investigation = investigate_incidents(
        packets,
        det_res["alerts"],
        assets_cfg,
        carve_path=carved_pcap,
    )
    md_path, json_path, pdf_path, html_path = write_reports(
        out_dir,
        baseline,
        det_res["alerts"],
        det_res["suppressed_alerts"],
        investigation,
        project_meta=project_meta,
    )

    print(f"Analyzed {baseline['packet_count']} packets ({baseline['total_bytes']} bytes)")
    print(f"Alerts: {len(det_res['alerts'])} active, {len(det_res['suppressed_alerts'])} suppressed by whitelist")
    for alert in det_res["alerts"]:
        port_txt = f":{alert.dst_port}" if alert.dst_port else ""
        print(f"  [{alert.severity.upper()}] {alert.alert_type}: {alert.src_ip} -> {alert.dst_ip}{port_txt} ({alert.mitre_id})")
    print(f"Report written to: {md_path}")
    print(f"PDF report written to: {pdf_path}")
    print(f"Interactive HTML report written to: {html_path}")
    print(f"JSON summary written to: {json_path}")
    return {"baseline": baseline, "alerts": det_res["alerts"], "investigation": investigation}


def main() -> None:
    root = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description="Network Traffic Analysis and Anomaly Detection")
    parser.add_argument("--pcap", type=Path, default=None, help="Path to an existing .pcap file (if omitted, runs lab simulation)")
    parser.add_argument("--config-dir", type=Path, default=root / "config", help="Directory containing assets.json and rules.json")
    parser.add_argument("--data-dir", type=Path, default=root / "data", help="Directory for generated PCAP/logs")
    parser.add_argument("--out-dir", type=Path, default=root / "output", help="Directory for reports and carved PCAP")
    parser.add_argument("--repo-url", type=str, default=None, help="GitHub repository URL to embed in reports")
    args = parser.parse_args()

    run_pipeline(args.pcap, args.config_dir, args.data_dir, args.out_dir, repo_url=args.repo_url)


if __name__ == "__main__":
    main()
