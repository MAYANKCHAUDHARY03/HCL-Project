import json
from pathlib import Path
import tempfile
import unittest

from main import run_pipeline
from nta.baseline import build_baseline, shannon_entropy
from nta.detector import detect_anomalies
from nta.pcap_io import Packet, TCP_ACK, TCP_PSH, TCP_SYN, read_pcap, write_pcap
from nta.traffic_gen import generate_lab_traffic

ROOT = Path(__file__).resolve().parent.parent


class TestNetworkTrafficAnalysis(unittest.TestCase):
    def setUp(self):
        with open(ROOT / "config" / "assets.json", "r", encoding="utf-8") as f:
            self.assets_cfg = json.load(f)
        with open(ROOT / "config" / "rules.json", "r", encoding="utf-8") as f:
            self.rules_cfg = json.load(f)

    def test_pcap_round_trip(self):
        sample = [
            Packet(1765770000.5, "192.168.10.20", "192.168.10.2", 51000, 53, "UDP", 80, dns_query="github.com"),
            Packet(1765770001.0, "192.168.10.20", "93.184.216.34", 51001, 443, "TCP", 150, TCP_SYN, tls_sni="example.com"),
            Packet(1765770002.0, "192.168.10.20", "93.184.216.34", 51002, 80, "TCP", 120, TCP_PSH | TCP_ACK, http_info="GET / HTTP/1.1"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            pcap_file = Path(tmp) / "test.pcap"
            write_pcap(pcap_file, sample)
            loaded = read_pcap(pcap_file)

        self.assertEqual(len(loaded), 3)
        self.assertEqual(loaded[0].dns_query, "github.com")
        self.assertEqual(loaded[1].tls_sni, "example.com")
        self.assertTrue(loaded[2].http_info.startswith("GET / HTTP/1.1"))

    def test_baseline_empty_and_nonempty(self):
        empty = build_baseline([], ["192.168.10.0/24"])
        self.assertEqual(empty["packet_count"], 0)

        pkts = generate_lab_traffic()
        base = build_baseline(pkts, self.assets_cfg["internal_subnets"], window_sec=60)
        self.assertEqual(base["packet_count"], len(pkts))
        self.assertGreater(base["segments"]["north_south"], 0)
        self.assertGreater(base["segments"]["east_west"], 0)
        self.assertGreater(base["dns_summary"]["total_queries"], 0)

    def test_detections_and_whitelist(self):
        pkts = generate_lab_traffic()
        base = build_baseline(pkts, self.assets_cfg["internal_subnets"], window_sec=60)
        res = detect_anomalies(pkts, self.rules_cfg, self.assets_cfg, baseline=base)
        alert_types = {a.alert_type for a in res["alerts"]}

        expected = {
            "PORT_SCAN",
            "BRUTE_FORCE",
            "LATERAL_MOVEMENT",
            "C2_BEACONING",
            "DNS_TUNNELING",
            "DATA_EXFILTRATION",
            "DDOS_FLOOD",
            "IDS_SIGNATURE",
            "UNUSUAL_PORT",
        }
        self.assertTrue(expected.issubset(alert_types))
        self.assertGreaterEqual(len(res["suppressed_alerts"]), 1)
        self.assertEqual(res["suppressed_alerts"][0].src_ip, "104.18.20.15")

    def test_benign_only_has_no_false_positives(self):
        # First 800 seconds of generated traffic contain only benign + whitelisted update traffic
        pkts = [p for p in generate_lab_traffic() if p.timestamp < 1765770000.0 + 800]
        base = build_baseline(pkts, self.assets_cfg["internal_subnets"], window_sec=60)
        res = detect_anomalies(pkts, self.rules_cfg, self.assets_cfg, baseline=base)
        self.assertEqual(res["alerts"], [])

    def test_entropy_helper(self):
        self.assertLess(shannon_entropy("aaaaaaa"), 0.5)
        self.assertGreater(shannon_entropy("4f9a8c12e7b309d1a4c5e8f2109a3b7c"), 3.4)

    def test_end_to_end_pipeline(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            result = run_pipeline(None, ROOT / "config", tmp_path / "data", tmp_path / "out")
            self.assertTrue((tmp_path / "data" / "lab_traffic.pcap").exists())
            self.assertTrue((tmp_path / "data" / "conn.log").exists())
            self.assertTrue((tmp_path / "data" / "dns.log").exists())
            self.assertTrue((tmp_path / "out" / "investigation_report.md").exists())
            self.assertTrue((tmp_path / "out" / "investigation_report.pdf").exists())
            self.assertTrue((tmp_path / "out" / "investigation_report.html").exists())
            self.assertTrue((tmp_path / "out" / "analysis_summary.json").exists())
            pdf_bytes = (tmp_path / "out" / "investigation_report.pdf").read_bytes()
            self.assertTrue(pdf_bytes.startswith(b"%PDF-1.4"))
            self.assertIn(b"/Subtype /Link", pdf_bytes)
            self.assertIn(b"Mayank Chaudhary", pdf_bytes)
            self.assertIn(b"2500320100699", pdf_bytes)
            self.assertIn(b"%%EOF", pdf_bytes)
            html_text = (tmp_path / "out" / "investigation_report.html").read_text(encoding="utf-8")
            self.assertIn("Mayank Chaudhary", html_text)
            self.assertIn("2500320100699", html_text)
            carved = read_pcap(tmp_path / "out" / "incident_evidence.pcap")
            self.assertGreater(len(carved), 0)
            self.assertGreater(len(result["alerts"]), 0)


if __name__ == "__main__":
    unittest.main()
