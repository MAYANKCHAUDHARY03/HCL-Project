from collections import Counter, defaultdict
from datetime import datetime, timezone
import ipaddress
import math
import statistics

from nta.pcap_io import Packet


def parse_subnets(cidr_list: list[str]) -> list[ipaddress._BaseNetwork]:
    return [ipaddress.ip_network(c, strict=False) for c in cidr_list]


def is_internal_ip(ip_str: str, networks: list[ipaddress._BaseNetwork]) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in networks)


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def build_baseline(
    packets: list[Packet],
    internal_subnets: list[str],
    window_sec: int = 60,
) -> dict:
    """Compute traffic baseline metrics across hosts, protocols, DNS, and time windows."""
    if not packets:
        return {
            "packet_count": 0,
            "total_bytes": 0,
            "duration_sec": 0.0,
            "top_talkers_by_bytes": [],
            "top_talkers_by_packets": [],
            "protocols": {},
            "top_ports": [],
            "segments": {"north_south": 0, "east_west": 0, "external": 0},
            "dns_summary": {"total_queries": 0, "unique_domains": 0, "avg_length": 0.0},
            "bandwidth": {"mean_bytes_per_window": 0.0, "stdev_bytes_per_window": 0.0, "avg_bps": 0.0},
            "time_windows": [],
            "per_asset": {},
        }

    nets = parse_subnets(internal_subnets)
    t0 = min(p.timestamp for p in packets)
    t1 = max(p.timestamp for p in packets)
    duration = max(t1 - t0, 1.0)

    bytes_by_ip: Counter[str] = Counter()
    pkts_by_ip: Counter[str] = Counter()
    proto_counts: Counter[str] = Counter()
    port_counts: Counter[int] = Counter()
    segment_counts = {"north_south": 0, "east_west": 0, "external": 0}
    per_asset: dict[str, dict] = defaultdict(lambda: {"packets_sent": 0, "packets_recv": 0, "bytes_sent": 0, "bytes_recv": 0})

    dns_lengths: list[int] = []
    dns_domains: set[str] = set()
    window_bytes: dict[int, int] = defaultdict(int)
    window_pkts: dict[int, int] = defaultdict(int)

    for pkt in packets:
        bytes_by_ip[pkt.src_ip] += pkt.length
        pkts_by_ip[pkt.src_ip] += 1
        proto_counts[pkt.proto] += 1
        if pkt.dst_port:
            port_counts[pkt.dst_port] += 1

        src_int = is_internal_ip(pkt.src_ip, nets)
        dst_int = is_internal_ip(pkt.dst_ip, nets)
        if src_int and dst_int:
            segment_counts["east_west"] += 1
        elif src_int or dst_int:
            segment_counts["north_south"] += 1
        else:
            segment_counts["external"] += 1

        if src_int:
            per_asset[pkt.src_ip]["packets_sent"] += 1
            per_asset[pkt.src_ip]["bytes_sent"] += pkt.length
        if dst_int:
            per_asset[pkt.dst_ip]["packets_recv"] += 1
            per_asset[pkt.dst_ip]["bytes_recv"] += pkt.length

        if pkt.dns_query:
            dns_domains.add(pkt.dns_query)
            dns_lengths.append(len(pkt.dns_query))

        bucket = int((pkt.timestamp - t0) // window_sec)
        window_bytes[bucket] += pkt.length
        window_pkts[bucket] += 1

    num_windows = int(duration // window_sec) + 1
    bytes_series = [window_bytes.get(i, 0) for i in range(num_windows)]
    mean_win_bytes = statistics.mean(bytes_series) if bytes_series else 0.0
    stdev_win_bytes = statistics.stdev(bytes_series) if len(bytes_series) > 1 else 0.0

    time_windows = []
    for i in range(num_windows):
        win_ts = t0 + i * window_sec
        time_windows.append(
            {
                "window_index": i,
                "start_utc": datetime.fromtimestamp(win_ts, tz=timezone.utc).strftime("%H:%M:%S"),
                "packets": window_pkts.get(i, 0),
                "bytes": window_bytes.get(i, 0),
            }
        )

    total_bytes = sum(p.length for p in packets)
    return {
        "packet_count": len(packets),
        "total_bytes": total_bytes,
        "duration_sec": round(duration, 2),
        "top_talkers_by_bytes": bytes_by_ip.most_common(5),
        "top_talkers_by_packets": pkts_by_ip.most_common(5),
        "protocols": dict(proto_counts),
        "top_ports": port_counts.most_common(10),
        "segments": segment_counts,
        "dns_summary": {
            "total_queries": len(dns_lengths),
            "unique_domains": len(dns_domains),
            "avg_length": round(statistics.mean(dns_lengths), 2) if dns_lengths else 0.0,
        },
        "bandwidth": {
            "mean_bytes_per_window": round(mean_win_bytes, 2),
            "stdev_bytes_per_window": round(stdev_win_bytes, 2),
            "avg_bps": round(total_bytes / duration, 2),
        },
        "time_windows": time_windows,
        "per_asset": dict(per_asset),
    }
