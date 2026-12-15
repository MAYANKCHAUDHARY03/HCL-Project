from dataclasses import dataclass, field
import socket
import struct
from pathlib import Path

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10

PROTO_MAP = {1: "ICMP", 6: "TCP", 17: "UDP"}
PROTO_NUM = {"ICMP": 1, "TCP": 6, "UDP": 17}


@dataclass
class Packet:
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: str
    length: int
    tcp_flags: int = 0
    payload: bytes = field(default=b"", repr=False)
    dns_query: str = ""
    tls_sni: str = ""
    http_info: str = ""


def _ipv4_checksum(header: bytes) -> int:
    if len(header) % 2:
        header += b"\x00"
    total = sum(struct.unpack(f"!{len(header) // 2}H", header))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _build_dns_query(domain: str, qtype: int = 1) -> bytes:
    header = struct.pack("!HHHHHH", 0x1A2B, 0x0100, 1, 0, 0, 0)
    labels = b"".join(
        bytes([len(part)]) + part.encode("ascii", errors="ignore")
        for part in domain.strip(".").split(".")
        if part
    )
    return header + labels + b"\x00" + struct.pack("!HH", qtype, 1)


def _parse_dns_query(payload: bytes) -> str:
    if len(payload) < 17:
        return ""
    qdcount = struct.unpack("!H", payload[4:6])[0]
    if qdcount < 1:
        return ""
    idx = 12
    parts = []
    while idx < len(payload):
        length = payload[idx]
        if length == 0:
            break
        if length & 0xC0:
            break
        idx += 1
        if idx + length > len(payload):
            return ""
        parts.append(payload[idx : idx + length].decode("ascii", errors="ignore"))
        idx += length
    return ".".join(parts)


def _build_tls_client_hello(sni: str) -> bytes:
    host_bytes = sni.encode("ascii", errors="ignore")
    sni_entry = struct.pack("!BH", 0, len(host_bytes)) + host_bytes
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    ext_sni = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    extensions = struct.pack("!H", len(ext_sni)) + ext_sni

    body = (
        b"\x03\x03"                  # TLS 1.2
        + b"\x11" * 32               # random
        + b"\x00"                    # session id len
        + struct.pack("!HH", 2, 0x1301)  # 1 cipher suite
        + b"\x01\x00"                # compression
        + extensions
    )
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def _parse_tls_sni(payload: bytes) -> str:
    if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
        return ""
    try:
        idx = 5 + 4 + 2 + 32
        sess_len = payload[idx]
        idx += 1 + sess_len
        cipher_len = struct.unpack("!H", payload[idx : idx + 2])[0]
        idx += 2 + cipher_len
        comp_len = payload[idx]
        idx += 1 + comp_len
        if idx + 2 > len(payload):
            return ""
        ext_end = idx + 2 + struct.unpack("!H", payload[idx : idx + 2])[0]
        idx += 2
        while idx + 4 <= ext_end and idx + 4 <= len(payload):
            ext_type, ext_len = struct.unpack("!HH", payload[idx : idx + 4])
            idx += 4
            if ext_type == 0 and idx + 5 <= len(payload):
                name_len = struct.unpack("!H", payload[idx + 3 : idx + 5])[0]
                return payload[idx + 5 : idx + 5 + name_len].decode("ascii", errors="ignore")
            idx += ext_len
    except (IndexError, struct.error):
        return ""
    return ""


def _parse_http_info(payload: bytes) -> str:
    if not payload:
        return ""
    for prefix in (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"HTTP/"):
        if payload.startswith(prefix):
            return payload[:200].decode("latin1", errors="replace").splitlines()[0]
    return ""


def write_pcap(path: str | Path, packets: list[Packet]) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for pkt_id, pkt in enumerate(packets):
            payload = pkt.payload
            if not payload:
                if pkt.dns_query and pkt.proto == "UDP":
                    payload = _build_dns_query(pkt.dns_query)
                elif pkt.tls_sni and pkt.proto == "TCP":
                    payload = _build_tls_client_hello(pkt.tls_sni)
                elif pkt.http_info and pkt.proto == "TCP":
                    payload = pkt.http_info.encode("latin1", errors="ignore")

            proto_num = PROTO_NUM.get(pkt.proto, 6)
            if pkt.proto == "TCP":
                l4_hdr = struct.pack(
                    "!HHIIBBHHH",
                    pkt.src_port,
                    pkt.dst_port,
                    1000 + pkt_id,
                    0,
                    0x50,
                    pkt.tcp_flags,
                    64240,
                    0,
                    0,
                )
            elif pkt.proto == "UDP":
                l4_hdr = struct.pack("!HHHH", pkt.src_port, pkt.dst_port, 8 + len(payload), 0)
            else:
                l4_hdr = b"\x08\x00\x00\x00\x00\x01\x00\x01"

            ip_body_len = 20 + len(l4_hdr) + len(payload)
            src_b = socket.inet_aton(pkt.src_ip)
            dst_b = socket.inet_aton(pkt.dst_ip)
            ip_no_csum = struct.pack(
                "!BBHHHBBH4s4s",
                0x45,
                0,
                ip_body_len,
                pkt_id & 0xFFFF,
                0x4000,
                64,
                proto_num,
                0,
                src_b,
                dst_b,
            )
            csum = _ipv4_checksum(ip_no_csum)
            ip_hdr = ip_no_csum[:10] + struct.pack("!H", csum) + ip_no_csum[12:]
            eth_hdr = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
            frame = eth_hdr + ip_hdr + l4_hdr + payload

            ts_sec = int(pkt.timestamp)
            ts_usec = int((pkt.timestamp - ts_sec) * 1_000_000)
            orig_len = max(pkt.length, len(frame))
            f.write(struct.pack("<IIII", ts_sec, ts_usec, len(frame), orig_len))
            f.write(frame)


def read_pcap(path: str | Path) -> list[Packet]:
    packets: list[Packet] = []
    with open(path, "rb") as f:
        global_hdr = f.read(24)
        if len(global_hdr) < 24:
            return packets
        magic = struct.unpack("<I", global_hdr[:4])[0]
        if magic in (0xA1B2C3D4, 0xA1B23C4D):
            endian = "<"
            nano = magic == 0xA1B23C4D
        elif magic in (0xD4C3B2A1, 0x4D3CB2A1):
            endian = ">"
            nano = magic == 0x4D3CB2A1
        else:
            raise ValueError("Unsupported PCAP magic header")

        while True:
            pkt_hdr = f.read(16)
            if len(pkt_hdr) < 16:
                break
            ts_sec, ts_sub, incl_len, orig_len = struct.unpack(f"{endian}IIII", pkt_hdr)
            raw = f.read(incl_len)
            if len(raw) < 34:
                continue
            ts = ts_sec + (ts_sub / 1_000_000_000 if nano else ts_sub / 1_000_000)

            ethertype = struct.unpack("!H", raw[12:14])[0]
            offset = 14
            if ethertype == 0x8100 and len(raw) >= 18:
                ethertype = struct.unpack("!H", raw[16:18])[0]
                offset = 18
            if ethertype != 0x0800 or len(raw) < offset + 20:
                continue

            ihl = (raw[offset] & 0x0F) * 4
            proto_num = raw[offset + 9]
            src_ip = socket.inet_ntoa(raw[offset + 12 : offset + 16])
            dst_ip = socket.inet_ntoa(raw[offset + 16 : offset + 20])
            l4_start = offset + ihl
            proto = PROTO_MAP.get(proto_num, str(proto_num))

            src_port = dst_port = tcp_flags = 0
            payload = b""
            if proto == "TCP" and len(raw) >= l4_start + 20:
                src_port, dst_port = struct.unpack("!HH", raw[l4_start : l4_start + 4])
                data_off = ((raw[l4_start + 12] >> 4) & 0x0F) * 4
                tcp_flags = raw[l4_start + 13]
                payload = raw[l4_start + data_off :]
            elif proto == "UDP" and len(raw) >= l4_start + 8:
                src_port, dst_port = struct.unpack("!HH", raw[l4_start : l4_start + 4])
                payload = raw[l4_start + 8 :]
            else:
                payload = raw[l4_start:]

            dns_query = _parse_dns_query(payload) if proto == "UDP" and (dst_port == 53 or src_port == 53) else ""
            tls_sni = _parse_tls_sni(payload) if proto == "TCP" and payload else ""
            http_info = _parse_http_info(payload) if proto == "TCP" and payload else ""

            packets.append(
                Packet(
                    timestamp=ts,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    proto=proto,
                    length=orig_len,
                    tcp_flags=tcp_flags,
                    payload=payload,
                    dns_query=dns_query,
                    tls_sni=tls_sni,
                    http_info=http_info,
                )
            )
    return packets
