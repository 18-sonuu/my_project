
from dataclasses import dataclass, field
import ipaddress
from .pcap import RawPacket

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_IPV6 = 0x86DD
ETHERTYPE_ARP = 0x0806
PROTO_ICMP = 1
PROTO_TCP = 6
PROTO_UDP = 17

@dataclass
class ParsedPacket:
    timestamp_sec: int = 0
    timestamp_usec: int = 0
    src_mac: str = ""
    dest_mac: str = ""
    ether_type: int = 0
    ip_version: int = 0
    src_ip: str = ""
    dest_ip: str = ""
    protocol: int = 0
    ttl: int = 0
    src_port: int = 0
    dest_port: int = 0
    seq_number: int = 0
    ack_number: int = 0
    tcp_flags: int = 0
    has_ip: bool = False
    has_tcp: bool = False
    has_udp: bool = False
    payload_data: bytes = b""
    payload_length: int = 0
    transport_offset: int = 0

def mac_to_string(data: bytes) -> str:
    return ":".join(f"{b:02x}" for b in data[:6])

def protocol_to_string(protocol: int) -> str:
    return {1: "ICMP", 6: "TCP", 17: "UDP"}.get(protocol, f"Unknown({protocol})")

def tcp_flags_to_string(flags: int) -> str:
    names = [(0x02, "SYN"), (0x10, "ACK"), (0x01, "FIN"),
             (0x04, "RST"), (0x08, "PSH"), (0x20, "URG")]
    result = [name for bit, name in names if flags & bit]
    return " ".join(result) if result else "none"

def parse_packet(raw: RawPacket) -> ParsedPacket | None:
    p = ParsedPacket(raw.ts_sec, raw.ts_usec)
    data = raw.data
    if len(data) < 14:
        return None

    p.dest_mac = mac_to_string(data[0:6])
    p.src_mac = mac_to_string(data[6:12])
    p.ether_type = int.from_bytes(data[12:14], "big")
    offset = 14

    if p.ether_type == ETHERTYPE_IPV4:
        if len(data) < offset + 20:
            return None
        first = data[offset]
        p.ip_version = first >> 4
        ihl = first & 0x0F
        ip_len = ihl * 4
        if p.ip_version != 4 or ip_len < 20 or len(data) < offset + ip_len:
            return None
        p.ttl = data[offset + 8]
        p.protocol = data[offset + 9]
        p.src_ip = str(ipaddress.IPv4Address(data[offset+12:offset+16]))
        p.dest_ip = str(ipaddress.IPv4Address(data[offset+16:offset+20]))
        p.has_ip = True
        offset += ip_len
        p.transport_offset = offset

        if p.protocol == PROTO_TCP:
            if len(data) < offset + 20:
                return None
            p.src_port = int.from_bytes(data[offset:offset+2], "big")
            p.dest_port = int.from_bytes(data[offset+2:offset+4], "big")
            p.seq_number = int.from_bytes(data[offset+4:offset+8], "big")
            p.ack_number = int.from_bytes(data[offset+8:offset+12], "big")
            tcp_len = (data[offset+12] >> 4) * 4
            p.tcp_flags = data[offset+13]
            if tcp_len < 20 or len(data) < offset + tcp_len:
                return None
            p.has_tcp = True
            offset += tcp_len
        elif p.protocol == PROTO_UDP:
            if len(data) < offset + 8:
                return None
            p.src_port = int.from_bytes(data[offset:offset+2], "big")
            p.dest_port = int.from_bytes(data[offset+2:offset+4], "big")
            p.has_udp = True
            offset += 8

    if offset < len(data):
        p.payload_data = data[offset:]
        p.payload_length = len(p.payload_data)
    return p

def print_packet_summary(pkt: ParsedPacket, number: int):
    from datetime import datetime
    ts = datetime.fromtimestamp(pkt.timestamp_sec).strftime("%Y-%m-%d %H:%M:%S")
    print(f"\n========== Packet #{number} ==========")
    print(f"Time: {ts}.{pkt.timestamp_usec:06d}")
    print("\n[Ethernet]")
    print(f"  Source MAC:      {pkt.src_mac}")
    print(f"  Destination MAC: {pkt.dest_mac}")
    label = {ETHERTYPE_IPV4:"IPv4", ETHERTYPE_IPV6:"IPv6", ETHERTYPE_ARP:"ARP"}.get(pkt.ether_type, "")
    print(f"  EtherType:       0x{pkt.ether_type:04x}" + (f" ({label})" if label else ""))
    if pkt.has_ip:
        print(f"\n[IPv{pkt.ip_version}]")
        print(f"  Source IP:      {pkt.src_ip}")
        print(f"  Destination IP: {pkt.dest_ip}")
        print(f"  Protocol:       {protocol_to_string(pkt.protocol)}")
        print(f"  TTL:            {pkt.ttl}")
    if pkt.has_tcp:
        print("\n[TCP]")
        print(f"  Source Port:      {pkt.src_port}")
        print(f"  Destination Port: {pkt.dest_port}")
        print(f"  Sequence Number:  {pkt.seq_number}")
        print(f"  Ack Number:       {pkt.ack_number}")
        print(f"  Flags:            {tcp_flags_to_string(pkt.tcp_flags)}")
    if pkt.has_udp:
        print("\n[UDP]")
        print(f"  Source Port:      {pkt.src_port}")
        print(f"  Destination Port: {pkt.dest_port}")
    if pkt.payload_length:
        preview = pkt.payload_data[:32].hex(" ")
        if pkt.payload_length > 32:
            preview += " ..."
        print(f"\n[Payload]\n  Length: {pkt.payload_length} bytes\n  Preview: {preview}")
