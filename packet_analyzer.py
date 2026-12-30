
from scapy.all import IP, IPv6, TCP, UDP, ICMP, DNS, ARP, Raw


def analyze_packet(packet):

    source_ip = "Unknown"
    destination_ip = "Unknown"

    protocol = "OTHER"

    source_port = "-"
    destination_port = "-"

    payload = ""

    # Extract IPv4 information
    if IP in packet:
        source_ip = packet[IP].src
        destination_ip = packet[IP].dst

    # Extract IPv6 information
    elif IPv6 in packet:
        source_ip = packet[IPv6].src
        destination_ip = packet[IPv6].dst

    # Identify ARP packets
    elif ARP in packet:
        source_ip = packet[ARP].psrc
        destination_ip = packet[ARP].pdst
        protocol = "ARP"

    # Identify DNS packets
    if DNS in packet:
        protocol = "DNS"

    # Extract TCP information
    elif TCP in packet:
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport
        protocol = "TCP"

    # Extract UDP information
    elif UDP in packet:
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport
        protocol = "UDP"

    # Identify ICMP packets
    elif ICMP in packet:
        protocol = "ICMP"

    # Extract payload
    if Raw in packet:
        data = bytes(packet[Raw].load)
        payload = data[:50].hex()

    return {
        "source": source_ip,
        "destination": destination_ip,
        "protocol": protocol,
        "source_port": source_port,
        "destination_port": destination_port,
        "size": len(packet),
        "payload": payload
    }
