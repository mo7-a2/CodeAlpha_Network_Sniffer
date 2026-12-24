import argparse

from scapy.all import sniff, Ether, IP, TCP, UDP, Raw, DNS, DNSQR
from scapy.layers.inet import IP_PROTOS
from datetime import datetime

parser = argparse.ArgumentParser(description="Capture and analyze network packets.")
parser.add_argument(
    "--interface",
    required=True,
    help="network interface to capture packets from",
)
args = parser.parse_args()

packet_count = 0
tcp_count = 0
udp_count = 0
other_count = 0


def process_packet(packet):
    global packet_count, tcp_count, udp_count, other_count

    # Ignore packets without an IP layer
    if IP not in packet:
        return

    packet_count += 1

    # IP addresses
    source_ip = packet[IP].src
    destination_ip = packet[IP].dst

    # MAC addresses
    if Ether in packet:
        source_mac = packet[Ether].src
        destination_mac = packet[Ether].dst
    else:
        source_mac = "-"
        destination_mac = "-"

    # Protocol and ports
    if TCP in packet:
        protocol = "TCP"
        tcp_count += 1
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport

    elif UDP in packet:
        protocol = "UDP"
        udp_count += 1
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport

    else:
        protocol_number = packet[IP].proto
        protocol = IP_PROTOS.get(
            protocol_number,
            f"Unknown ({protocol_number})"
        )

        other_count += 1
        source_port = "-"
        destination_port = "-"

    # Detect application protocol
    if DNS in packet:
        application = "DNS"
    else:
        application = "-"

    # Extract DNS query
    if DNSQR in packet:
        dns_query = packet[DNSQR].qname.decode(
            errors="ignore"
        ).rstrip(".")
    else:
        dns_query = "-"

    # Calculate Raw payload size
    payload_size = len(packet[Raw].load) if Raw in packet else 0

    # Display packet information
    print("\n" + "=" * 60)
    print(f"Packet #{packet_count}")
    print("=" * 60)

    print(
        f"Time             : "
        f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
    )

    print(f"Source IP        : {source_ip}")
    print(f"Destination IP   : {destination_ip}")
    print(f"Source MAC       : {source_mac}")
    print(f"Destination MAC  : {destination_mac}")
    print(f"Protocol         : {protocol}")
    print(f"Application      : {application}")
    print(f"Source Port      : {source_port}")
    print(f"Destination Port : {destination_port}")
    print(f"DNS Query        : {dns_query}")
    print(f"Payload Size     : {payload_size} bytes")


# Program header
print("=" * 60)
print("             CODEALPHA NETWORK SNIFFER")
print("=" * 60)
print(f"Interface : {args.interface}")
print("Status    : Capturing packets...")
print("Press Ctrl+C to stop.")
print("=" * 60)


# Capture packets
sniff(
    iface=args.interface,
    prn=process_packet,
    count=20,
    store=False
)



print("\n" + "=" * 60)
print("                 CAPTURE SUMMARY")
print("=" * 60)
print(f"Total Packets : {packet_count}")
print(f"TCP           : {tcp_count}")
print(f"UDP           : {udp_count}")
print(f"Other         : {other_count}")
print("=" * 60)