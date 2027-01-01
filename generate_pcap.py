
from pathlib import Path
from scapy.all import (
    Ether, IP, TCP, UDP, DNS, DNSQR,
    Raw, wrpcap
)

Path("data/pcap").mkdir(parents=True, exist_ok=True)

packets = []

# Synthetic DNS request and response
client = "192.0.2.10"
dns_server = "198.51.100.53"

dns_query = (
    Ether()
    / IP(src=client, dst=dns_server)
    / UDP(sport=53000, dport=53)
    / DNS(
        id=1234,
        rd=1,
        qd=DNSQR(qname="example.com")
    )
)

packets.append(dns_query)

# Synthetic HTTP connection
web_server = "198.51.100.20"

syn = (
    Ether()
    / IP(src=client, dst=web_server)
    / TCP(sport=51000, dport=80, flags="S", seq=1000)
)

syn_ack = (
    Ether()
    / IP(src=web_server, dst=client)
    / TCP(
        sport=80,
        dport=51000,
        flags="SA",
        seq=2000,
        ack=1001
    )
)

ack = (
    Ether()
    / IP(src=client, dst=web_server)
    / TCP(
        sport=51000,
        dport=80,
        flags="A",
        seq=1001,
        ack=2001
    )
)

http_request = (
    Ether()
    / IP(src=client, dst=web_server)
    / TCP(
        sport=51000,
        dport=80,
        flags="PA",
        seq=1001,
        ack=2001
    )
    / Raw(
        load=(
            b"GET /index.html HTTP/1.1\r\n"
            b"Host: example.com\r\n"
            b"Connection: close\r\n\r\n"
        )
    )
)

packets.extend([syn, syn_ack, ack, http_request])

# Synthetic incomplete TCP connection attempts
scanner = "192.0.2.40"
target = "198.51.100.30"

for port in [21, 22, 23, 25, 80, 443, 8080]:
    packet = (
        Ether()
        / IP(src=scanner, dst=target)
        / TCP(
            sport=40000 + port,
            dport=port,
            flags="S"
        )
    )
    packets.append(packet)

# Save packets without transmitting them
output = "data/pcap/sample_traffic.pcap"
wrpcap(output, packets)

print(f"Created: {output}")
print(f"Total packets: {len(packets)}")

